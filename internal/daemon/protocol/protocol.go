// Package protocol implements the bounded, versioned daemon control socket.
package protocol

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"syscall"
	"time"
)

// Version 2 transfers bound-target action ownership to the daemon. Reject v1
// launchers, which may independently act after binding.
const Version = 2
const MaxFrame = 1 << 20
const Deadline = 5 * time.Second

type Request struct {
	Version int             `json:"version"`
	Method  string          `json:"method"`
	StoreID string          `json:"store_id,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

type Error struct {
	Code              string `json:"code"`
	Message           string `json:"message"`
	SupportedVersions []int  `json:"supported_versions,omitempty"`
}

type Response struct {
	Version int    `json:"version"`
	Error   *Error `json:"error,omitempty"`
	Data    any    `json:"data,omitempty"`
}

func Failure(code, message string) Response {
	return Response{Version: Version, Error: &Error{Code: code, Message: message}}
}

type Peer struct{ UID, GID, PID uint32 }

type Handler interface {
	Handle(context.Context, Peer, Request) Response
}

func DecodeStrict(raw []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data")
	}
	return nil
}

func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxFrame {
		return nil, fmt.Errorf("frame length %d outside 1..%d", n, MaxFrame)
	}
	buf := make([]byte, n)
	_, err := io.ReadFull(r, buf)
	return buf, err
}

func WriteFrame(w io.Writer, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(raw) > MaxFrame {
		return fmt.Errorf("response exceeds %d bytes", MaxFrame)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))
	if err := writeFull(w, hdr[:]); err != nil {
		return err
	}
	return writeFull(w, raw)
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func Credentials(c *net.UnixConn) (Peer, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return Peer{}, err
	}
	var cred *syscall.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		cred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return Peer{}, err
	}
	if sockErr != nil {
		return Peer{}, sockErr
	}
	if cred == nil {
		return Peer{}, errors.New("peer credentials missing")
	}
	return Peer{UID: cred.Uid, GID: cred.Gid, PID: uint32(cred.Pid)}, nil
}

func Listen(path string, gid *int) (*net.UnixListener, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("socket path must be clean and absolute")
	}
	dir := filepath.Dir(path)
	_, statErr := os.Lstat(dir)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return nil, statErr
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	if gid != nil && errors.Is(statErr, os.ErrNotExist) {
		if err := os.Chown(dir, -1, *gid); err != nil {
			return nil, err
		}
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0o002 != 0 {
		return nil, errors.New("socket parent must be a directory and not world-writable")
	}
	if gid != nil {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Gid != uint32(*gid) || info.Mode().Perm()&0o050 != 0o050 {
			return nil, errors.New("socket parent must be accessible to socket_gid")
		}
	}
	if existing, err := os.Lstat(path); err == nil {
		if existing.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("socket path exists and is not a socket: %s", path)
		}
		st, ok := existing.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Geteuid()) {
			return nil, fmt.Errorf("socket path is not owned by daemon UID: %s", path)
		}
		probe, dialErr := net.DialTimeout("unix", path, 200*time.Millisecond)
		if dialErr == nil {
			probe.Close()
			return nil, fmt.Errorf("socket is already active: %s", path)
		}
		if !errors.Is(dialErr, syscall.ECONNREFUSED) {
			return nil, fmt.Errorf("cannot verify stale socket %s: %w", path, dialErr)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	mode := os.FileMode(0o600)
	if gid != nil {
		mode = 0o660
	}
	if err := os.Chmod(path, mode); err != nil {
		l.Close()
		return nil, err
	}
	if gid != nil {
		if err := os.Chown(path, -1, *gid); err != nil {
			l.Close()
			return nil, err
		}
	}
	return l, nil
}

// Serve handles one request per connection and bounds concurrent clients.
func Serve(ctx context.Context, l *net.UnixListener, h Handler) error {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = l.Close()
		case <-done:
		}
	}()
	defer close(done)
	var workers sync.WaitGroup
	defer func() { _ = l.Close(); workers.Wait() }()
	sem := make(chan struct{}, 64)
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if ctx.Err() != nil {
			writeAndClose(c, Failure("server_shutting_down", "daemon is shutting down"))
			continue
		}
		select {
		case sem <- struct{}{}:
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { <-sem; _ = c.Close() }()
				serveConn(ctx, c, h)
			}()
		default:
			writeAndClose(c, Failure("server_busy", "daemon is handling too many requests"))
		}
	}
}

func writeAndClose(c *net.UnixConn, resp Response) {
	defer c.Close()
	_ = c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	_ = WriteFrame(c, resp)
}

func serveConn(ctx context.Context, c *net.UnixConn, h Handler) {
	defer func() {
		if recovered := recover(); recovered != nil {
			slog.Error("daemon control request panicked", "panic_type", fmt.Sprintf("%T", recovered), "stack", string(debug.Stack()))
			_ = c.SetWriteDeadline(time.Now().Add(time.Second))
			_ = WriteFrame(c, Failure("internal_error", "daemon request failed"))
		}
	}()
	deadline := time.Now().Add(Deadline)
	_ = c.SetDeadline(deadline)
	if ctx.Err() != nil {
		_ = WriteFrame(c, Failure("server_shutting_down", "daemon is shutting down"))
		return
	}
	stopRead := context.AfterFunc(ctx, func() { _ = c.SetReadDeadline(time.Now()) })
	defer stopRead()
	peer, err := Credentials(c)
	if err != nil {
		slog.Warn("cannot read daemon peer credentials", "error", err)
		_ = WriteFrame(c, Failure("credentials_unavailable", "peer credentials unavailable"))
		return
	}
	raw, err := ReadFrame(c)
	if err != nil {
		if ctx.Err() != nil {
			_ = WriteFrame(c, Failure("server_shutting_down", "daemon is shutting down"))
			return
		}
		slog.Warn("invalid daemon control frame", "error", err)
		_ = WriteFrame(c, Failure("invalid_frame", "invalid request frame"))
		return
	}
	if ctx.Err() != nil {
		_ = WriteFrame(c, Failure("server_shutting_down", "daemon is shutting down"))
		return
	}
	var req Request
	if err := DecodeStrict(raw, &req); err != nil {
		_ = WriteFrame(c, Failure("malformed_request", err.Error()))
		return
	}
	if req.Version != Version {
		resp := Failure("incompatible_version", fmt.Sprintf("protocol version %d is unsupported", req.Version))
		resp.Error.SupportedVersions = []int{Version}
		_ = WriteFrame(c, resp)
		return
	}
	// Bound handler work as well as socket I/O. Leave a small window to send
	// the degraded response before the connection's write deadline expires.
	requestCtx, cancel := context.WithDeadline(ctx, deadline.Add(-100*time.Millisecond))
	defer cancel()
	_ = WriteFrame(c, h.Handle(requestCtx, peer, req))
}

func Call(ctx context.Context, path string, req Request) (Response, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return Response{}, err
	}
	defer conn.Close()
	deadline := time.Now().Add(Deadline)
	callerDeadline := false
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
		callerDeadline = true
	}
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if req.Version == 0 {
		req.Version = Version
	}
	if err := WriteFrame(conn, req); err != nil {
		return Response{}, callIOError(ctx, err, deadline, callerDeadline)
	}
	raw, err := ReadFrame(conn)
	if err != nil {
		return Response{}, callIOError(ctx, err, deadline, callerDeadline)
	}
	var resp Response
	if err := DecodeStrict(raw, &resp); err != nil {
		return Response{}, err
	}
	if resp.Version != Version {
		return resp, fmt.Errorf("daemon responded with protocol version %d; client supports %d", resp.Version, Version)
	}
	return resp, nil
}

func callIOError(ctx context.Context, err error, deadline time.Time, callerDeadline bool) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var netErr net.Error
	if callerDeadline && !time.Now().Before(deadline) && errors.As(err, &netErr) && netErr.Timeout() {
		return context.DeadlineExceeded
	}
	return err
}
