package protocol

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type echoHandler struct{ peers chan Peer }

type handlerFunc func(context.Context, Peer, Request) Response

func (f handlerFunc) Handle(ctx context.Context, p Peer, r Request) Response { return f(ctx, p, r) }

func (h echoHandler) Handle(_ context.Context, p Peer, r Request) Response {
	h.peers <- p
	return Response{Version: Version, Data: r.Method}
}

func TestRequestHandlerHasBoundedContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sady.sock")
	l, err := Listen(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	observed := make(chan time.Duration, 1)
	h := handlerFunc(func(ctx context.Context, _ Peer, _ Request) Response {
		deadline, ok := ctx.Deadline()
		if !ok {
			observed <- 0
		} else {
			observed <- time.Until(deadline)
		}
		return Response{Version: Version}
	})
	go func() { done <- Serve(ctx, l, h) }()
	defer func() { cancel(); <-done }()
	if resp, err := Call(t.Context(), path, Request{Method: "status"}); err != nil || resp.Error != nil {
		t.Fatalf("request failed: %+v %v", resp, err)
	}
	if remaining := <-observed; remaining <= 0 || remaining > Deadline-100*time.Millisecond {
		t.Fatalf("handler deadline did not reserve response time: %s", remaining)
	}
}

func TestSocketFramesVersionsAndPeerCred(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sady.sock")
	l, err := Listen(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %o", info.Mode().Perm())
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	peers := make(chan Peer, 1)
	go func() { _ = Serve(ctx, l, echoHandler{peers}) }()
	resp, err := Call(ctx, path, Request{Method: "status"})
	if err != nil || resp.Error != nil {
		t.Fatalf("call: %+v %v", resp, err)
	}
	if peer := <-peers; peer.UID != uint32(os.Getuid()) {
		t.Fatalf("got UID %d, want %d", peer.UID, os.Getuid())
	}
	resp, err = Call(ctx, path, Request{Version: 99, Method: "status"})
	if err != nil || resp.Error == nil || resp.Error.Code != "incompatible_version" || len(resp.Error.SupportedVersions) != 1 || resp.Error.SupportedVersions[0] != Version {
		t.Fatalf("version response: %+v %v", resp, err)
	}
	resp, err = Call(ctx, path, Request{Version: 1, Method: "bind"})
	if err != nil || resp.Error == nil || resp.Error.Code != "incompatible_version" {
		t.Fatalf("v1 launcher accepted despite local action ownership: %+v %v", resp, err)
	}
	for _, raw := range [][]byte{[]byte(`{"version":1,"method":`), []byte(`{"version":1,"method":"status","extra":true}`)} {
		resp = rawCall(t, path, raw, 0)
		if resp.Error == nil || resp.Error.Code != "malformed_request" {
			t.Fatalf("malformed response: %+v", resp)
		}
	}
	resp = rawCall(t, path, nil, MaxFrame+1)
	if resp.Error == nil || resp.Error.Code != "invalid_frame" {
		t.Fatalf("oversized response: %+v", resp)
	}
	if resp.Error.Message != "invalid request frame" {
		t.Fatalf("pre-authorization error leaked detail: %+v", resp.Error)
	}
}

func rawCall(t *testing.T, path string, raw []byte, advertised int) Response {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if advertised == 0 {
		advertised = len(raw)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(advertised))
	if _, err := c.Write(append(hdr[:], raw...)); err != nil {
		t.Fatal(err)
	}
	responseRaw, err := ReadFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := json.Unmarshal(responseRaw, &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestFrameRejectsOversizedResponse(t *testing.T) {
	if err := WriteFrame(&strings.Builder{}, strings.Repeat("x", MaxFrame)); err == nil {
		t.Fatal("oversized response accepted")
	}
}

func TestNewClientRejectsOlderDaemonReply(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sady.sock")
	l, err := Listen(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, l, handlerFunc(func(context.Context, Peer, Request) Response {
			return Response{Version: 1, Data: "old daemon reply"}
		}))
	}()
	defer func() { cancel(); <-done }()
	if _, err := Call(t.Context(), path, Request{Method: "status"}); err == nil || !strings.Contains(err.Error(), "protocol version 1") {
		t.Fatalf("accepted v1 daemon reply: %v", err)
	}
}

func TestListenRejectsActiveAndRecoversStaleSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sady.sock")
	l, err := Listen(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path, nil); err == nil {
		t.Fatal("accepted active socket")
	}
	l.SetUnlinkOnClose(false)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := Listen(path, nil)
	if err != nil {
		t.Fatalf("stale socket prevented restart: %v", err)
	}
	defer restarted.Close()
}

func TestPanickingHandlerReturnsErrorAndServerContinues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sady.sock")
	l, err := Listen(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var calls atomic.Int32
	h := handlerFunc(func(context.Context, Peer, Request) Response {
		if calls.Add(1) == 1 {
			panic("test handler panic")
		}
		return Response{Version: Version, Data: "healthy"}
	})
	go func() { done <- Serve(ctx, l, h) }()
	defer func() { cancel(); <-done }()
	first, err := Call(ctx, path, Request{Method: "status"})
	if err != nil || first.Error == nil || first.Error.Code != "internal_error" || first.Error.Message != "daemon request failed" {
		t.Fatalf("panic response: %+v %v", first, err)
	}
	second, err := Call(ctx, path, Request{Method: "status"})
	if err != nil || second.Error != nil || second.Data != "healthy" {
		t.Fatalf("server did not recover: %+v %v", second, err)
	}
}

func TestBusyResponse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sady.sock")
	l, err := Listen(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	entered := make(chan struct{}, 64)
	gate := make(chan struct{})
	h := handlerFunc(func(context.Context, Peer, Request) Response {
		entered <- struct{}{}
		<-gate
		return Response{Version: Version, Data: "done"}
	})
	go func() { done <- Serve(ctx, l, h) }()
	var held []net.Conn
	defer func() {
		close(gate)
		cancel()
		for _, c := range held {
			c.Close()
		}
		<-done
	}()
	for i := 0; i < 64; i++ {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
		if err := WriteFrame(c, Request{Version: Version, Method: "status"}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("handler did not enter")
		}
	}
	resp, err := Call(ctx, path, Request{Method: "status"})
	if err != nil || resp.Error == nil || resp.Error.Code != "server_busy" {
		t.Fatalf("busy response: %+v %v", resp, err)
	}
}

func TestShutdownDrainsInFlightRequest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sady.sock")
	l, err := Listen(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	entered := make(chan struct{}, 1)
	gate := make(chan struct{})
	h := handlerFunc(func(context.Context, Peer, Request) Response {
		entered <- struct{}{}
		<-gate
		return Response{Version: Version, Data: "completed"}
	})
	go func() { done <- Serve(ctx, l, h) }()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := WriteFrame(c, Request{Version: Version, Method: "status"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("handler did not enter")
	}
	cancel()
	select {
	case err := <-done:
		t.Fatalf("server abandoned request: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(gate)
	raw, err := ReadFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Error != nil || resp.Data != "completed" {
		t.Fatalf("in-flight response: %+v", resp)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("server did not finish draining")
	}
}

func TestShutdownReturnsExplicitFrameToIdleConnection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sady.sock")
	l, err := Listen(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := l.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	serveConn(ctx, server, handlerFunc(func(context.Context, Peer, Request) Response {
		t.Fatal("handler ran during shutdown")
		return Response{}
	}))
	raw, err := ReadFrame(client)
	if err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Error == nil || resp.Error.Code != "server_shutting_down" {
		t.Fatalf("shutdown response: %+v", resp)
	}
}

func TestCallHonorsShortContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sady.sock")
	l, err := Listen(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	serverCtx, cancelServer := context.WithCancel(context.Background())
	done := make(chan error, 1)
	gate := make(chan struct{})
	h := handlerFunc(func(context.Context, Peer, Request) Response { <-gate; return Response{Version: Version} })
	go func() { done <- Serve(serverCtx, l, h) }()
	defer func() { close(gate); cancelServer(); <-done }()
	short, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = Call(short, path, Request{Method: "status"})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("short context ignored: %v after %s", err, time.Since(start))
	}
	canceled, cancelCall := context.WithCancel(context.Background())
	go func() { time.Sleep(30 * time.Millisecond); cancelCall() }()
	start = time.Now()
	_, err = Call(canceled, path, Request{Method: "status"})
	if !errors.Is(err, context.Canceled) || time.Since(start) > time.Second {
		t.Fatalf("cancellation ignored: %v after %s", err, time.Since(start))
	}
}
