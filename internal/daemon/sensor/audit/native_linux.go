//go:build linux

package audit

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type nativeBackend struct{}

func (nativeBackend) LockManaged(ctx context.Context) (func() error, error) {
	return managementLock(ctx, "/run", 0)
}

// One lock across state directories: managed rules belong to the host. Never
// unlink this file; replacing its inode would allow two concurrent managers.
func managementLock(ctx context.Context, directory string, owner uint32) (func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := unix.Open(directory, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dir)
	var stat unix.Stat_t
	if err := unix.Fstat(dir, &stat); err != nil {
		return nil, err
	}
	if stat.Uid != owner || stat.Mode&0022 != 0 {
		return nil, errors.New("audit management lock directory must be root-owned and not group/world writable")
	}
	fd, err := unix.Openat(dir, "sady-audit.lock", unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	closeOnError := func(err error) (func() error, error) {
		unix.Close(fd)
		return nil, err
	}
	if err := unix.Fstat(fd, &stat); err != nil {
		return closeOnError(err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != owner || stat.Mode&0777 != 0600 || stat.Nlink != 1 {
		return closeOnError(errors.New("audit management lock must be a root-owned single-link regular file with mode 0600"))
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return closeOnError(fmt.Errorf("cannot acquire host audit management lock; another manager may be active: %w", err))
	}
	if err := ctx.Err(); err != nil {
		return closeOnError(err)
	}
	return func() error { return unix.Close(fd) }, nil
}

func (nativeBackend) Probe(ctx context.Context, manage bool) (State, error) {
	if err := ctx.Err(); err != nil {
		return State{}, err
	}
	var header = unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&header, &data[0]); err != nil {
		return State{}, err
	}
	caps := uint64(data[0].Effective) | uint64(data[1].Effective)<<32
	for _, capability := range []uint{unix.CAP_AUDIT_READ, unix.CAP_AUDIT_CONTROL, unix.CAP_AUDIT_WRITE} {
		if caps&(uint64(1)<<capability) == 0 {
			return State{}, errors.New("audit adapter requires CAP_AUDIT_READ, CAP_AUDIT_CONTROL (status/rules) and CAP_AUDIT_WRITE (safe witness) in host namespaces")
		}
	}
	s, err := (nativeBackend{}).Snapshot(ctx)
	if err != nil {
		return s, err
	}
	if s.Enabled == 0 {
		return s, errors.New("host audit is disabled; adapter will not enable or reconfigure it")
	}
	if manage && s.Enabled != 1 {
		return s, errors.New("host audit rules are immutable; manage mode is unavailable")
	}
	if err := validatePolicy(s.Rules, manage); err != nil {
		return s, err
	}
	if manage {
		if _, err := ownedRules("sady_probe"); err != nil {
			return s, err
		}
	}
	return s, ctx.Err()
}
func auditSocket(groups uint32) (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_AUDIT)
	if err != nil {
		return -1, err
	}
	if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<20); err == nil {
		err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups})
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func receive(ctx context.Context, fd int) ([]syscall.NetlinkMessage, error) {
	buf := make([]byte, 64<<10)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(poll, 50)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			continue
		}
		if poll[0].Revents&unix.POLLNVAL != 0 {
			return nil, os.ErrClosed
		}
		size, _, flags, from, err := unix.Recvmsg(fd, buf, nil, unix.MSG_DONTWAIT)
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return datagram(buf[:size], flags, from)
	}
}
func datagram(buf []byte, flags int, from unix.Sockaddr) ([]syscall.NetlinkMessage, error) {
	peer, ok := from.(*unix.SockaddrNetlink)
	if !ok || peer.Pid != 0 {
		return nil, errors.New("audit datagram did not originate from kernel")
	}
	if flags&unix.MSG_TRUNC != 0 {
		return nil, errors.New("audit datagram truncated")
	}
	if len(buf) < unix.NLMSG_HDRLEN {
		return nil, errors.New("short audit datagram")
	}
	// syscall.ParseNetlinkMessage ignores trailing partial headers. Reject
	// those gaps before accepting any messages from this datagram.
	for rest := buf; len(rest) != 0; {
		if len(rest) < unix.NLMSG_HDRLEN {
			return nil, errors.New("trailing partial audit header")
		}
		length := int(binary.NativeEndian.Uint32(rest))
		if length < unix.NLMSG_HDRLEN || length > len(rest) {
			return nil, errors.New("invalid audit message length")
		}
		step := (length + 3) &^ 3
		if step > len(rest) && length == len(rest) {
			break
		}
		if step > len(rest) {
			return nil, errors.New("invalid audit padding")
		}
		rest = rest[step:]
	}
	messages, err := syscall.ParseNetlinkMessage(buf)
	if err != nil {
		return nil, err
	}
	if len(messages) > 256 {
		return nil, errors.New("audit datagram message budget exceeded")
	}
	for _, msg := range messages {
		if msg.Header.Type == unix.NLMSG_OVERRUN {
			return nil, unix.ENOBUFS
		}
	}
	return messages, nil
}

// Each control request owns a socket: concurrent sampling/witness requests
// cannot steal each other's replies. No AUDIT_SET or auditd PID registration.
func request(ctx context.Context, kind uint16, data []byte, multipart bool) ([][]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	fd, err := auditSocket(0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	flags := uint16(unix.NLM_F_REQUEST)
	if kind != 1000 && kind != 1013 {
		flags |= unix.NLM_F_ACK
	}
	wire := make([]byte, unix.NLMSG_HDRLEN+len(data))
	binary.NativeEndian.PutUint32(wire, uint32(len(wire)))
	binary.NativeEndian.PutUint16(wire[4:], kind)
	binary.NativeEndian.PutUint16(wire[6:], flags)
	binary.NativeEndian.PutUint32(wire[8:], 1)
	copy(wire[unix.NLMSG_HDRLEN:], data)
	if err := unix.Sendto(fd, wire, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	var result [][]byte
	total := 0
	for {
		messages, err := receive(ctx, fd)
		if err != nil {
			return nil, err
		}
		for _, msg := range messages {
			if msg.Header.Seq != 1 {
				return nil, errors.New("unexpected audit control reply sequence")
			}
			if msg.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
				return nil, errors.New("audit rule dump interrupted")
			}
			switch msg.Header.Type {
			case unix.NLMSG_ERROR:
				if len(msg.Data) < 4 {
					return nil, errors.New("short audit acknowledgement")
				}
				code := int32(binary.NativeEndian.Uint32(msg.Data))
				if code != 0 {
					return nil, syscall.Errno(-code)
				}
				if kind != 1000 && kind != 1013 {
					return result, nil
				}
			case unix.NLMSG_DONE:
				if len(msg.Data) >= 4 {
					if code := int32(binary.NativeEndian.Uint32(msg.Data)); code != 0 {
						return nil, syscall.Errno(-code)
					}
				}
				return result, nil
			default:
				if msg.Header.Type != kind {
					return nil, errors.New("unexpected audit control reply type")
				}
				total += len(msg.Data)
				if total > 2<<20 || len(result) >= 2048 {
					return nil, errors.New("audit rule listing exceeds bounds")
				}
				result = append(result, append([]byte(nil), msg.Data...))
				if !multipart {
					return result, nil
				}
			}
		}
	}
}
func (nativeBackend) Snapshot(ctx context.Context) (State, error) {
	var state State
	messages, err := request(ctx, 1000, nil, false)
	if err != nil {
		return state, fmt.Errorf("query audit state: %w", err)
	}
	if len(messages) != 1 || len(messages[0]) < 32 {
		return state, errors.New("short audit status")
	}
	b := messages[0]
	get := func(i int) uint32 { return binary.NativeEndian.Uint32(b[i*4:]) }
	state.Enabled, state.Failure, state.PID, state.RateLimit, state.BacklogLimit, state.Lost, state.Backlog = get(1), get(2), get(3), get(4), get(5), get(6), get(7)
	state.Rules, err = request(ctx, 1013, nil, true)
	return state, err
}
func (nativeBackend) ChangeRule(ctx context.Context, add bool, rule []byte) error {
	kind := uint16(1012)
	if add {
		kind = 1011
	}
	_, err := request(ctx, kind, rule, false)
	return err
}
func (nativeBackend) Witness(ctx context.Context, nonce string) error {
	_, err := request(ctx, userMessage, append([]byte(nonce), 0), false)
	return err
}

type nativeTransport struct{ fd int }

func (nativeBackend) Open(ctx context.Context) (Transport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fd, err := auditSocket(1)
	if err != nil {
		return nil, fmt.Errorf("subscribe audit multicast: %w", err)
	}
	return &nativeTransport{fd}, nil
}
func (t *nativeTransport) Read(ctx context.Context) ([]Message, error) {
	messages, err := receive(ctx, t.fd)
	if err != nil {
		return nil, err
	}
	var result []Message
	for _, msg := range messages {
		if msg.Header.Type < 1000 {
			return nil, errors.New("unexpected audit multicast control message")
		}
		if len(msg.Data) > MaxRecordBytes {
			return nil, errors.New("audit multicast record exceeds bounds")
		}
		result = append(result, Message{msg.Header.Type, msg.Data})
	}
	return result, nil
}
func (t *nativeTransport) Close() error { return unix.Close(t.fd) }
