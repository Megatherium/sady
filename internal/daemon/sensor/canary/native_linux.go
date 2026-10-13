package canary

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/hostproc"
	"golang.org/x/sys/unix"
)

type nativeTransport struct {
	mu         sync.Mutex
	fd         int
	fan        bool
	permission bool
	files      map[Object]*file
	marks      map[int]Object
}

func openNative(o Options) (transport, error) {
	flags := uint(unix.FAN_CLOEXEC | unix.FAN_NONBLOCK | unix.FAN_REPORT_PIDFD)
	if o.Mode == "permission" {
		flags |= unix.FAN_CLASS_CONTENT
	}
	fd, err := unix.FanotifyInit(flags, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_LARGEFILE)
	if err == nil {
		return &nativeTransport{fd: fd, fan: true, permission: o.Mode == "permission", files: map[Object]*file{}, marks: map[int]Object{}}, nil
	}
	if o.Mode == "permission" {
		return nil, fmt.Errorf("fanotify permission/PIDFD mode unavailable; no denial armed: %w", err)
	}
	fd, err = unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	return &nativeTransport{fd: fd, files: map[Object]*file{}, marks: map[int]Object{}}, nil
}
func (t *nativeTransport) Mechanism() string {
	if t.fan {
		if t.permission {
			return "fanotify permission+PIDFD"
		}
		return "fanotify notify+PIDFD"
	}
	return "inotify (unattributed)"
}
func (t *nativeTransport) Watch(files []*file) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.fd < 0 {
		return os.ErrClosed
	}
	next := map[Object]*file{}
	for _, f := range files {
		next[f.Object] = f
	}
	for _, f := range files {
		if _, ok := t.files[f.Object]; ok {
			continue
		}
		path := fmt.Sprintf("/proc/self/fd/%d", f.fd)
		if t.fan {
			mask := uint64(unix.FAN_OPEN | unix.FAN_ACCESS)
			if t.permission {
				mask |= unix.FAN_OPEN_PERM
			}
			if err := unix.FanotifyMark(t.fd, unix.FAN_MARK_ADD, mask, unix.AT_FDCWD, path); err != nil {
				return err
			}
		} else {
			wd, err := unix.InotifyAddWatch(t.fd, path, unix.IN_OPEN|unix.IN_ACCESS|unix.IN_ATTRIB|unix.IN_MOVE_SELF|unix.IN_DELETE_SELF|unix.IN_UNMOUNT)
			if err != nil {
				return err
			}
			t.marks[wd] = f.Object
		}
	}
	for o, f := range t.files {
		if _, ok := next[o]; ok {
			continue
		}
		if t.fan {
			mask := uint64(unix.FAN_OPEN | unix.FAN_ACCESS)
			if t.permission {
				mask |= unix.FAN_OPEN_PERM
			}
			if err := unix.FanotifyMark(t.fd, unix.FAN_MARK_REMOVE, mask, unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", f.fd)); err != nil {
				return err
			}
		} else {
			for wd, object := range t.marks {
				if object == o {
					delete(t.marks, wd)
					if _, err := unix.InotifyRmWatch(t.fd, uint32(wd)); err != nil && !errors.Is(err, unix.EINVAL) {
						return err
					}
				}
			}
		}
	}
	t.files = next
	return nil
}
func (t *nativeTransport) Read(ctx context.Context) ([]event, error) {
	buf := make([]byte, 64<<10)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		t.mu.Lock()
		if t.fd < 0 {
			t.mu.Unlock()
			return nil, os.ErrClosed
		}
		p := []unix.PollFd{{Fd: int32(t.fd), Events: unix.POLLIN}}
		n, err := unix.Poll(p, 20)
		if err != nil || n == 0 {
			t.mu.Unlock()
			if err != nil && !errors.Is(err, unix.EINTR) {
				return nil, err
			}
			continue
		}
		size, err := unix.Read(t.fd, buf)
		if err != nil {
			t.mu.Unlock()
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, err
		}
		if size == 0 {
			t.mu.Unlock()
			return nil, errors.New("canary watcher EOF")
		}
		var events []event
		dequeued := time.Now()
		if t.fan {
			events, err = fanEvents(buf[:size])
		} else {
			events, err = t.inotifyEvents(buf[:size])
		}
		for i := range events {
			events[i].dequeued = dequeued
		}
		t.mu.Unlock()
		return events, err
	}
}
func (t *nativeTransport) Respond(ctx context.Context, e event, decision string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	response := uint32(unix.FAN_ALLOW)
	if decision == "deny" {
		response = unix.FAN_DENY
	}
	var wire [8]byte
	binary.NativeEndian.PutUint32(wire[:], uint32(e.fd))
	binary.NativeEndian.PutUint32(wire[4:], response)
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.fd < 0 {
		return os.ErrClosed
	}
	n, err := unix.Write(t.fd, wire[:])
	if err == nil && n != len(wire) {
		return errors.New("partial fanotify permission response")
	}
	return err
}
func (t *nativeTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.fd < 0 {
		return nil
	}
	err := unix.Close(t.fd)
	t.fd = -1
	return err
}
func (t *nativeTransport) inotifyEvents(raw []byte) ([]event, error) {
	var result []event
	for len(raw) != 0 {
		if len(raw) < 16 {
			return nil, errors.New("partial inotify event")
		}
		wd := int(int32(binary.NativeEndian.Uint32(raw)))
		mask := binary.NativeEndian.Uint32(raw[4:])
		length := int(binary.NativeEndian.Uint32(raw[12:]))
		if length > len(raw)-16 {
			return nil, errors.New("inotify event length exceeds datagram")
		}
		if mask&unix.IN_Q_OVERFLOW != 0 {
			return nil, errors.New("inotify queue overflow")
		}
		if o, ok := t.marks[wd]; ok {
			result = append(result, event{object: o, fd: -1, pidfd: -1, mask: uint64(mask), invalidated: mask&(unix.IN_ATTRIB|unix.IN_MOVE_SELF|unix.IN_DELETE_SELF|unix.IN_UNMOUNT|unix.IN_IGNORED) != 0})
		}
		raw = raw[16+length:]
	}
	return result, nil
}
func fanEvents(raw []byte) (result []event, err error) {
	defer func() {
		if err != nil {
			for _, e := range result {
				releaseEvent(e)
			}
			result = nil
		}
	}()
	for len(raw) != 0 {
		if len(raw) < 24 {
			return result, errors.New("partial fanotify metadata")
		}
		length := int(binary.NativeEndian.Uint32(raw))
		meta := int(binary.NativeEndian.Uint16(raw[6:]))
		mask := binary.NativeEndian.Uint64(raw[8:])
		e := event{fd: int(int32(binary.NativeEndian.Uint32(raw[16:]))), pid: int(int32(binary.NativeEndian.Uint32(raw[20:]))), pidfd: -1, mask: mask, permission: mask&unix.FAN_OPEN_PERM != 0}
		result = append(result, e)
		idx := len(result) - 1
		if length < 24 || length > len(raw) || meta < 24 || meta > length || raw[4] != unix.FANOTIFY_METADATA_VERSION {
			return result, errors.New("invalid fanotify metadata/version")
		}
		for info := raw[meta:length]; len(info) != 0; {
			if len(info) < 4 {
				return result, errors.New("partial fanotify info header")
			}
			size := int(binary.NativeEndian.Uint16(info[2:]))
			if size < 4 || size > len(info) {
				return result, errors.New("invalid fanotify info length")
			}
			if info[0] == unix.FAN_EVENT_INFO_TYPE_PIDFD {
				if size != 8 || result[idx].pidfd != -1 {
					return result, errors.New("invalid duplicate fanotify PIDFD")
				}
				result[idx].pidfd = int(int32(binary.NativeEndian.Uint32(info[4:])))
			}
			info = info[size:]
		}
		if mask&unix.FAN_Q_OVERFLOW != 0 {
			return result, errors.New("fanotify queue overflow")
		}
		if e.fd < 0 {
			return result, errors.New("fanotify event object fd unavailable")
		}
		raw = raw[length:]
	}
	return result, nil
}
func eventObject(fd int) (Object, error) {
	var st unix.Stat_t
	err := unix.Fstat(fd, &st)
	return Object{st.Dev, st.Ino}, err
}
func releaseEvent(e event) {
	if e.fd >= 0 {
		unix.Close(e.fd)
	}
	if e.pidfd >= 0 {
		unix.Close(e.pidfd)
	}
}
func closeEventFD(fd int) { unix.Close(fd) }
func openWitness(f *file) (int, error) {
	return unix.Openat(f.dir, f.name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
}
func duplicateWitness(f *file) (*file, error) {
	fd, err := unix.FcntlInt(uintptr(f.dir), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	copy := *f
	copy.dir = fd
	return &copy, nil
}
func eventStart(e event) uint64 {
	if e.pid <= 0 || e.pidfd < 0 {
		return 0
	}
	alive := func() bool {
		p := []unix.PollFd{{Fd: int32(e.pidfd), Events: unix.POLLIN}}
		n, err := unix.Poll(p, 0)
		return err == nil && n == 0
	}
	if !alive() {
		return 0
	}
	info, err := boundedRead(fmt.Sprintf("/proc/self/fdinfo/%d", e.pidfd))
	if err != nil {
		return 0
	}
	pid := 0
	for _, line := range strings.Split(string(info), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "Pid:" {
			pid, _ = strconv.Atoi(fields[1])
		}
	}
	if pid != e.pid {
		return 0
	}
	before, err := (hostproc.Reader{}).Identity(e.pid)
	if err != nil {
		return 0
	}
	after, err := (hostproc.Reader{}).Identity(e.pid)
	if err != nil || !after.Same(before) || !alive() {
		return 0
	}
	return before.StartTicks
}

// Suppress only measured daemon threads accessing registered private canaries.
// Other host administrators remain explicitly unattributed host observations.
func SelfObservation(o source.Observation) bool {
	if o.PID <= 0 || o.PIDStartTicks == 0 {
		return false
	}
	raw, err := boundedRead(fmt.Sprintf("/proc/%d/status", o.PID))
	if err != nil {
		return false
	}
	tgid := 0
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "Tgid:" {
			tgid, _ = strconv.Atoi(f[1])
		}
	}
	if tgid != os.Getpid() {
		return false
	}
	id, err := (hostproc.Reader{}).Identity(o.PID)
	return err == nil && id.StartTicks == o.PIDStartTicks
}
