package falco

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
	"golang.org/x/sys/unix"
)

const FreshFor = 10 * time.Second

type Adapter struct {
	path string
	gate chan struct{}
	mu   sync.Mutex
	run  *run
}
type run struct {
	file                                                         *os.File
	path                                                         string
	info                                                         os.FileInfo
	offset                                                       int64
	boundary                                                     []byte
	emit                                                         source.Emit
	stop                                                         chan struct{}
	done                                                         chan error
	joined                                                       chan struct{}
	ready                                                        chan struct{}
	mu                                                           sync.Mutex
	witness                                                      string
	witnessAt                                                    time.Time
	witnessed                                                    bool
	metrics                                                      *Metrics
	metricsAt, metricsReceived                                   time.Time
	baselineKernel, baselineOutput, lastKernel, lastOutput, loss uint64
	hostname                                                     string
	readyOnce, stopOnce                                          sync.Once
}

func New(path string) *Adapter { return &Adapter{path: path, gate: make(chan struct{}, 1)} }
func (a *Adapter) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case a.gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (*Adapter) Name() string { return "external_sensor" }
func (a *Adapter) Probe(ctx context.Context) (source.Probe, error) {
	if err := ctx.Err(); err != nil {
		return source.Probe{}, err
	}
	if a.path == "" {
		return source.Probe{Reason: "Falco JSON output is not configured"}, nil
	}
	f, err := openTrusted(a.path)
	if err != nil {
		return source.Probe{Reason: err.Error()}, nil
	}
	f.Close()
	// No EventTime / Denials capability: Falco alerts are filtered rule output,
	// with no supported incarnation/cgroup/namespace proof for this adapter.
	return source.Probe{Available: true}, nil
}
func (a *Adapter) Start(ctx context.Context, emit source.Emit) (source.Activation, error) {
	if err := a.acquire(ctx); err != nil {
		return source.Activation{}, err
	}
	defer func() { <-a.gate }()
	a.mu.Lock()
	running := a.run != nil
	a.mu.Unlock()
	if running {
		return source.Activation{}, errors.New("Falco reader already running")
	}
	f, err := openTrusted(a.path)
	if err != nil {
		return source.Activation{}, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return source.Activation{}, err
	}
	offset, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		f.Close()
		return source.Activation{}, err
	}
	witness, err := os.CreateTemp("", "sady-falco-witness-")
	if err != nil {
		f.Close()
		return source.Activation{}, err
	}
	path := witness.Name()
	witness.Close()
	defer os.Remove(path)
	hostname, err := os.Hostname()
	if err != nil {
		f.Close()
		return source.Activation{}, err
	}
	r := &run{file: f, path: a.path, info: info, offset: offset, emit: emit, stop: make(chan struct{}), done: make(chan error, 1), joined: make(chan struct{}), ready: make(chan struct{}), witness: path, witnessAt: time.Now(), hostname: hostname}
	n := min(offset, 256)
	r.boundary = make([]byte, n, 512)
	if n != 0 {
		if _, err := f.ReadAt(r.boundary, offset-n); err != nil {
			f.Close()
			return source.Activation{}, err
		}
	}
	a.mu.Lock()
	a.run = r
	a.mu.Unlock()
	go r.read()
	// The configured Falco witness rule must report this newly opened private
	// file through its actual syscall JSON channel after subscription starts.
	probe, err := os.Open(path)
	if err != nil {
		return source.Activation{}, err
	}
	probe.Close()
	select {
	case <-ctx.Done():
		return source.Activation{}, fmt.Errorf("Falco fresh metrics and safe witness not received: %w", ctx.Err())
	case <-r.joined:
		return source.Activation{}, errors.New("Falco reader exited during verification")
	case <-r.ready:
		r.mu.Lock()
		lost := r.loss
		r.mu.Unlock()
		if lost != 0 {
			return source.Activation{}, errors.New("Falco lost evidence during attachment verification")
		}
		return source.Activation{Evidence: "fresh Falco kernel metrics and safe open witness received through verified JSON schema; supplemental alerts only", Done: r.done}, nil
	}
}
func (a *Adapter) Health(ctx context.Context) (source.Health, error) {
	if err := ctx.Err(); err != nil {
		return source.Health{}, err
	}
	a.mu.Lock()
	r := a.run
	a.mu.Unlock()
	if r == nil {
		return source.Health{}, errors.New("Falco reader stopped")
	}
	select {
	case <-r.joined:
		return source.Health{}, errors.New("Falco reader exited")
	default:
	}
	if r.path != "" {
		f, err := openTrusted(r.path)
		if err != nil {
			return source.Health{}, err
		}
		f.Close()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	fresh := r.metrics != nil && !r.metricsAt.After(now.Add(time.Second)) && now.Sub(r.metricsAt) < FreshFor && now.Sub(r.metricsReceived) < FreshFor
	h := source.Health{CheckedAt: now, Healthy: fresh && r.witnessed && r.loss == 0, SensorLoss: r.loss}
	if !fresh {
		h.Reason = "Falco kernel/output metrics missing or stale"
	} else if r.loss != 0 {
		h.Reason = "Falco loss or source restart; operator reprobe required"
	}
	return h, nil
}
func (a *Adapter) Stop(ctx context.Context) error {
	if err := a.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-a.gate }()
	a.mu.Lock()
	r := a.run
	a.mu.Unlock()
	if r == nil {
		return nil
	}
	r.stopOnce.Do(func() { close(r.stop) })
	select {
	case <-r.joined:
	case <-ctx.Done():
		return ctx.Err()
	}
	a.mu.Lock()
	if a.run == r {
		a.run = nil
	}
	a.mu.Unlock()
	return nil
}
func (r *run) gap(n uint64) {
	r.mu.Lock()
	r.loss += n
	loss := r.loss
	r.mu.Unlock()
	r.emit(source.Observation{Kind: "source.loss", Result: "observed", SensorLoss: loss})
}
func (r *run) accept(data []byte) {
	frame, err := Decode(data)
	if err != nil {
		r.gap(1)
		return
	}
	now := time.Now()
	if frame.Hostname != r.hostname || frame.Time.After(now.Add(time.Second)) || now.Sub(frame.Time) >= FreshFor {
		r.gap(1)
		return
	}
	if frame.Metrics != nil {
		m := frame.Metrics
		r.mu.Lock()
		previous := r.metrics
		invalid := previous != nil && (!frame.Time.After(r.metricsAt) || previous.StartNS != m.StartNS || previous.BootNS != m.BootNS || previous.Engine != m.Engine || previous.Version != m.Version || m.KernelDrops < r.lastKernel || m.OutputDrops < r.lastOutput)
		var delta uint64
		if previous == nil {
			r.baselineKernel = m.KernelDrops
			r.baselineOutput = m.OutputDrops
		} else if !invalid {
			delta = (m.KernelDrops - r.lastKernel) + (m.OutputDrops - r.lastOutput)
		}
		r.metrics = m
		r.metricsAt = frame.Time
		r.metricsReceived = now
		r.lastKernel = m.KernelDrops
		r.lastOutput = m.OutputDrops
		ready := r.witnessed
		r.mu.Unlock()
		if invalid {
			r.gap(1)
		} else if delta != 0 {
			r.gap(delta)
		}
		if ready {
			r.readyOnce.Do(func() { close(r.ready) })
		}
		return
	}
	o := frame.Observation
	if frame.Rule == WitnessRule && o.PID == os.Getpid() && o.RawPath == r.witness && !frame.Time.Before(r.witnessAt) && o.Payload["direction"] != ">" && o.Result == "succeeded" && (o.Payload["syscall"] == "openat" || o.Payload["syscall"] == "open") {
		r.mu.Lock()
		r.witnessed = true
		ready := r.metrics != nil
		r.mu.Unlock()
		if ready {
			r.readyOnce.Do(func() { close(r.ready) })
		}
		return
	}
	if !r.emit(o) {
		r.gap(1)
	}
}
func (r *run) read() {
	var terminal error
	defer func() { r.file.Close(); r.done <- terminal; close(r.joined) }()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	pending := make([]byte, 0, MaxFrameBytes)
	buffer := make([]byte, 16<<10)
	for {
		select {
		case <-r.stop:
			return
		case <-ticker.C:
		}
		info, err := os.Lstat(r.path)
		if err != nil || !os.SameFile(r.info, info) || info.Size() < r.offset || checkBoundary(r.file, r.offset, r.boundary) != nil {
			r.gap(1)
			terminal = errors.New("Falco output replaced, truncated or unavailable; reprobe required")
			return
		}
		// Bound each drain so a continuously growing file cannot starve Stop.
		for reads := 0; reads < 64; reads++ {
			n, err := r.file.Read(buffer)
			r.offset += int64(n)
			if n >= 256 {
				r.boundary = append(r.boundary[:0], buffer[n-256:n]...)
			} else if n != 0 {
				r.boundary = append(r.boundary, buffer[:n]...)
				if len(r.boundary) > 256 {
					copy(r.boundary, r.boundary[len(r.boundary)-256:])
					r.boundary = r.boundary[:256]
				}
			}
			pending = append(pending, buffer[:n]...)
			for {
				at := bytes.IndexByte(pending, '\n')
				if at < 0 {
					break
				}
				if at > MaxFrameBytes {
					r.gap(1)
					terminal = errors.New("Falco JSON line exceeds budget")
					return
				}
				if at != 0 {
					r.accept(pending[:at])
				}
				pending = pending[at+1:]
			}
			if len(pending) > MaxFrameBytes {
				r.gap(1)
				terminal = errors.New("Falco incomplete JSON line exceeds budget")
				return
			}
			if err != nil && !errors.Is(err, io.EOF) {
				terminal = err
				return
			}
			if n == 0 || errors.Is(err, io.EOF) {
				break
			}
			select {
			case <-r.stop:
				return
			default:
			}
		}
	}
}

// An append boundary detects copytruncate even when the writer has already
// grown the same inode past the old offset between polls.
func checkBoundary(file *os.File, offset int64, boundary []byte) error {
	if len(boundary) == 0 {
		return nil
	}
	var buffer [256]byte
	if _, err := file.ReadAt(buffer[:len(boundary)], offset-int64(len(boundary))); err != nil {
		return err
	}
	if !bytes.Equal(boundary, buffer[:len(boundary)]) {
		return errors.New("Falco append boundary changed")
	}
	return nil
}

// Each path component must be a root-owned, non-writable directory, with no
// symlinks. A rootless workload cannot replace the file or its ancestors.
func openTrusted(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("Falco output must be a clean absolute path")
	}
	parent, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { unix.Close(parent) }()
	parts := bytes.Split([]byte(path[1:]), []byte{'/'})
	for i, part := range parts {
		flags := unix.O_CLOEXEC | unix.O_NOFOLLOW
		if i != len(parts)-1 {
			flags |= unix.O_PATH | unix.O_DIRECTORY
		} else {
			flags |= unix.O_RDONLY | unix.O_NONBLOCK
		}
		fd, err := unix.Openat(parent, string(part), flags, 0)
		if err != nil {
			return nil, err
		}
		var st unix.Stat_t
		err = unix.Fstat(fd, &st)
		regular := i != len(parts)-1 || st.Mode&unix.S_IFMT == unix.S_IFREG
		if err != nil || st.Uid != 0 || st.Mode&0022 != 0 || !regular {
			unix.Close(fd)
			return nil, errors.New("Falco output requires root-owned, non-writable, symlink-free path and regular file")
		}
		if i == len(parts)-1 {
			return os.NewFile(uintptr(fd), path), nil
		}
		unix.Close(parent)
		parent = fd
	}
	return nil, errors.New("Falco output path missing file")
}
