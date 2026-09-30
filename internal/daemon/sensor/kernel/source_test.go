package kernel

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
)

// Replays the binary ring ABI through the production reader/decoder path. This
// measures userspace adapter throughput, not the privileged kernel producer.
type replayTransport struct {
	frames chan []byte
	closed chan struct{}
	once   sync.Once
	loss   atomic.Uint64
	verify atomic.Bool
}

func newReplay() *replayTransport {
	r := &replayTransport{frames: make(chan []byte, 128), closed: make(chan struct{})}
	r.verify.Store(true)
	return r
}
func (r *replayTransport) Read() ([]byte, error) {
	select {
	case b := <-r.frames:
		return b, nil
	case <-r.closed:
		return nil, os.ErrClosed
	case <-time.After(10 * time.Millisecond):
		return nil, os.ErrDeadlineExceeded
	}
}
func (r *replayTransport) Loss() (uint64, error) { return r.loss.Load(), nil }
func (r *replayTransport) Verify(ctx context.Context, _ func() []Record) (string, error) {
	if !r.verify.Load() {
		return "", errors.New("safe event absent")
	}
	return "replayed safe witness", ctx.Err()
}
func (r *replayTransport) Close() error { r.once.Do(func() { close(r.closed) }); return nil }

type replayBackend struct {
	r     *replayTransport
	clock ClockSample
}

func (b replayBackend) Probe(context.Context) error             { return nil }
func (b replayBackend) Open(context.Context) (Transport, error) { return b.r, nil }
func (b replayBackend) Clock() (ClockSample, error)             { return b.clock, nil }
func wait(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatal("state did not settle")
		}
		time.Sleep(time.Millisecond)
	}
}
func TestKernelAdapterLossFieldFailureAndReaderExitDisarm(t *testing.T) {
	for _, kind := range []string{"ring overflow", "missing fields", "counter reset", "reader exit"} {
		t.Run(kind, func(t *testing.T) {
			transport := newReplay()
			clock := ClockSample{BootNS: 100000000000, Wall: time.Now()}
			adapter := NewWithBackend(replayBackend{transport, clock})
			supervisor := source.New(source.Options{HealthInterval: 20 * time.Millisecond, CallTimeout: time.Second})
			if err := supervisor.Register(adapter); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- supervisor.Run(ctx) }()
			go func() {
				for {
					if _, err := supervisor.Next(ctx); err != nil {
						return
					}
				}
			}()
			t.Cleanup(func() {
				cancel()
				if err := <-done; err != nil {
					t.Error(err)
				}
			})
			wait(t, func() bool { return supervisor.StatusFor("ebpf").Healthy })
			switch kind {
			case "ring overflow":
				transport.loss.Store(10)
			case "missing fields":
				r := sampleRecord()
				r.Start = 0
				transport.frames <- bytesOf(t, r)
			case "counter reset":
				transport.loss.Store(3)
				wait(t, func() bool { return supervisor.StatusFor("ebpf").SensorLoss == 3 })
				transport.loss.Store(0)
			case "reader exit":
				transport.Close()
			}
			wait(t, func() bool { return !supervisor.StatusFor("ebpf").Healthy })
			if kind == "counter reset" {
				wait(t, func() bool { return supervisor.StatusFor("ebpf").SensorLoss == 4 })
			}
			for _, coverage := range supervisor.Coverage(source.Target{StoreID: "mine", AttributionReady: true}) {
				if coverage.Met(source.Event) {
					t.Fatal("loss kept event coverage armed")
				}
			}
			if kind != "reader exit" {
				time.Sleep(50 * time.Millisecond)
				if supervisor.StatusFor("ebpf").Healthy {
					t.Fatal("healthy witness erased loss without reprobe")
				}
			}
		})
	}
}
func TestKernelSafeWitnessRequiredBeforeActivation(t *testing.T) {
	r := newReplay()
	r.verify.Store(false)
	a := NewWithBackend(replayBackend{r, ClockSample{BootNS: 1, Wall: time.Now()}})
	activation, err := a.Start(t.Context(), func(source.Observation) bool { return true })
	if err == nil || activation.Done != nil {
		t.Fatal("unverified attachment became active")
	}
	if err := a.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
}

type watchedTransport struct {
	*replayTransport
	objects    []Object
	installErr error
}

func (t *watchedTransport) SetObjects(ctx context.Context, objects []Object) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.installErr != nil {
		return t.installErr
	}
	t.objects = append([]Object(nil), objects...)
	return nil
}

type watchedBackend struct{ latest *watchedTransport }

func (b *watchedBackend) Probe(context.Context) error { return nil }
func (b *watchedBackend) Clock() (ClockSample, error) {
	return ClockSample{BootNS: 100000000000, Wall: time.Now()}, nil
}
func (b *watchedBackend) Open(context.Context) (Transport, error) {
	b.latest = &watchedTransport{replayTransport: newReplay()}
	return b.latest, nil
}
func TestKernelObjectWatchSetIsOwnedBoundedAndSurvivesReprobe(t *testing.T) {
	b := &watchedBackend{}
	a := NewWithBackend(b)
	objects := []Object{{Device: 1, Inode: 2}}
	if err := a.SetObjects(t.Context(), objects); err != nil {
		t.Fatal(err)
	}
	objects[0].Inode = 999
	if _, err := a.Start(t.Context(), func(source.Observation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := a.Stop(ctx); err != nil {
			t.Error(err)
		}
	})
	if b.latest.objects[0].Inode != 2 {
		t.Fatal("caller mutated trusted watch set")
	}
	if err := a.SetObjects(t.Context(), []Object{{Device: 3, Inode: 4}}); err != nil {
		t.Fatal(err)
	}
	b.latest.installErr = errors.New("atomic table update failed")
	if err := a.SetObjects(t.Context(), []Object{{Device: 5, Inode: 6}}); err == nil {
		t.Fatal("failed watch set published")
	}
	if err := a.SetObjects(t.Context(), make([]Object, 1025)); err == nil {
		t.Fatal("unbounded watch set admitted")
	}
	if err := a.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Start(t.Context(), func(source.Observation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if b.latest.objects[0] != (Object{Device: 3, Inode: 4}) {
		t.Fatal("reprobe installed failed or stale watch set")
	}
}
func TestKernelLifecycleWaitHonorsDeadline(t *testing.T) {
	a := NewWithBackend(replayBackend{})
	a.gate <- struct{}{}
	defer func() { <-a.gate }()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if err := a.Stop(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("stop ignored lifecycle deadline: %v", err)
	}
	if _, err := a.Start(ctx, func(source.Observation) bool { return true }); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("start ignored expiry: %v", err)
	}
	if err := a.SetObjects(ctx, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("object install ignored expiry: %v", err)
	}
}

type compatReplay struct {
	*replayTransport
	compat atomic.Uint64
}

func (r *compatReplay) LossCounters() (LossCounters, error) {
	return LossCounters{Evidence: r.loss.Load(), Compat: r.compat.Load()}, nil
}

type compatBackend struct{ r *compatReplay }

func (b compatBackend) Probe(context.Context) error             { return nil }
func (b compatBackend) Open(context.Context) (Transport, error) { return b.r, nil }
func (b compatBackend) Clock() (ClockSample, error) {
	return ClockSample{BootNS: 100000000000, Wall: time.Now()}, nil
}

func TestKernelCompatReasonSurvivesNotificationHealthAndCounterReset(t *testing.T) {
	r := &compatReplay{replayTransport: newReplay()}
	a := NewWithBackend(compatBackend{r})
	s := source.New(source.Options{HealthInterval: 20 * time.Millisecond, CallTimeout: time.Second})
	if err := s.Register(a); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	go func() {
		for {
			if _, err := s.Next(ctx); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	wait(t, func() bool { return s.StatusFor("ebpf").Healthy })
	r.compat.Store(2)
	wait(t, func() bool {
		status := s.StatusFor("ebpf")
		return !status.Healthy && status.SensorLoss == 2 && strings.Contains(status.Reason, "host compat ABI")
	})
	r.verify.Store(false)
	h, err := a.Health(t.Context())
	if err != nil || h.Healthy || h.Reason != compatReason {
		t.Fatalf("compat reason replaced by failed witness: %+v %v", h, err)
	}
	r.loss.Store(3)
	wait(t, func() bool {
		status := s.StatusFor("ebpf")
		return status.SensorLoss == 5 && strings.Contains(status.Reason, "also kernel event loss")
	})
	r.compat.Store(0)
	wait(t, func() bool { return s.StatusFor("ebpf").SensorLoss == 6 })
	status := s.StatusFor("ebpf")
	if status.Healthy || !strings.Contains(status.Reason, "reprobe cannot recover while compat traffic continues") {
		t.Fatalf("compat reset erased diagnostic: %+v", status)
	}
}

func TestKernelCompatLossNotificationIsImmediateAndDistinct(t *testing.T) {
	r := &compatReplay{replayTransport: newReplay()}
	a := NewWithBackend(compatBackend{r})
	observations := make(chan source.Observation, 4)
	if _, err := a.Start(t.Context(), func(o source.Observation) bool { observations <- o; return true }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := a.Stop(ctx); err != nil {
			t.Error(err)
		}
	})
	r.compat.Store(7)
	select {
	case o := <-observations:
		if o.Kind != "source.loss" || o.SensorLoss != 7 || o.LossReason != compatReason {
			t.Fatalf("unclassified loss notification: %+v", o)
		}
	case <-time.After(time.Second):
		t.Fatal("reader did not promptly report compat traffic")
	}
}
