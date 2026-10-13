// Package kernel implements the native host event source. Kernel record evidence
// is independently checked by the daemon's identity and rule layers.
package kernel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
)

// Transport owns an attachment session, including its ring and loss counters.
// Verify must generate and receive new, independently measurable safe events.
// It may inspect the bounded recent record window; receiving old events never
// constitutes a new liveness check. Close interrupts Read.
type Transport interface {
	Read() ([]byte, error)
	Loss() (uint64, error)
	Verify(context.Context, func() []Record) (string, error)
	Close() error
}

// Classified records stay in the liveness window and never reach attribution,
// rule evaluation or delivery. Classification must use measured self identities.
type witnessFilter interface{ KeepWitness(Record) bool }

type LossCounters struct{ Evidence, Compat uint64 }
type counterTransport interface{ LossCounters() (LossCounters, error) }

const compatReason = "host compat ABI traffic observed (ia32/x32/int80); native syscall coverage unsupported; reprobe cannot recover while compat traffic continues"
const evidenceReason = "kernel event loss or missing evidence; operator reprobe required"

type Backend interface {
	Probe(context.Context) error
	Open(context.Context) (Transport, error)
	Clock() (ClockSample, error)
}

type Adapter struct {
	backend Backend
	gate    chan struct{}
	mu      sync.Mutex
	session *session
	objects []Object
}

// Object IDs come from a trusted host registry. Registering an ID never proves
// that it is host-only or a canary, and never grants an action capability.
type Object struct{ Device, Inode uint64 }
type ObjectTransport interface {
	SetObjects(context.Context, []Object) error
}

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

// SetObjects replaces a bounded resolved-inode watch set atomically. The same
// set is installed on reprobe. Callers publish registry proof only after this
// returns, and retain old rotating canaries in the set during their lease.
func (a *Adapter) SetObjects(ctx context.Context, objects []Object) error {
	if len(objects) > 1024 {
		return errors.New("kernel object watch limit reached")
	}
	for _, o := range objects {
		if o.Device == 0 || o.Inode == 0 {
			return errors.New("object watch requires resolved device and inode")
		}
	}
	if err := a.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-a.gate }()
	a.mu.Lock()
	s := a.session
	a.mu.Unlock()
	if s != nil {
		t, ok := s.transport.(ObjectTransport)
		if !ok {
			return errors.New("kernel transport cannot watch resolved objects")
		}
		if err := t.SetObjects(ctx, objects); err != nil {
			return err
		}
	}
	a.objects = slices.Clone(objects)
	return nil
}

type session struct {
	transport              Transport
	emit                   source.Emit
	done                   chan error
	joined                 chan struct{}
	mu                     sync.Mutex
	lossMu                 sync.Mutex
	records                [128]Record
	next, count            int
	loss, compat, rejected uint64
	nativeLast             LossCounters
	rejectedLast           uint64
	clock                  ClockSample
}

func New() *Adapter { return NewWithBackend(nativeBackend{}) }

// NewWithBackend supports alternate ring transports and deterministic replay
// tests. Production uses New; the backend is trusted host code, never a client.
func NewWithBackend(b Backend) *Adapter { return &Adapter{backend: b, gate: make(chan struct{}, 1)} }
func (*Adapter) Name() string           { return "ebpf" }
func Capabilities() []source.Capability {
	var caps []source.Capability
	for _, o := range []string{source.EventTime, source.Processes, source.Namespaces, source.Denials, source.Canary} {
		caps = append(caps, source.Capability{Objective: o, Mode: source.Event, NeedsAttribution: true})
	}
	return caps
}
func (a *Adapter) Probe(ctx context.Context) (source.Probe, error) {
	p := source.Probe{Capabilities: Capabilities()}
	if err := a.backend.Probe(ctx); err != nil {
		p.Reason = err.Error()
		return p, nil
	}
	p.Available = true
	p.Scope.Host = true
	return p, nil
}
func (a *Adapter) Start(ctx context.Context, emit source.Emit) (source.Activation, error) {
	if err := a.acquire(ctx); err != nil {
		return source.Activation{}, err
	}
	defer func() { <-a.gate }()
	if a.session != nil {
		return source.Activation{}, errors.New("kernel session already running")
	}
	clock, err := a.backend.Clock()
	if err != nil {
		return source.Activation{}, err
	}
	transport, err := a.backend.Open(ctx)
	if err != nil {
		return source.Activation{}, err
	}
	if t, ok := transport.(ObjectTransport); ok {
		if err := t.SetObjects(ctx, a.objects); err != nil {
			transport.Close()
			return source.Activation{}, err
		}
	} else if len(a.objects) != 0 {
		transport.Close()
		return source.Activation{}, errors.New("kernel transport cannot install object watch set")
	}
	s := &session{transport: transport, emit: emit, done: make(chan error, 1), joined: make(chan struct{}), clock: clock}
	a.mu.Lock()
	a.session = s
	a.mu.Unlock()
	go s.read()
	evidence, err := transport.Verify(ctx, s.snapshot)
	if err == nil {
		_, err = s.sampleLoss()
	}
	if err == nil {
		s.mu.Lock()
		lost := s.loss
		s.mu.Unlock()
		if lost != 0 {
			err = errors.New(s.reason())
		}
	}
	if err != nil {
		return source.Activation{}, err
	} // supervisor Stop joins failed attachment too
	select {
	case <-s.joined:
		return source.Activation{}, errors.New("kernel reader exited during attachment")
	default:
	}
	return source.Activation{Evidence: evidence, Done: s.done}, nil
}
func (a *Adapter) Health(ctx context.Context) (source.Health, error) {
	if err := a.acquire(ctx); err != nil {
		return source.Health{}, err
	}
	defer func() { <-a.gate }()
	a.mu.Lock()
	s := a.session
	a.mu.Unlock()
	if s == nil {
		return source.Health{}, errors.New("kernel source is stopped")
	}
	select {
	case <-s.joined:
		return source.Health{}, errors.New("kernel reader exited")
	default:
	}
	// A known gap cannot be repaired by a fresh witness. Report its specific
	// cause even if a busy mixed-ABI host would also delay the witness.
	loss, err := s.sampleLoss()
	if err != nil {
		return source.Health{}, err
	}
	if loss != 0 {
		return source.Health{Healthy: false, CheckedAt: time.Now(), SensorLoss: loss, Reason: s.reason()}, nil
	}
	if _, err := s.transport.Verify(ctx, s.snapshot); err != nil {
		return source.Health{}, err
	}
	loss, err = s.sampleLoss()
	if err != nil {
		return source.Health{}, err
	}
	clock, err := a.backend.Clock()
	if err != nil {
		return source.Health{}, err
	}
	s.mu.Lock()
	s.clock = clock
	s.mu.Unlock()
	h := source.Health{Healthy: loss == 0, CheckedAt: time.Now(), SensorLoss: loss}
	if loss != 0 {
		h.Reason = s.reason()
	}
	return h, nil
}
func (a *Adapter) Stop(ctx context.Context) error {
	if err := a.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-a.gate }()
	a.mu.Lock()
	s := a.session
	a.mu.Unlock()
	if s == nil {
		return nil
	}
	err := s.transport.Close()
	select {
	case <-s.joined:
	case <-ctx.Done():
		return errors.Join(err, ctx.Err())
	}
	a.mu.Lock()
	if a.session == s {
		a.session = nil
	}
	a.mu.Unlock()
	return err
}
func (s *session) snapshot() []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := make([]Record, s.count)
	for i := range result {
		result[i] = s.records[(s.next-s.count+i+len(s.records))%len(s.records)]
	}
	return result
}
func (s *session) sampleLoss() (uint64, error) {
	s.lossMu.Lock()
	defer s.lossMu.Unlock()
	var counters LossCounters
	var err error
	if t, ok := s.transport.(counterTransport); ok {
		counters, err = t.LossCounters()
	} else {
		counters.Evidence, err = s.transport.Loss()
	}
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	delta := s.rejected - s.rejectedLast
	change := func(now, before uint64) uint64 {
		if now < before {
			return 1
		} // A reset cannot erase a gap.
		return now - before
	}
	compatDelta := change(counters.Compat, s.nativeLast.Compat)
	delta += change(counters.Evidence, s.nativeLast.Evidence) + compatDelta
	s.compat += compatDelta
	s.nativeLast, s.rejectedLast = counters, s.rejected
	changed := delta != 0
	s.loss += delta
	count := s.loss
	s.mu.Unlock()
	if changed {
		s.emit(source.Observation{Kind: "source.loss", Result: "observed", SensorLoss: count, LossReason: s.reason()})
	}
	return count, nil
}
func (s *session) reason() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.compat != 0 {
		if s.loss > s.compat {
			return compatReason + "; also " + evidenceReason
		}
		return compatReason
	}
	return evidenceReason
}
func (s *session) read() {
	var terminal error
	defer func() { s.done <- terminal; close(s.joined) }()
	poll := time.Now()
	for {
		if time.Since(poll) >= 100*time.Millisecond {
			if _, err := s.sampleLoss(); err != nil {
				terminal = fmt.Errorf("read kernel loss counters: %w", err)
				return
			}
			poll = time.Now()
		}
		data, err := s.transport.Read()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil {
			if !errors.Is(err, os.ErrClosed) {
				terminal = err
			}
			return
		}
		s.mu.Lock()
		clock := s.clock
		s.mu.Unlock()
		record, obs, err := Decode(data, clock)
		if err != nil {
			s.mu.Lock()
			s.rejected++
			s.mu.Unlock()
			if _, err := s.sampleLoss(); err != nil {
				terminal = err
				return
			}
			continue
		}
		keep := true
		if filter, ok := s.transport.(witnessFilter); ok {
			keep = filter.KeepWitness(record)
		}
		if keep {
			s.mu.Lock()
			s.records[s.next] = record
			s.next = (s.next + 1) % len(s.records)
			if s.count < len(s.records) {
				s.count++
			}
			s.mu.Unlock()
			if _, internal := s.transport.(witnessFilter); internal {
				continue
			}
		}
		// getpid records exist only for the daemon's active liveness test.
		if record.Kind == 4 && record.Syscall == 39 {
			continue
		}
		if !s.emit(obs) {
			s.mu.Lock()
			s.rejected++
			s.mu.Unlock()
		}
	}
}
