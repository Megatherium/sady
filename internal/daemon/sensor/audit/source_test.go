package audit

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
)

type input struct {
	messages []Message
	err      error
}
type fakeTransport struct {
	input  chan input
	closed atomic.Bool
}

func (t *fakeTransport) Read(ctx context.Context) ([]Message, error) {
	select {
	case in := <-t.input:
		return in.messages, in.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (t *fakeTransport) Close() error { t.closed.Store(true); return nil }

type fakeBackend struct {
	mu             sync.Mutex
	state          State
	transport      *fakeTransport
	added, deleted [][]byte
	failAdd        int
	failDelete     bool
	witness        bool
	witnessCalls   int
	locked         bool
}

func (b *fakeBackend) LockManaged(ctx context.Context) (func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.locked {
		return nil, syscall.EWOULDBLOCK
	}
	b.locked = true
	return func() error {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.locked = false
		return nil
	}, nil
}

func fixture() *fakeBackend {
	return &fakeBackend{state: State{Enabled: 1, PID: 22, BacklogLimit: 64}, transport: &fakeTransport{input: make(chan input, 128)}, witness: true}
}
func (b *fakeBackend) Probe(ctx context.Context, manage bool) (State, error) {
	s, err := b.Snapshot(ctx)
	if err != nil {
		return s, err
	}
	if s.Enabled == 0 || manage && s.Enabled != 1 {
		return s, errors.New("audit disabled/immutable")
	}
	return s, validatePolicy(s.Rules, manage)
}
func (b *fakeBackend) Snapshot(ctx context.Context) (State, error) {
	if err := ctx.Err(); err != nil {
		return State{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.state
	s.Rules = nil
	for _, rule := range b.state.Rules {
		s.Rules = append(s.Rules, append([]byte(nil), rule...))
	}
	return s, nil
}
func (b *fakeBackend) Open(context.Context) (Transport, error) { return b.transport, nil }
func (b *fakeBackend) Witness(ctx context.Context, value string) error {
	b.mu.Lock()
	b.witnessCalls++
	enabled := b.witness
	b.mu.Unlock()
	if enabled {
		select {
		case b.transport.input <- input{messages: []Message{message(userMessage, fmt.Sprintf("pid=%d uid=%d msg='%s'", os.Getpid(), os.Getuid(), value))}}:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}
func (b *fakeBackend) ChangeRule(ctx context.Context, add bool, rule []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.locked {
		return errors.New("audit mutation without management lock")
	}
	if add {
		b.added = append(b.added, append([]byte(nil), rule...))
		b.state.Rules = append(b.state.Rules, append([]byte(nil), rule...))
		if len(b.added) == b.failAdd {
			return context.DeadlineExceeded
		} // installed, ACK lost
		return nil
	}
	if b.failDelete {
		return syscall.EPERM
	}
	b.deleted = append(b.deleted, append([]byte(nil), rule...))
	for i, r := range b.state.Rules {
		if bytes.Equal(r, rule) {
			b.state.Rules = append(b.state.Rules[:i], b.state.Rules[i+1:]...)
			return nil
		}
	}
	return syscall.ENOENT
}
func cleanup(t *testing.T, a *Adapter) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := a.Stop(ctx); err != nil {
			t.Error(err)
		}
	})
}
func TestAuditOwnedRulesPartialInstallAndExactRollback(t *testing.T) {
	for _, fail := range []int{0, 2} {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			b := fixture()
			operator, err := ownedRules("sady_operator")
			if err != nil {
				t.Skip(err)
			}
			b.state.Rules = [][]byte{operator[0]}
			b.failAdd = fail
			a := NewWithBackend(b, true)
			_, err = a.Start(t.Context(), func(source.Observation) bool { return true })
			if (err != nil) != (fail != 0) {
				t.Fatalf("start failure: %v", err)
			}
			if err := a.Stop(t.Context()); err != nil {
				t.Fatal(err)
			}
			if len(b.state.Rules) != 1 || !bytes.Equal(b.state.Rules[0], operator[0]) {
				t.Fatal("operator rule changed or owned rule retained")
			}
			if len(b.deleted) != len(b.added) {
				t.Fatal("lost ACK orphaned installed rule")
			}
			for _, r := range b.deleted {
				if bytes.Equal(r, operator[0]) {
					t.Fatal("deleted operator-owned sady key")
				}
			}
		})
	}
}
func TestAuditManageRefusesImmutableAndNeverPolicies(t *testing.T) {
	for _, kind := range []string{"immutable", "never", "disabled"} {
		t.Run(kind, func(t *testing.T) {
			b := fixture()
			switch kind {
			case "immutable":
				b.state.Enabled = 2
			case "disabled":
				b.state.Enabled = 0
			case "never":
				r, _ := ownedRules("operator")
				binary.NativeEndian.PutUint32(r[0][4:], 0)
				b.state.Rules = [][]byte{r[0]}
			}
			a := NewWithBackend(b, true)
			if _, err := a.Start(t.Context(), func(source.Observation) bool { return true }); err == nil {
				t.Fatal("operator policy overridden")
			}
			if len(b.added) != 0 || len(b.deleted) != 0 {
				t.Fatal("mutation before safe policy probe")
			}
		})
	}
}
func TestAuditRollbackFailureRemainsRetryableAndVisible(t *testing.T) {
	b := fixture()
	a := NewWithBackend(b, true)
	if _, err := a.Start(t.Context(), func(source.Observation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	b.failDelete = true
	if err := a.Stop(t.Context()); err == nil || !strings.Contains(err.Error(), "remain installed") {
		t.Fatalf("cleanup failure hidden: %v", err)
	}
	if !b.locked {
		t.Fatal("failed rollback released management lock")
	}
	if _, err := NewWithBackend(b, true).Start(t.Context(), func(source.Observation) bool { return true }); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("other manager admitted during failed rollback: %v", err)
	}
	if _, err := a.Start(t.Context(), func(source.Observation) bool { return true }); err == nil {
		t.Fatal("second session adopted uncleared rules")
	}
	b.failDelete = false
	if err := a.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(b.state.Rules) != 0 {
		t.Fatal("cleanup retry failed")
	}
	if b.locked {
		t.Fatal("successful rollback retained management lock")
	}
}
func TestAuditObserveDoesNotMutateAndWitnessStaysInternal(t *testing.T) {
	b := fixture()
	b.state.Enabled = 2
	a := NewWithBackend(b, false)
	cleanup(t, a)
	observations := make(chan source.Observation, 8)
	if _, err := a.Start(t.Context(), func(o source.Observation) bool { observations <- o; return true }); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		h, err := a.Health(t.Context())
		if err != nil || !h.Healthy || !strings.Contains(h.Reason, "immutable=true") {
			t.Fatalf("observe: %+v %v", h, err)
		}
	}
	b.transport.input <- input{messages: []Message{message(avcRecord, `apparmor="DENIED" operation="mount" pid=42`)}}
	select {
	case o := <-observations:
		if o.Kind != "denial" || o.PID != 42 || o.PIDStartTicks != 0 {
			t.Fatalf("witness leaked or process proof invented: %+v", o)
		}
	case <-time.After(time.Second):
		t.Fatal("denial not received")
	}
	if len(b.added)+len(b.deleted) != 0 || len(observations) != 0 {
		t.Fatal("observe mutated policy or witness escaped")
	}
	p, err := a.Probe(t.Context())
	if err != nil || len(p.Capabilities) != 0 || p.Scope.Host {
		t.Fatal("audit records acquired attributable coverage")
	}
}
func TestAuditLossAndPolicyChangesStayDegraded(t *testing.T) {
	for _, kind := range []string{"lost", "reset", "backlog", "rules", "enabled", "auditd", "rate", "overflow", "malformed", "policy event", "lsm status", "stale", "reader failure"} {
		t.Run(kind, func(t *testing.T) {
			b := fixture()
			b.state.Lost = 3
			a := NewWithBackend(b, false)
			cleanup(t, a)
			observations := make(chan source.Observation, 16)
			if _, err := a.Start(t.Context(), func(o source.Observation) bool { observations <- o; return true }); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "lost":
				b.state.Lost = 5
			case "reset":
				b.state.Lost = 0
			case "backlog":
				b.state.Backlog = 64
			case "rules":
				rules, _ := ownedRules("operator")
				b.state.Rules = rules
			case "enabled":
				b.state.Enabled = 0
			case "auditd":
				b.state.PID++
			case "rate":
				b.state.RateLimit++
			case "overflow":
				b.transport.input <- input{err: syscall.ENOBUFS}
			case "malformed":
				b.transport.input <- input{messages: []Message{{Type: avcRecord, Data: []byte("broken")}}}
			case "policy event":
				b.transport.input <- input{messages: []Message{message(configChange, `key="operator" res=1`)}}
			case "lsm status":
				b.transport.input <- input{messages: []Message{message(avcRecord, `apparmor="STATUS" operation="profile_replace"`)}}
			case "stale":
				b.transport.input <- input{messages: []Message{{Type: avcRecord, Data: []byte(`audit(1000.000:1): apparmor="DENIED" pid=42`)}}}
			case "reader failure":
				b.transport.input <- input{err: errors.New("reader failed")}
			}
			if kind == "overflow" || kind == "malformed" || kind == "policy event" || kind == "lsm status" || kind == "stale" || kind == "reader failure" {
				select {
				case o := <-observations:
					if o.Kind != "source.loss" || o.SensorLoss == 0 {
						t.Fatal("missing immediate loss")
					}
				case <-time.After(time.Second):
					t.Fatal("reader gap not reported")
				}
			}
			h, err := a.Health(t.Context())
			if err == nil && (h.Healthy || h.SensorLoss == 0) {
				t.Fatalf("gap armed source: %+v", h)
			}
			b.witness = false // an incomplete new witness must not hide a known cause
			if h, err := a.Health(t.Context()); err == nil && h.Healthy {
				t.Fatal("fresh sample erased sticky gap")
			}
		})
	}
}
func TestAuditSafeWitnessAndLifecycleDeadlines(t *testing.T) {
	b := fixture()
	b.witness = false
	a := NewWithBackend(b, false)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := a.Start(ctx, func(source.Observation) bool { return true }); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("absent witness admitted: %v", err)
	}
	if err := a.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	a.gate <- struct{}{}
	defer func() { <-a.gate }()
	if err := a.Stop(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("stop gate ignored deadline")
	}
}

func TestAuditWitnessCadenceAndExpiredDelivery(t *testing.T) {
	b := fixture()
	b.state.RateLimit = 10
	a := NewWithBackend(b, false)
	cleanup(t, a)
	now := time.Now()
	a.clock = func() time.Time { return now }
	var losses []source.Observation
	if _, err := a.Start(t.Context(), func(o source.Observation) bool { losses = append(losses, o); return true }); err != nil {
		t.Fatal(err)
	}
	firstWitness := now
	// The supervisor's normal cadence must not write a witness each tick.
	for tick := 1; tick < 180; tick++ {
		now = firstWitness.Add(time.Duration(tick) * 5 * time.Second)
		h, err := a.Health(t.Context())
		if err != nil || !h.Healthy || !strings.Contains(h.Reason, "witness_at="+firstWitness.UTC().Format(time.RFC3339Nano)) {
			t.Fatalf("cached witness status: %+v %v", h, err)
		}
	}
	if b.witnessCalls != 1 {
		t.Fatalf("wrote %d witnesses before expiry", b.witnessCalls)
	}
	now = firstWitness.Add(witnessInterval)
	if h, err := a.Health(t.Context()); err != nil || !h.Healthy || b.witnessCalls != 2 {
		t.Fatalf("due witness not refreshed: %+v %v calls=%d", h, err, b.witnessCalls)
	}
	b.witness = false
	now = now.Add(witnessInterval)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	h, err := a.Health(ctx)
	if err != nil || h.Healthy || h.SensorLoss == 0 || !strings.Contains(h.Reason, "rate_limit=10") || !strings.Contains(h.Reason, "inspect auditctl -s") || len(losses) != 1 {
		t.Fatalf("expired witness gap lacks actionable cause: %+v %v losses=%v", h, err, losses)
	}
	if h, err := a.Health(t.Context()); err != nil || h.Healthy || b.witnessCalls != 3 {
		t.Fatalf("failed witness retried or gap erased: %+v %v calls=%d", h, err, b.witnessCalls)
	}
}

func TestAuditCrashStrandedSweepPreservesOperatorRules(t *testing.T) {
	for _, manage := range []bool{false, true} {
		t.Run(fmt.Sprint(manage), func(t *testing.T) {
			b := fixture()
			stranded, err := ownedRules("sady_0123456789abcdef0123")
			if err != nil {
				t.Skip(err)
			}
			operator, _ := ownedRules("sady_operator")
			lookalike, _ := ownedRules("sady_abcdef0123456789abcd")
			lookalike[0][12] ^= 1 // same generated-key syntax, different operator rule
			preserved := [][]byte{operator[0], lookalike[0]}
			b.state.Rules = append(append([][]byte{}, preserved...), stranded...)
			a := NewWithBackend(b, manage)
			if _, err := a.Start(t.Context(), func(source.Observation) bool { return true }); err != nil {
				t.Fatal(err)
			}
			if manage {
				if len(b.deleted) != len(stranded) || !b.locked {
					t.Fatal("stranded rules not swept under retained lock")
				}
				// A daemon using a different state dir must not sweep this live session.
				other := NewWithBackend(b, true)
				if _, err := other.Start(t.Context(), func(source.Observation) bool { return true }); !errors.Is(err, syscall.EWOULDBLOCK) {
					t.Fatalf("second manager admitted: %v", err)
				}
				if len(b.deleted) != len(stranded) {
					t.Fatal("second manager swept live rules")
				}
			} else if len(b.deleted) != 0 || b.locked {
				t.Fatal("observe mode swept or acquired management lock")
			}
			if err := a.Stop(t.Context()); err != nil {
				t.Fatal(err)
			}
			want := preserved
			if !manage {
				want = append(append([][]byte{}, preserved...), stranded...)
			}
			if rulesDigest(b.state.Rules) != rulesDigest(want) || b.locked {
				t.Fatal("operator policy changed or management lock retained after stop")
			}
		})
	}
}

func TestAuditSweepFailurePreventsInstallAndCanRetry(t *testing.T) {
	b := fixture()
	rules, err := ownedRules("sady_0123456789abcdef0123")
	if err != nil {
		t.Skip(err)
	}
	b.state.Rules = rules[:2] // a crash can leave a partial installation
	b.failDelete = true
	a := NewWithBackend(b, true)
	if _, err := a.Start(t.Context(), func(source.Observation) bool { return true }); err == nil || !strings.Contains(err.Error(), "crash-stranded") {
		t.Fatalf("failed sweep admitted session: %v", err)
	}
	if len(b.added) != 0 || b.locked || a.run != nil {
		t.Fatal("failed sweep installed rules or leaked admission lock")
	}
	b.failDelete = false
	if _, err := a.Start(t.Context(), func(source.Observation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if err := a.Stop(t.Context()); err != nil || len(b.state.Rules) != 0 {
		t.Fatalf("sweep retry failed: %v", err)
	}
}
