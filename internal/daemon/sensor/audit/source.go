package audit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
)

type State struct {
	Enabled, Failure, PID, RateLimit, BacklogLimit, Lost, Backlog uint32
	Rules                                                         [][]byte
}
type Transport interface {
	Read(context.Context) ([]Message, error)
	Close() error
}
type Backend interface {
	LockManaged(context.Context) (func() error, error)
	Probe(context.Context, bool) (State, error)
	Snapshot(context.Context) (State, error)
	Open(context.Context) (Transport, error)
	ChangeRule(context.Context, bool, []byte) error
	Witness(context.Context, string) error
}
type Adapter struct {
	backend Backend
	manage  bool
	gate    chan struct{}
	clock   func() time.Time
	run     *session
}
type session struct {
	transport       Transport
	owned           [][]byte
	key             string
	emit            source.Emit
	cancel          context.CancelFunc
	done            chan error
	joined          chan struct{}
	mu              sync.Mutex
	witness         string
	witnessAt       time.Time
	witnessReady    chan struct{}
	witnessVerified time.Time
	unlock          func() error
	loss            uint64
	reason          string
	state           State
	policy          [32]byte
}

func New(manage bool) *Adapter { return NewWithBackend(nativeBackend{}, manage) }
func NewWithBackend(b Backend, manage bool) *Adapter {
	return &Adapter{backend: b, manage: manage, gate: make(chan struct{}, 1), clock: time.Now}
}

const witnessInterval = 15 * time.Minute

func (*Adapter) Name() string { return "audit" }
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
func nonce(prefix string) string {
	var b [10]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return prefix + hex.EncodeToString(b[:])
}
func (a *Adapter) Probe(ctx context.Context) (source.Probe, error) {
	s, err := a.backend.Probe(ctx, a.manage)
	if err != nil {
		return source.Probe{Reason: err.Error()}, nil
	}
	return source.Probe{Available: true, Reason: description(s)}, nil // supplemental; no attributable event capability
}
func description(s State) string {
	return fmt.Sprintf("supplemental audit feed; incarnation/cgroup unavailable; enabled=%d immutable=%t auditd_pid=%d lost=%d backlog=%d/%d rate_limit=%d failure=%d", s.Enabled, s.Enabled == 2, s.PID, s.Lost, s.Backlog, s.BacklogLimit, s.RateLimit, s.Failure)
}
func (a *Adapter) Start(ctx context.Context, emit source.Emit) (source.Activation, error) {
	if err := a.acquire(ctx); err != nil {
		return source.Activation{}, err
	}
	defer func() { <-a.gate }()
	if a.run != nil {
		return source.Activation{}, errors.New("audit session already running")
	}
	var unlock func() error
	if a.manage {
		var err error
		unlock, err = a.backend.LockManaged(ctx)
		if err != nil {
			return source.Activation{}, err
		}
		// Before a session owns the lock, all failed admission paths release it.
		defer func() {
			if unlock != nil {
				unlock()
			}
		}()
	}
	state, err := a.backend.Probe(ctx, a.manage)
	if err != nil {
		return source.Activation{}, err
	}
	if a.manage {
		state, err = a.sweep(ctx, state)
		if err != nil {
			return source.Activation{}, err
		}
	}
	transport, err := a.backend.Open(ctx)
	if err != nil {
		return source.Activation{}, err
	}
	worker, cancel := context.WithCancel(context.Background())
	s := &session{transport: transport, emit: emit, key: nonce("sady_"), cancel: cancel, done: make(chan error, 1), joined: make(chan struct{}), state: state, unlock: unlock}
	a.run = s
	unlock = nil // the session retains the lock through cleanup, including retries
	// Own the reader immediately, including failed/partial rule installations.
	go s.read(worker)
	if a.manage {
		rules, err := ownedRules(s.key)
		if err != nil {
			return source.Activation{}, err
		}
		for _, rule := range rules {
			// Track the exact candidate BEFORE sending: a lost ACK can mean the
			// rule was installed. Stop may remove only an exact listed candidate.
			s.owned = append(s.owned, rule)
			if err := a.backend.ChangeRule(ctx, true, rule); err != nil {
				return source.Activation{}, fmt.Errorf("install owned audit rule (%s): %w", s.key, err)
			}
		}
	}
	state, err = a.backend.Snapshot(ctx)
	if err != nil {
		return source.Activation{}, err
	}
	for _, rule := range s.owned {
		if !containsRule(state.Rules, rule) {
			return source.Activation{}, errors.New("owned audit rule not present after installation")
		}
	}
	var unowned [][]byte
	for _, rule := range state.Rules {
		if !containsRule(s.owned, rule) {
			unowned = append(unowned, rule)
		}
	}
	if rulesDigest(unowned) != rulesDigest(s.state.Rules) {
		return source.Activation{}, errors.New("operator audit rules changed during attachment")
	}
	if err := validatePolicy(state.Rules, a.manage); err != nil {
		return source.Activation{}, err
	}
	s.mu.Lock()
	s.policy = rulesDigest(state.Rules)
	s.mu.Unlock()
	if err := a.verify(ctx, s); err != nil {
		return source.Activation{}, err
	}
	s.sample(state)
	s.mu.Lock()
	loss, reason := s.loss, s.reason
	s.mu.Unlock()
	if loss != 0 {
		return source.Activation{}, errors.New(reason)
	}
	evidence := "fresh harmless userspace message received from kernel audit multicast; " + description(state)
	if a.manage {
		evidence += fmt.Sprintf("; owned_key=%s rules=%d", s.key, len(s.owned))
	}
	return source.Activation{Evidence: evidence, Done: s.done}, nil
}
func (a *Adapter) verify(ctx context.Context, s *session) (err error) {
	defer func() {
		if err != nil {
			s.mu.Lock()
			rate := s.state.RateLimit
			s.mu.Unlock()
			err = fmt.Errorf("audit witness failed (rate_limit=%d): inspect auditctl -s lost/backlog/rate_limit and USER/exclude filters; restore delivery before reprobe: %w", rate, err)
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ready := make(chan struct{})
	s.mu.Lock()
	s.witness, s.witnessAt, s.witnessReady = nonce("sady_audit_probe_"), time.Now(), ready
	value := s.witness
	s.mu.Unlock()
	if err := a.backend.Witness(ctx, value); err != nil {
		return err
	}
	select {
	case <-ready:
		s.mu.Lock()
		s.witnessVerified = a.clock()
		s.mu.Unlock()
		return nil
	case <-s.joined:
		return errors.New("audit reader exited during witness")
	case <-ctx.Done():
		return fmt.Errorf("fresh kernel audit multicast witness not received: %w", ctx.Err())
	}
}
func (a *Adapter) Health(ctx context.Context) (source.Health, error) {
	if err := a.acquire(ctx); err != nil {
		return source.Health{}, err
	}
	defer func() { <-a.gate }()
	s := a.run
	if s == nil {
		return source.Health{}, errors.New("audit session stopped")
	}
	select {
	case <-s.joined:
		return source.Health{}, errors.New("audit reader exited")
	default:
	}
	state, err := a.backend.Snapshot(ctx)
	if err != nil {
		return source.Health{}, err
	}
	s.sample(state)
	s.mu.Lock()
	loss, lastWitness := s.loss, s.witnessVerified
	s.mu.Unlock()
	if loss == 0 && (lastWitness.IsZero() || a.clock().Sub(lastWitness) >= witnessInterval || a.clock().Before(lastWitness)) {
		if err := a.verify(ctx, s); err != nil {
			s.gap(1, err.Error())
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	h := source.Health{Healthy: s.loss == 0, SensorLoss: s.loss, CheckedAt: time.Now(), Reason: description(state)}
	h.Reason += fmt.Sprintf("; witness_at=%s witness_age=%s witness_max_age=%s", s.witnessVerified.UTC().Format(time.RFC3339Nano), a.clock().Sub(s.witnessVerified).Round(time.Second), witnessInterval)
	if s.loss != 0 {
		h.Reason = s.reason + "; " + h.Reason
	}
	return h, nil
}
func (a *Adapter) Stop(ctx context.Context) error {
	if err := a.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-a.gate }()
	s := a.run
	if s == nil {
		return nil
	}
	s.cancel()
	select {
	case <-s.joined:
	case <-ctx.Done():
		return ctx.Err()
	}
	// Do not close/reuse a native fd while the reader can still poll it.
	var result error
	if s.transport != nil {
		result = s.transport.Close()
		s.transport = nil
	}
	if len(s.owned) != 0 {
		state, err := a.backend.Snapshot(ctx)
		if err != nil {
			return errors.Join(result, fmt.Errorf("cannot verify owned audit rollback: %w", err))
		}
		var retained [][]byte
		for _, rule := range s.owned {
			if !containsRule(state.Rules, rule) {
				continue
			}
			if err := a.backend.ChangeRule(ctx, false, rule); err != nil && !errors.Is(err, syscall.ENOENT) {
				retained = append(retained, rule)
				result = errors.Join(result, err)
			}
		}
		s.owned = retained
		if len(retained) != 0 {
			return fmt.Errorf("owned audit rules remain installed (%s): %w", s.key, result)
		}
	}
	if s.unlock != nil {
		result = errors.Join(result, s.unlock())
		s.unlock = nil
	}
	a.run = nil
	return result
}
func (s *session) gap(n uint64, reason string) {
	s.mu.Lock()
	if ^uint64(0)-s.loss < n {
		s.loss = ^uint64(0)
	} else {
		s.loss += n
	}
	s.reason = reason
	count := s.loss
	s.mu.Unlock()
	s.emit(source.Observation{Kind: "source.loss", Result: "observed", SensorLoss: count, LossReason: reason})
}
func (s *session) sample(state State) {
	s.mu.Lock()
	previous, policy := s.state, s.policy
	s.state = state
	s.mu.Unlock()
	if state.Lost < previous.Lost {
		s.gap(1, "audit lost counter reset; reprobe required")
	} else if state.Lost > previous.Lost {
		s.gap(uint64(state.Lost-previous.Lost), "kernel audit lost records; reprobe required")
	}
	if state.Enabled == 0 || state.Enabled != previous.Enabled || state.PID != previous.PID || state.RateLimit != previous.RateLimit || state.Failure != previous.Failure || state.BacklogLimit != previous.BacklogLimit || rulesDigest(state.Rules) != policy {
		s.gap(1, "audit state or rule policy changed; operator review and reprobe required")
	}
	if state.BacklogLimit != 0 && state.Backlog >= state.BacklogLimit {
		s.gap(1, "audit backlog at configured limit; visibility degraded")
	}
}
func (s *session) accept(m Message) {
	if m.Type != userMessage && m.Type != syscallRecord && m.Type != seccompRecord && m.Type != avcRecord && m.Type != configChange && m.Type != policyLoad && m.Type != macStatus && m.Type != macConfig {
		return
	}
	r, err := Parse(m.Data)
	if err != nil {
		s.gap(1, "malformed audit record; reprobe required")
		return
	}
	if r.At.After(time.Now().Add(time.Second)) || time.Since(r.At) > 10*time.Second {
		s.gap(1, "audit record timestamp stale or invalid; reprobe required")
		return
	}
	if m.Type == userMessage {
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.Fields["msg"] == s.witness && r.Fields["pid"] == fmt.Sprint(os.Getpid()) && !r.At.Before(s.witnessAt.Add(-time.Millisecond)) && !r.At.After(time.Now().Add(time.Second)) && s.witnessReady != nil {
			close(s.witnessReady)
			s.witnessReady = nil
		}
		return // userspace messages are not kernel-denial proof
	}
	if m.Type == configChange || m.Type == policyLoad || m.Type == macStatus || m.Type == macConfig || m.Type == avcRecord && r.Fields["apparmor"] == "STATUS" {
		if m.Type == configChange && r.Fields["key"] == s.key && r.Fields["res"] == "1" {
			return
		}
		s.gap(1, "audit/LSM policy change observed; operator review and reprobe required")
		return
	}
	o, emit, err := Observation(m, r)
	if err != nil {
		s.gap(1, "incomplete audit denial evidence; reprobe required")
		return
	}
	if emit && !s.emit(o) {
		s.gap(1, "audit downstream observation rejection; reprobe required")
	}
}
func (s *session) read(ctx context.Context) {
	var terminal error
	defer func() { s.done <- terminal; close(s.joined) }()
	for {
		messages, err := s.transport.Read(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, syscall.ENOBUFS) {
				s.gap(1, "audit multicast receive overflow; reprobe required")
				continue
			}
			terminal = err
			s.gap(1, "audit multicast reader failed; reprobe required")
			return
		}
		for _, m := range messages {
			if ctx.Err() != nil {
				return
			}
			s.accept(m)
		}
	}
}
