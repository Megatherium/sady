package network

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/hostproc"
	"github.com/sloth/sady/internal/spec"
)

const Lease = 15 * time.Second
const CallTimeout = 2 * time.Second
const LookupTimeout = 5 * time.Millisecond
const MaxTargets = 256
const expiryGateWait = 100 * time.Millisecond
const expiryBatch = 4
const witnessMAC = "02:53:41:44:59:01"

type Target struct {
	Ref, StoreKind, Mode string
	Init                 hostproc.Identity
	Policy               spec.Network
}
type Mapping struct {
	Namespace            uint64
	HostIndex, PeerIndex int
	HostDevice, HostMAC  string
	TargetIPs, HostIPs   []netip.Addr
}
type Packet struct {
	Tag                         string
	Index                       int
	Sequence                    uint32
	HasSequence                 bool
	At                          time.Time
	Source, Destination         netip.Addr
	Protocol                    string
	SourcePort, DestinationPort uint16
}
type Flow struct {
	Source          netip.Addr `json:"source_ip"`
	Destination     netip.Addr `json:"destination_ip"`
	Protocol        string     `json:"protocol"`
	SourcePort      uint16     `json:"source_port,omitempty"`
	DestinationPort uint16     `json:"destination_port,omitempty"`
}
type Transport interface {
	Read(context.Context) ([]Packet, error)
	Close() error
}
type Backend interface {
	Probe(context.Context, bool) error
	Open(context.Context) (Transport, uint16, error)
	Measure(context.Context, Target) (Mapping, error)
	Install(context.Context, Plan) error
	Snapshot(context.Context, string) ([]byte, error)
	Remove(context.Context, Plan) error
	Witness(context.Context, Target, Mapping) error
	Conntrack(context.Context, Mapping) ([]Flow, error)
}

type View struct {
	Attribution bool      `json:"packet_attribution"`
	Enforced    bool      `json:"allowed_egress_enforced"`
	Conntrack   bool      `json:"conntrack_context"`
	Mode        string    `json:"mode"`
	Reason      string    `json:"reason,omitempty"`
	FlowReason  string    `json:"flow_reason,omitempty"`
	Interface   string    `json:"host_interface,omitempty"`
	Namespace   uint64    `json:"network_namespace,omitempty"`
	Table       string    `json:"owned_table,omitempty"`
	FlowCount   int       `json:"conntrack_flow_count,omitempty"`
	FlowSample  []Flow    `json:"conntrack_flow_sample,omitempty"`
	CheckedAt   time.Time `json:"checked_at,omitempty"`
	ValidUntil  time.Time `json:"valid_until,omitempty"`
}
type Proof struct {
	TargetRef, Table string
	Interface        int
	Namespace        uint64
	At, ValidUntil   time.Time
}
type entry struct {
	target      Target
	mapping     Mapping
	plan        Plan
	view        View
	witness     chan struct{}
	witnessAt   time.Time
	installed   bool
	activeSince time.Time
}
type session struct {
	transport Transport
	group     uint16
	emit      source.Emit
	cancel    context.CancelFunc
	done      chan error
	joined    chan struct{}
	loss      uint64
	reason    string
	seq       uint32
	sequenced bool
}
type Adapter struct {
	backend     Backend
	manage      bool
	gate        chan struct{}
	mu          sync.RWMutex // Cache publication only, never external I/O.
	run         *session
	entries     map[string]*entry
	expiryAfter string // Last selected stale target; protected by gate.
}

func New(manage bool) *Adapter { return NewWithBackend(&nativeBackend{}, manage) }
func NewWithBackend(b Backend, manage bool) *Adapter {
	return &Adapter{backend: b, manage: manage, gate: make(chan struct{}, 1), entries: map[string]*entry{}}
}
func (*Adapter) Name() string { return "network" }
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
func (a *Adapter) Probe(ctx context.Context) (source.Probe, error) {
	p := source.Probe{Scope: source.Scope{Host: true}, Capabilities: []source.Capability{{Objective: source.Egress, Mode: source.Poll, NeedsAttribution: true}}}
	if a.manage {
		p.Capabilities = append(p.Capabilities, source.Capability{Objective: source.Egress, Mode: source.Event, NeedsAttribution: true})
	}
	if err := a.backend.Probe(ctx, a.manage); err != nil {
		p.Reason = err.Error()
		return p, nil
	}
	p.Available = true
	return p, nil
}
func (a *Adapter) Start(ctx context.Context, emit source.Emit) (source.Activation, error) {
	if err := a.acquire(ctx); err != nil {
		return source.Activation{}, err
	}
	defer func() { <-a.gate }()
	a.mu.RLock()
	running := a.run != nil
	a.mu.RUnlock()
	if running {
		return source.Activation{}, errors.New("network adapter already running")
	}
	s := &session{emit: emit, done: make(chan error, 1), joined: make(chan struct{})}
	var err error
	if a.manage {
		s.transport, s.group, err = a.backend.Open(ctx)
		if err != nil {
			return source.Activation{}, err
		}
	}
	runCtx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	a.mu.Lock()
	a.run = s
	a.mu.Unlock()
	go a.worker(runCtx, s)
	evidence := "network measurement worker started; per-target proof required"
	if a.manage {
		evidence = "exclusive NFLOG group subscription acknowledged; per-target peer witness and rule readback required"
	}
	return source.Activation{Evidence: evidence, Done: s.done}, nil
}

func (a *Adapter) worker(ctx context.Context, s *session) {
	defer close(s.joined)
	var readDone chan error
	if s.transport != nil {
		readDone = make(chan error, 1)
		go func() { readDone <- a.read(ctx, s) }()
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var err error
loop:
	for {
		select {
		case <-ctx.Done():
			if readDone != nil {
				err = <-readDone
			}
			break loop
		case err = <-readDone:
			break loop
		case <-ticker.C:
			a.expire(ctx)
		}
	}
	s.done <- err
	close(s.done)
}

// Finalized/stopped targets no longer receive scans. Lease expiry removes
// their exact owned table and prunes the packet cache independently of scans.
func (a *Adapter) expire(parent context.Context) {
	gateCtx, cancel := context.WithTimeout(parent, expiryGateWait)
	if a.acquire(gateCtx) != nil {
		cancel()
		return
	}
	cancel()
	a.mu.Lock()
	var stale []string
	for ref, e := range a.entries {
		if expired(e, time.Now()) {
			e.view.Attribution = false
			e.view.Enforced = false
			e.view.Conntrack = false
			if !e.installed {
				delete(a.entries, ref)
			} else {
				stale = append(stale, ref)
			}
		}
	}
	a.mu.Unlock()
	// Rotate through failed removals as well as successful ones; a slow or
	// changed operator table must not starve other expired installations.
	sort.Strings(stale)
	var selected []string
	if len(stale) > 0 {
		start := sort.SearchStrings(stale, a.expiryAfter)
		if start < len(stale) && stale[start] == a.expiryAfter {
			start++
		}
		for i := 0; i < min(expiryBatch, len(stale)); i++ {
			selected = append(selected, stale[(start+i)%len(stale)])
		}
		a.expiryAfter = selected[len(selected)-1]
	}
	<-a.gate
	for _, ref := range selected {
		if parent.Err() != nil {
			return
		}
		a.expireTable(parent, ref)
	}
}

func expired(e *entry, now time.Time) bool {
	deadline := e.view.ValidUntil
	if deadline.IsZero() {
		deadline = e.view.CheckedAt.Add(Lease)
	}
	return !now.Before(deadline)
}

func (a *Adapter) expireTable(parent context.Context, ref string) {
	gateCtx, cancel := context.WithTimeout(parent, expiryGateWait)
	err := a.acquire(gateCtx)
	cancel()
	if err != nil {
		return
	} // Gate contention is not a table-removal failure.
	defer func() { <-a.gate }()
	a.mu.RLock()
	e := a.entries[ref]
	stillExpired := e != nil && expired(e, time.Now())
	a.mu.RUnlock()
	if !stillExpired {
		return
	} // A waiting refresh may have renewed the lease.
	// Start this table's full I/O budget after acquiring the lifecycle gate.
	ctx, done := context.WithTimeout(parent, CallTimeout)
	defer done()
	if e.installed {
		if err := a.backend.Remove(ctx, e.plan); err != nil {
			a.mu.Lock()
			e.view.Reason = "stale network rule cleanup failed for " + e.plan.Table + ": " + err.Error()
			a.mu.Unlock()
			return
		}
	}
	a.mu.Lock()
	delete(a.entries, ref)
	a.mu.Unlock()
}

func (a *Adapter) loss(s *session, reason string) {
	a.mu.Lock()
	if a.run != s {
		a.mu.Unlock()
		return
	}
	s.loss++
	s.reason = reason
	count := s.loss
	for _, e := range a.entries {
		e.view.Attribution = false
	}
	a.mu.Unlock()
	s.emit(source.Observation{Kind: "source.loss", SensorLoss: count, LossReason: reason, Result: "observed"})
}
func (a *Adapter) read(ctx context.Context, s *session) error {
	for ctx.Err() == nil {
		packets, err := s.transport.Read(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			a.loss(s, "NFLOG read failed: "+err.Error())
			return err
		}
		for _, p := range packets {
			if !p.HasSequence || (!s.sequenced && p.Sequence != 0) || (s.sequenced && p.Sequence != s.seq+1) {
				a.loss(s, "NFLOG sequence gap or missing sequence; reprobe required")
			}
			s.seq = p.Sequence
			s.sequenced = true
			tag, kind, ok := strings.Cut(p.Tag, ":")
			if !ok {
				continue
			}
			a.mu.Lock()
			var e *entry
			for _, candidate := range a.entries {
				if candidate.plan.Table == tag && candidate.mapping.HostIndex == p.Index {
					e = candidate
					break
				}
			}
			if e != nil && kind == "w" && p.Destination == netip.MustParseAddr("198.18.0.254") && p.DestinationPort == 9 && e.witness != nil && !p.At.Before(e.witnessAt) {
				close(e.witness)
				e.witness = nil
				a.mu.Unlock()
				continue
			}
			valid := e != nil && kind == "d" && e.view.Enforced && time.Now().Before(e.view.ValidUntil) && s.loss == 0
			a.mu.Unlock()
			if !valid {
				continue
			}
			obs := source.Observation{Kind: "network.egress", Result: "denied", SourceTime: p.At, Payload: map[string]string{"rule_tag": p.Tag, "interface_index": fmt.Sprint(p.Index), "source_ip": p.Source.String(), "destination_ip": p.Destination.String(), "protocol": p.Protocol, "source_port": fmt.Sprint(p.SourcePort), "destination_port": fmt.Sprint(p.DestinationPort), "measurement": "verified_nft_drop"}}
			if !s.emit(obs) {
				a.loss(s, "network observation ingress overflow; reprobe required")
			}
		}
	}
	return nil
}
func (a *Adapter) Health(ctx context.Context) (source.Health, error) {
	if err := ctx.Err(); err != nil {
		return source.Health{}, err
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.run == nil {
		return source.Health{CheckedAt: time.Now(), Reason: "network source inactive"}, nil
	}
	s := a.run
	select {
	case <-s.joined:
		return source.Health{CheckedAt: time.Now(), SensorLoss: s.loss, Reason: "network reader exited"}, nil
	default:
	}
	return source.Health{Healthy: s.loss == 0, CheckedAt: time.Now(), SensorLoss: s.loss, Reason: s.reason}, nil
}

// Refresh owns all mutation behind a cancellable gate. Event consumers only
// read a small cached proof; they never join this gate or re-run host tools.
func (a *Adapter) Refresh(ctx context.Context, t Target) View {
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	if err := a.acquire(ctx); err != nil {
		return View{Reason: err.Error()}
	}
	defer func() { <-a.gate }()
	a.mu.Lock()
	s := a.run
	e := a.entries[t.Ref]
	if e == nil && len(a.entries) < MaxTargets {
		e = &entry{}
		a.entries[t.Ref] = e
	}
	if e != nil && e.view.CheckedAt.IsZero() {
		e.view = View{Mode: t.Mode, Reason: "network measurement in progress"}
	}
	a.mu.Unlock()
	if e == nil {
		return View{Reason: "network target limit reached"}
	}
	fail := func(reason string) View {
		v := View{Mode: t.Mode, Reason: reason, Table: e.plan.Table, CheckedAt: time.Now()}
		a.mu.Lock()
		e.view = v
		e.activeSince = time.Time{}
		a.mu.Unlock()
		// An old verified table may no longer belong to this packet identity.
		// Never let it affect a newly mapped/reused target interface.
		if e.installed {
			if err := a.backend.Remove(ctx, e.plan); err != nil {
				v.Reason += "; owned rule cleanup failed: " + err.Error()
			} else {
				e.installed = false
				e.activeSince = time.Time{}
			}
		}
		a.mu.Lock()
		e.view = v
		a.mu.Unlock()
		return v
	}
	if s == nil {
		return fail("network source is inactive")
	}
	if t.StoreKind != "rootful" {
		return fail("rootless " + t.Mode + " packet ownership is unverified; helper UID/process or shared source address cannot identify a target")
	}
	if t.Mode == "host" || strings.HasPrefix(t.Mode, "container:") || strings.HasPrefix(t.Mode, "ns:") {
		return fail("shared/host network namespaces lack an exclusive packet boundary")
	}
	m, err := a.backend.Measure(ctx, t)
	if err != nil {
		return fail(err.Error())
	}
	if m.Namespace == 0 || m.HostIndex <= 0 || m.PeerIndex <= 0 || m.HostDevice == "" {
		return fail("missing measured veth peer identity")
	}
	a.mu.Lock()
	ambiguous := false
	for ref, other := range a.entries {
		if ref != t.Ref && other.mapping.Namespace != 0 && (other.mapping.Namespace == m.Namespace || other.mapping.HostIndex == m.HostIndex) {
			other.view.Attribution = false
			other.view.Enforced = false
			other.view.Reason = "packet boundary is shared with another bound target"
			ambiguous = true
		}
	}
	a.mu.Unlock()
	if ambiguous {
		return fail("packet boundary is shared with another bound target")
	}
	// A missing/slow contextual collector must not consume the enforcement
	// measurement budget. It gets a separate, shorter portion of this call.
	flowCtx, flowCancel := context.WithTimeout(ctx, 200*time.Millisecond)
	flows, flowErr := a.backend.Conntrack(flowCtx, m)
	flowCancel()
	v := View{Mode: t.Mode, Interface: m.HostDevice, Namespace: m.Namespace, CheckedAt: time.Now(), ValidUntil: time.Now().Add(Lease), Conntrack: flowErr == nil}
	if flowErr != nil {
		v.FlowReason = flowErr.Error()
	} else {
		v.FlowCount = len(flows)
		v.FlowSample = append([]Flow(nil), flows[:min(8, len(flows))]...)
	}
	if a.manage {
		if e.installed && (!sameMapping(e.mapping, m) || !samePolicy(e.target.Policy, t.Policy)) {
			a.mu.Lock()
			e.view = View{Reason: "packet boundary or policy changed"}
			e.activeSince = time.Time{}
			a.mu.Unlock()
			if err := a.backend.Remove(ctx, e.plan); err != nil {
				return fail("prior rule cleanup failed: " + err.Error())
			}
			e.installed = false
			e.activeSince = time.Time{}
		}
		if !e.installed {
			var nonce [10]byte
			if _, err := rand.Read(nonce[:]); err != nil {
				return fail(err.Error())
			}
			plan, err := Compile("sady_net_"+hex.EncodeToString(nonce[:]), m, t.Policy, s.group)
			if err != nil {
				return fail(err.Error())
			}
			a.mu.Lock()
			e.plan = plan
			e.mapping = m
			e.target = t
			e.installed = true
			a.mu.Unlock()
			if err := a.backend.Install(ctx, plan); err != nil {
				return fail("install owned network rules: " + err.Error())
			}
		}
		raw, err := a.backend.Snapshot(ctx, e.plan.Table)
		if err != nil {
			return fail("network rule readback failed: " + err.Error())
		}
		actual, err := canonical(raw)
		if err != nil || !bytes.Equal(actual, e.plan.Canonical()) {
			return fail("owned network rule drift; enforcement is unverified")
		}
		wait := make(chan struct{})
		at := time.Now()
		a.mu.Lock()
		e.witness = wait
		e.witnessAt = at
		e.mapping = m
		a.mu.Unlock()
		if err := a.backend.Witness(ctx, t, m); err != nil {
			return fail("peer packet witness failed: " + err.Error())
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return fail("peer NFLOG witness timed out: " + ctx.Err().Error())
		}
		// Re-measure after witness so namespace/PID/link reuse cannot publish
		// a proof for the old or newly substituted packet path.
		current, err := a.backend.Measure(ctx, t)
		if err != nil || !sameMapping(m, current) {
			return fail("packet identity changed during verification")
		}
		raw, err = a.backend.Snapshot(ctx, e.plan.Table)
		if err != nil {
			return fail("network rule readback after witness failed: " + err.Error())
		}
		actual, err = canonical(raw)
		if err != nil || !bytes.Equal(actual, e.plan.Canonical()) {
			return fail("network rule changed during verification")
		}
		v.CheckedAt = time.Now()
		v.ValidUntil = v.CheckedAt.Add(Lease)
		v.Enforced = true
		v.Table = e.plan.Table
		a.mu.RLock()
		v.Attribution = s.loss == 0 && a.run == s
		a.mu.RUnlock()
		if !v.Attribution {
			v.Reason = "NFLOG loss; packet attribution disarmed until reprobe"
		}
	} else {
		v.Reason = "observe mode; allowed_egress is intent and no rules are installed"
	}
	if err := ctx.Err(); err != nil {
		return fail("network verification deadline expired: " + err.Error())
	}
	a.mu.Lock()
	if s.loss != 0 {
		v.Attribution = false
		v.Reason = "NFLOG loss; packet attribution disarmed until reprobe"
	}
	e.target = t
	e.mapping = m
	e.view = v
	if e.activeSince.IsZero() {
		e.activeSince = v.CheckedAt
	}
	a.mu.Unlock()
	// Bounded flow context travels in the target status snapshot, keeping
	// large conntrack tables out of the denied-attempt observation queue.
	return v
}
func samePolicy(a, b spec.Network) bool {
	return a.DisallowHostAccess == b.DisallowHostAccess && strings.Join(a.AllowedEgress, "\x00") == strings.Join(b.AllowedEgress, "\x00") && strings.Join(a.DNS, "\x00") == strings.Join(b.DNS, "\x00")
}
func sameMapping(a, b Mapping) bool {
	return a.Namespace == b.Namespace && a.HostIndex == b.HostIndex && a.PeerIndex == b.PeerIndex && a.HostDevice == b.HostDevice && a.HostMAC == b.HostMAC && fmt.Sprint(a.TargetIPs) == fmt.Sprint(b.TargetIPs) && fmt.Sprint(a.HostIPs) == fmt.Sprint(b.HostIPs)
}

func (a *Adapter) View(ref string) View {
	a.mu.RLock()
	defer a.mu.RUnlock()
	e := a.entries[ref]
	if e == nil {
		return View{Reason: "awaiting measured target packet boundary"}
	}
	v := e.view
	v.FlowSample = append([]Flow(nil), v.FlowSample...)
	if a.run != nil && a.run.loss != 0 {
		v.Attribution = false
	}
	if a.run == nil || (!v.ValidUntil.IsZero() && !time.Now().Before(v.ValidUntil)) {
		v.Attribution = false
		v.Enforced = false
		v.Conntrack = false
		if v.Reason == "" {
			v.Reason = "network verification is stale or source stopped"
		} else {
			v.Reason = "network verification is stale or source stopped; " + v.Reason
		}
	}
	return v
}
func (a *Adapter) Proof(ctx context.Context, obs source.Observation) *Proof {
	if ctx.Err() != nil || !a.mu.TryRLock() {
		return nil
	}
	defer a.mu.RUnlock()
	if a.run == nil || a.run.loss != 0 {
		return nil
	}
	for ref, e := range a.entries {
		v := e.view
		now := time.Now()
		if !now.Before(v.ValidUntil) || v.CheckedAt.IsZero() {
			continue
		}
		matched := obs.Kind == "network.egress" && v.Attribution && v.Enforced && obs.Payload["rule_tag"] == e.plan.Table+":d" && obs.Payload["interface_index"] == fmt.Sprint(e.mapping.HostIndex)
		if matched && ctx.Err() == nil {
			return &Proof{TargetRef: ref, Table: e.plan.Table, Interface: e.mapping.HostIndex, Namespace: e.mapping.Namespace, At: e.activeSince, ValidUntil: v.ValidUntil}
		}
	}
	return nil
}
func (a *Adapter) Forget(ctx context.Context, ref string) error {
	if err := a.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-a.gate }()
	a.mu.Lock()
	e := a.entries[ref]
	if e != nil {
		e.view = View{Reason: "target no longer monitoring"}
	}
	a.mu.Unlock()
	if e != nil && e.installed {
		if err := a.backend.Remove(ctx, e.plan); err != nil {
			return err
		}
	}
	a.mu.Lock()
	delete(a.entries, ref)
	a.mu.Unlock()
	return nil
}
func (a *Adapter) Stop(ctx context.Context) error {
	if err := a.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-a.gate }()
	a.mu.Lock()
	s := a.run
	for _, e := range a.entries {
		e.view = View{Reason: "network source stopped"}
	}
	a.mu.Unlock()
	if s == nil {
		return nil
	}
	s.cancel()
	select {
	case <-s.joined:
	case <-ctx.Done():
		return ctx.Err()
	}
	var errs []error
	for _, e := range a.entries {
		if e.installed {
			if err := a.backend.Remove(ctx, e.plan); err != nil {
				errs = append(errs, err)
			} else {
				e.installed = false
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if s.transport != nil {
		s.transport.Close()
	}
	a.mu.Lock()
	a.run = nil
	a.entries = map[string]*entry{}
	a.mu.Unlock()
	return nil
}
