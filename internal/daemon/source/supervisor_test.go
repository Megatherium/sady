package source

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeSource struct {
	mu          sync.Mutex
	name        string
	probe       Probe
	probeErr    error
	startErr    error
	stopErr     error
	healthErr   error
	health      Health
	evidence    string
	emit        Emit
	exit        chan error
	closed      bool
	starts      int
	stops       int
	clock       func() time.Time
	healthBlock chan struct{}
	healthCalls chan struct{}
}

func fake(name string, caps ...Capability) *fakeSource {
	return &fakeSource{name: name, probe: Probe{Available: true, Scope: Scope{Host: true}, Capabilities: caps}, health: Health{Healthy: true}, evidence: "received safe attach test event", clock: time.Now, healthCalls: make(chan struct{}, 100)}
}
func (f *fakeSource) Name() string { return f.name }
func (f *fakeSource) Probe(context.Context) (Probe, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.probe, f.probeErr
}
func (f *fakeSource) Start(_ context.Context, emit Emit) (Activation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts++
	f.emit, f.exit, f.closed = emit, make(chan error, 1), false
	return Activation{Evidence: f.evidence, Done: f.exit}, f.startErr
}
func (f *fakeSource) Health(ctx context.Context) (Health, error) {
	f.mu.Lock()
	block := f.healthBlock
	f.mu.Unlock()
	select {
	case f.healthCalls <- struct{}{}:
	default:
	}
	if block != nil {
		select {
		case <-ctx.Done():
			return Health{}, ctx.Err()
		case <-block:
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	h := f.health
	h.CheckedAt = f.clock()
	return h, f.healthErr
}
func (f *fakeSource) Stop(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stops++
	if f.stopErr != nil {
		return f.stopErr
	}
	if f.exit != nil && !f.closed {
		close(f.exit)
		f.closed = true
	}
	return nil
}
func (f *fakeSource) send(obs Observation) bool {
	f.mu.Lock()
	emit := f.emit
	f.mu.Unlock()
	return emit(obs)
}
func (f *fakeSource) fail() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.exit <- errors.New("sensor exited")
		close(f.exit)
		f.closed = true
	}
}

func await(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for !condition() {
		select {
		case <-deadline.C:
			t.Fatal("condition did not become true")
		case <-tick.C:
		}
	}
}

func running(t *testing.T, opts Options, adapters ...Source) *Supervisor {
	t.Helper()
	s := New(opts)
	for _, adapter := range adapters {
		if err := s.Register(adapter); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("source workers did not stop")
		}
	})
	return s
}

func eventCapability(objective string) Capability {
	return Capability{Objective: objective, Mode: Event, NeedsAttribution: true}
}

func covered(s *Supervisor, target Target, objective string, mode Mode) bool {
	for _, row := range s.Coverage(target) {
		if row.Objective == objective {
			return row.Met(mode)
		}
	}
	return false
}

func TestProbeAloneAndFailedAttachCannotActivateCoverage(t *testing.T) {
	for _, variant := range []string{"unavailable", "probe_failure", "attach_failure", "no_evidence", "no_attribution_contract"} {
		t.Run(variant, func(t *testing.T) {
			f := fake("sensor", eventCapability(EventTime))
			switch variant {
			case "unavailable":
				f.probe.Available = false
				f.probe.Reason = "kernel mechanism absent"
			case "probe_failure":
				f.probeErr = errors.New("permission denied")
			case "attach_failure":
				f.startErr = errors.New("attach denied")
			case "no_evidence":
				f.evidence = ""
			case "no_attribution_contract":
				f.probe.Capabilities[0].NeedsAttribution = false
			}
			s := running(t, Options{HealthInterval: time.Hour}, f)
			await(t, func() bool {
				return !s.Status()[0].LastProbe.IsZero() && s.Status()[0].Reason != "awaiting verified attachment"
			})
			status := s.Status()[0]
			if status.Active || status.Healthy || covered(s, Target{AttributionReady: true}, EventTime, Event) {
				t.Fatalf("probe/failed attach claimed coverage: %+v", status)
			}
		})
	}
}

func TestAttributionScopeAndPollEventDisagreement(t *testing.T) {
	event := fake("event", eventCapability(Namespaces), eventCapability(EventTime))
	poll := fake("poll", Capability{Objective: Namespaces, Mode: Poll, NeedsAttribution: true})
	poll.probe.Scope = Scope{Stores: []string{"mine"}}
	s := running(t, Options{HealthInterval: 2 * time.Millisecond}, event, poll)
	await(t, func() bool { statuses := s.Status(); return statuses[0].Healthy && statuses[1].Healthy })
	target := Target{Ref: "target-a", StoreID: "mine"}
	if covered(s, target, EventTime, Event) || covered(s, target, Namespaces, Poll) {
		t.Fatal("source attached without independent target attribution")
	}
	target.AttributionReady = true
	if !covered(s, target, Namespaces, Poll) || !covered(s, target, Namespaces, Event) {
		t.Fatal("poll and event paths were not recorded separately")
	}
	other := target
	other.StoreID = "other"
	if covered(s, other, Namespaces, Poll) {
		t.Fatal("poll covered an unmeasured store")
	}
	event.mu.Lock()
	event.health.Healthy = false
	event.health.Reason = "subscription unhealthy"
	event.mu.Unlock()
	await(t, func() bool { return !covered(s, target, Namespaces, Event) })
	if !covered(s, target, Namespaces, Poll) || covered(s, target, EventTime, Event) {
		t.Fatal("poll coverage masked a failed event stream")
	}
	for _, row := range s.Coverage(target) {
		if row.TargetRef != target.Ref {
			t.Fatal("target coverage lost registry identity")
		}
		if row.Objective == Namespaces && len(row.Mechanisms) != 2 {
			t.Fatal("source disagreement was collapsed")
		}
	}
}

func TestObservationProvenanceAndNoSourceTargetAssertion(t *testing.T) {
	f := fake("real_source", eventCapability(EventTime))
	s := running(t, Options{}, f)
	await(t, func() bool { return s.Status()[0].Healthy })
	payload := map[string]string{"target_id": "source-invented-target"}
	ns := map[string]uint64{"mnt": 123}
	if !f.send(Observation{Source: "forged_source", ID: "forged_id", SourceRunID: "forged_run", Kind: "setns", Result: "denied", PID: 42, PIDStartTicks: 1234, NamespaceIDs: ns, Payload: payload}) {
		t.Fatal("valid observation was rejected")
	}
	payload["target_id"], ns["mnt"] = "changed after emit", 456
	obs, err := s.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if obs.Source != f.name || obs.ID == "forged_id" || obs.SourceRunID == "forged_run" || obs.Sequence != 1 || obs.SeenAt.IsZero() || obs.Payload["target_id"] != "source-invented-target" || obs.NamespaceIDs["mnt"] != 123 {
		t.Fatalf("source corrupted normalized provenance/evidence: %+v", obs)
	}
	raw, _ := json.Marshal(obs)
	var fields map[string]any
	_ = json.Unmarshal(raw, &fields)
	if fields["target_id"] != nil || fields["target"] != nil || fields["confidence"] != nil {
		t.Fatal("unattributed source observation asserted a target")
	}
	if covered(s, Target{Ref: "source-invented-target"}, EventTime, Event) {
		t.Fatal("raw target claim armed coverage")
	}
}

func TestQueueOverflowDisarmsUntilVerifiedResynchronization(t *testing.T) {
	f := fake("sensor", eventCapability(EventTime))
	s := running(t, Options{QueueCapacity: 1, HealthInterval: 2 * time.Millisecond}, f)
	await(t, func() bool { return s.Status()[0].Healthy })
	start := time.Now()
	for range 1000 {
		f.send(Observation{Kind: "setns", Result: "attempted"})
	}
	if time.Since(start) > time.Second {
		t.Fatal("emit blocked behind slow consumer")
	}
	status := s.Status()[0]
	if status.QueueDrops == 0 || status.LossCount != status.QueueDrops || status.Healthy || status.LastLoss.IsZero() {
		t.Fatalf("queue loss was not immediate: %+v", status)
	}
	target := Target{AttributionReady: true}
	if covered(s, target, EventTime, Event) {
		t.Fatal("overflow left event coverage active")
	}
	// Ordinary healthy heartbeats cannot erase the gap.
	time.Sleep(10 * time.Millisecond)
	if s.Status()[0].Healthy {
		t.Fatal("healthy heartbeat erased queue loss")
	}
	f.mu.Lock()
	f.health.ResyncedAt = time.Now()
	f.mu.Unlock()
	await(t, func() bool { return s.Status()[0].Healthy })
	if recovered := s.Status()[0]; recovered.LossCount != status.LossCount || !covered(s, target, EventTime, Event) {
		t.Fatalf("resynchronization hid historical loss or failed to recover: %+v", recovered)
	}
}

func TestSensorLossNotificationAndHealthBackstop(t *testing.T) {
	f := fake("sensor", eventCapability(EventTime))
	s := running(t, Options{HealthInterval: 2 * time.Millisecond}, f)
	await(t, func() bool { return s.Status()[0].Healthy })
	f.mu.Lock()
	f.health.SensorLoss = 3
	f.mu.Unlock()
	f.send(Observation{Kind: "source.loss", Result: "observed", SensorLoss: 3})
	if status := s.Status()[0]; status.Healthy || status.SensorLoss != 3 || status.LossCount != 3 {
		t.Fatalf("sensor loss notification was not immediate: %+v", status)
	}
	f.mu.Lock()
	f.health.ResyncedAt = time.Now()
	f.mu.Unlock()
	await(t, func() bool { return s.Status()[0].Healthy })
	if s.Status()[0].LossCount != 3 {
		t.Fatal("health backstop counted the notification twice")
	}
	f.mu.Lock()
	f.health.SensorLoss = 5
	f.health.ResyncedAt = time.Time{}
	f.mu.Unlock()
	await(t, func() bool { return s.Status()[0].LossCount == 5 })
	if s.Status()[0].Healthy {
		t.Fatal("health-reported sensor loss remained armed")
	}
}

func TestOlderHealthSampleCannotRollBackConcurrentLoss(t *testing.T) {
	f := fake("sensor", eventCapability(EventTime))
	captured := time.Now()
	f.clock = func() time.Time { return captured }
	s := running(t, Options{HealthInterval: 2 * time.Millisecond}, f)
	await(t, func() bool { return s.Status()[0].Healthy })
	f.send(Observation{Kind: "source.loss", Result: "observed", SensorLoss: 3})
	// Health still reports the older zero-loss sample. It must not create a
	// counter reset, double-count the next sample, or clear the concurrent gap.
	time.Sleep(10 * time.Millisecond)
	if status := s.Status()[0]; status.LossCount != 3 || status.Healthy {
		t.Fatalf("older health sample rewrote loss history: %+v", status)
	}
	f.mu.Lock()
	f.clock, f.health.SensorLoss, f.health.ResyncedAt = time.Now, 3, time.Now()
	f.mu.Unlock()
	await(t, func() bool { return s.Status()[0].Healthy })
	if s.Status()[0].LossCount != 3 {
		t.Fatal("fresh health counted the same loss again")
	}
}

func TestSensorCounterOverflowCannotEraseLoss(t *testing.T) {
	f := fake("sensor", eventCapability(EventTime))
	s := running(t, Options{HealthInterval: time.Hour}, f)
	await(t, func() bool { return s.Status()[0].Healthy })
	for _, count := range []uint64{^uint64(0), 0, ^uint64(0)} {
		f.send(Observation{Kind: "source.loss", Result: "observed", SensorLoss: count})
	}
	if status := s.Status()[0]; status.LossCount != ^uint64(0) || status.SensorLoss != ^uint64(0) || status.Healthy {
		t.Fatalf("counter overflow erased loss: %+v", status)
	}
}

func TestStaleHealthChangesCoverageAtReadTime(t *testing.T) {
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	now := func() time.Time { return time.Unix(0, clock.Load()) }
	f := fake("sensor", eventCapability(EventTime))
	f.clock = now
	s := running(t, Options{Clock: now, HealthInterval: time.Hour, StaleAfter: 15 * time.Second}, f)
	await(t, func() bool { return s.Status()[0].Healthy })
	clock.Add(int64(16 * time.Second))
	if status := s.Status()[0]; status.Healthy || !strings.Contains(status.Reason, "stale") || covered(s, Target{AttributionReady: true}, EventTime, Event) {
		t.Fatalf("stale health remained active between timer ticks: %+v", status)
	}
}

func TestSourceExitDisarmsDuringSlowHealthCall(t *testing.T) {
	f := fake("sensor", eventCapability(EventTime))
	s := running(t, Options{HealthInterval: 50 * time.Millisecond, CallTimeout: time.Second}, f)
	await(t, func() bool { return s.Status()[0].Healthy })
	for len(f.healthCalls) > 0 {
		<-f.healthCalls
	}
	block := make(chan struct{})
	f.mu.Lock()
	f.healthBlock = block
	f.mu.Unlock()
	select {
	case <-f.healthCalls:
	case <-time.After(time.Second):
		t.Fatal("health call did not start")
	}
	f.fail()
	await(t, func() bool { return !s.Status()[0].Active })
	if covered(s, Target{AttributionReady: true}, EventTime, Event) {
		t.Fatal("exited source remained armed")
	}
	close(block)
	await(t, func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.stops > 0 })
}

func TestReprobeRejectsOldSessionAndRetainsLossHistory(t *testing.T) {
	f := fake("sensor", eventCapability(EventTime))
	s := running(t, Options{QueueCapacity: 1, HealthInterval: time.Hour}, f)
	await(t, func() bool { return s.Status()[0].Healthy })
	f.mu.Lock()
	oldEmit := f.emit
	f.mu.Unlock()
	for range 100 {
		oldEmit(Observation{Kind: "setns", Result: "denied"})
	}
	before := s.Status()[0]
	if err := s.Reprobe(t.Context()); err != nil {
		t.Fatal(err)
	}
	after := s.Status()[0]
	if !after.Healthy || after.Session <= before.Session || after.LossCount != before.LossCount {
		t.Fatalf("fresh attach did not preserve history/recover health: %+v", after)
	}
	if oldEmit(Observation{Kind: "setns", Result: "succeeded"}) {
		t.Fatal("old worker injected into new session")
	}
	if !s.Status()[0].Healthy {
		t.Fatal("rejected old worker changed current coverage")
	}
}

func TestFailedStopNeverStartsSecondWorker(t *testing.T) {
	f := fake("sensor", eventCapability(EventTime))
	s := running(t, Options{HealthInterval: 2 * time.Millisecond}, f)
	await(t, func() bool { return s.Status()[0].Healthy })
	f.mu.Lock()
	f.stopErr = errors.New("cannot join worker")
	starts := f.starts
	f.mu.Unlock()
	if err := s.Reprobe(t.Context()); err == nil {
		t.Fatal("failed stop was hidden")
	}
	time.Sleep(10 * time.Millisecond)
	f.mu.Lock()
	actual := f.starts
	f.stopErr = nil
	f.mu.Unlock()
	if actual != starts {
		t.Fatal("failed stop created a second source worker")
	}
	await(t, func() bool { return s.Status()[0].Healthy })
}

func TestInvalidObservationDisarmsSourceAndSnapshotsAreCopies(t *testing.T) {
	f := fake("sensor", eventCapability(EventTime))
	f.probe.Scope = Scope{Stores: []string{"mine"}}
	s := running(t, Options{HealthInterval: time.Hour}, f)
	await(t, func() bool { return s.Status()[0].Healthy })
	status := s.Status()[0]
	status.Scope.Stores[0], status.Capabilities[0].Objective = "changed", "changed"
	if next := s.Status()[0]; next.Scope.Stores[0] != "mine" || next.Capabilities[0].Objective != EventTime {
		t.Fatal("status leaked mutable registry state")
	}
	if f.send(Observation{Kind: "event", Result: "escape_proven"}) {
		t.Fatal("non-normalized event accepted")
	}
	if status := s.Status()[0]; status.Rejected != 1 || status.LossCount != 1 || status.Healthy {
		t.Fatalf("invalid event did not degrade source: %+v", status)
	}
}
