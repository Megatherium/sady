package service

import (
	"context"
	"encoding/json"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/protocol"
	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/spec"
)

type testSource struct {
	name    string
	cap     source.Capability
	healthy atomic.Bool
	starts  atomic.Int64
	done    chan error
}

type delayedReprobeSource struct {
	*testSource
	hold    atomic.Bool
	release chan struct{}
}

func (f *delayedReprobeSource) Probe(ctx context.Context) (source.Probe, error) {
	if f.hold.Load() {
		select {
		case <-ctx.Done():
			return source.Probe{}, ctx.Err()
		case <-f.release:
		}
	}
	return f.testSource.Probe(ctx)
}

func (f *testSource) Name() string { return f.name }
func (f *testSource) Probe(context.Context) (source.Probe, error) {
	return source.Probe{Available: true, Scope: source.Scope{Stores: []string{"mine"}}, Capabilities: []source.Capability{f.cap}}, nil
}
func (f *testSource) Start(context.Context, source.Emit) (source.Activation, error) {
	f.starts.Add(1)
	f.done = make(chan error)
	return source.Activation{Evidence: "test confirmed live attachment", Done: f.done}, nil
}
func (f *testSource) Health(context.Context) (source.Health, error) {
	return source.Health{Healthy: f.healthy.Load(), CheckedAt: time.Now()}, nil
}
func (f *testSource) Stop(context.Context) error {
	if f.done != nil {
		close(f.done)
		f.done = nil
	}
	return nil
}

func sourceFixture(t *testing.T, caps ...source.Capability) (*Service, *fakeInventory, []*testSource) {
	t.Helper()
	inv := &fakeInventory{states: map[string]engine.State{}}
	s := NewWithInventories(testConfig(uint32(os.Getuid())), map[string]engine.Inventory{"mine": inv})
	s.sources = source.New(source.Options{HealthInterval: time.Millisecond, CallTimeout: time.Second})
	var adapters []*testSource
	for _, cap := range caps {
		adapter := &testSource{name: cap.Objective, cap: cap}
		adapter.healthy.Store(true)
		if err := s.sources.Register(adapter); err != nil {
			t.Fatal(err)
		}
		adapters = append(adapters, adapter)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.sources.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	waitForSources(t, func() bool {
		for _, status := range s.sources.Status() {
			if !status.Healthy {
				return false
			}
		}
		return true
	})
	return s, inv, adapters
}

func waitForSources(t *testing.T, ready func() bool) {
	t.Helper()
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for !ready() {
		select {
		case <-deadline.C:
			t.Fatal("source state did not settle")
		case <-ticker.C:
		}
	}
}

func TestStrictPrepareUsesLiveSourceHealthAndStoreScope(t *testing.T) {
	s, _, adapters := sourceFixture(t, source.Capability{Objective: source.RemoteDelivery, Mode: source.Delivery})
	peer := protocol.Peer{UID: uint32(os.Getuid())}
	workload := spec.Default()
	workload.Daemon.RemoteDelivery = true
	prepare := func() protocol.Response {
		return s.Handle(t.Context(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, workload)})
	}
	if resp := prepare(); resp.Error != nil || resp.Data.(PrepareResult).Disposition != "prepared" {
		t.Fatalf("healthy measured source did not satisfy requirement: %+v", resp)
	}
	status := s.status("mine", peer.UID)
	if len(status.Sources) != 1 || !status.Sources[0].Healthy {
		t.Fatal("source health missing from status")
	}
	for _, req := range status.Coverage {
		if req.Name == "remote_delivery" && !req.Met {
			t.Fatal("store-scoped source missing from requirement summary")
		}
	}
	adapters[0].healthy.Store(false)
	waitForSources(t, func() bool { return !s.sources.Status()[0].Healthy })
	if resp := prepare(); resp.Error == nil || resp.Error.Code != "coverage_unavailable" || resp.Data.(PrepareResult).LaunchID != "" {
		t.Fatalf("source failure did not refuse strict launch: %+v", resp)
	}
	adapters[0].healthy.Store(true)
	waitForSources(t, func() bool { return s.sources.Status()[0].Healthy })
	if resp := prepare(); resp.Error != nil {
		t.Fatalf("recovered coverage still refused launch: %+v", resp)
	}
	// Explicit operator reprobe replaces the attachment, not just its report.
	before := adapters[0].starts.Load()
	resp := s.Handle(t.Context(), protocol.Peer{UID: 0}, protocol.Request{Method: "reprobe"})
	if resp.Error != nil || adapters[0].starts.Load() != before+1 || !resp.Data.(Status).Sources[0].Healthy {
		t.Fatalf("operator reprobe did not refresh source attachment: %+v", resp)
	}
}

func TestOperatorReprobeRepliesBeforeSocketDeadlineAndExposesEventualOutcome(t *testing.T) {
	s := NewWithInventories(testConfig(uint32(os.Getuid())), map[string]engine.Inventory{"mine": &fakeInventory{states: map[string]engine.State{}}})
	s.sources = source.New(source.Options{HealthInterval: time.Hour, CallTimeout: 2 * protocol.Deadline})
	f := &delayedReprobeSource{testSource: &testSource{name: "sensor", cap: source.Capability{Objective: source.RemoteDelivery, Mode: source.Delivery}}, release: make(chan struct{})}
	f.healthy.Store(true)
	if err := s.sources.Register(f); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.sources.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	waitForSources(t, func() bool { return s.sources.StatusFor("sensor").Healthy })
	f.hold.Store(true)
	defer close(f.release)
	started := time.Now()
	response := s.Handle(t.Context(), protocol.Peer{UID: 0}, protocol.Request{Method: "reprobe"})
	if elapsed := time.Since(started); elapsed >= protocol.Deadline {
		t.Fatalf("reprobe exceeded socket reply budget: %s", elapsed)
	}
	if response.Error == nil || response.Error.Code != "source_reprobe_pending" {
		t.Fatalf("slow refresh was not an explicit pending reply: %+v", response.Error)
	}
	status := response.Data.(Status).Sources[0]
	if status.Reprobe == nil || status.Reprobe.State != "running" || status.Reprobe.StartedAt.IsZero() || status.Healthy {
		t.Fatalf("pending source refresh hidden or falsely healthy: %+v", status)
	}
	f.hold.Store(false)
	f.release <- struct{}{}
	waitForSources(t, func() bool { return s.sources.StatusFor("sensor").Reprobe.State == "completed" })
	status = s.status("", 0).Sources[0]
	if !status.Healthy || status.Reprobe.CompletedAt.IsZero() || status.Session <= 1 {
		t.Fatal("eventual refresh completion missing from status")
	}
}

func TestStrictBindRechecksCoverageAfterPrepare(t *testing.T) {
	s, inv, adapters := sourceFixture(t, source.Capability{Objective: source.RemoteDelivery, Mode: source.Delivery})
	peer := protocol.Peer{UID: uint32(os.Getuid())}
	workload := spec.Default()
	workload.Daemon.RemoteDelivery = true
	prep := s.Handle(t.Context(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, workload)})
	if prep.Error != nil {
		t.Fatal(prep.Error)
	}
	p := prep.Data.(PrepareResult)
	st := managedState(t, p, workload)
	inv.states[st.ID] = st
	adapters[0].healthy.Store(false)
	waitForSources(t, func() bool { return !s.sources.Status()[0].Healthy })
	raw, _ := json.Marshal(BindRequest{LaunchID: p.LaunchID, ContainerID: st.ID})
	resp := s.Handle(t.Context(), peer, protocol.Request{Method: "bind", StoreID: "mine", Payload: raw})
	if resp.Error == nil || resp.Error.Code != "coverage_unavailable" || len(s.targets) != 0 {
		t.Fatalf("bind ignored coverage lost during launch: %+v", resp)
	}
}

func TestBoundStatusHasPerTargetCoverageWithoutInventingAttribution(t *testing.T) {
	s, inv, _ := sourceFixture(t, source.Capability{Objective: source.EventTime, Mode: source.Event, NeedsAttribution: true}, source.Capability{Objective: source.Namespaces, Mode: source.Poll, NeedsAttribution: true})
	peer := protocol.Peer{UID: uint32(os.Getuid())}
	workload := spec.Default()
	prep := s.Handle(t.Context(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, workload)})
	if prep.Error != nil {
		t.Fatal(prep.Error)
	}
	p := prep.Data.(PrepareResult)
	st := managedState(t, p, workload)
	inv.states[st.ID] = st
	raw, _ := json.Marshal(BindRequest{LaunchID: p.LaunchID, ContainerID: st.ID})
	resp := s.Handle(t.Context(), peer, protocol.Request{Method: "bind", StoreID: "mine", Payload: raw})
	if resp.Error != nil {
		t.Fatal(resp.Error)
	}
	status := s.status("mine", peer.UID)
	if len(status.Targets) != 1 || len(status.Targets[0].Coverage) == 0 {
		t.Fatalf("target coverage absent: %+v", status)
	}
	for _, row := range status.Targets[0].Coverage {
		if row.TargetRef != status.Targets[0].TargetRef {
			t.Fatal("coverage belongs to a different target")
		}
		for _, mechanism := range row.Mechanisms {
			if mechanism.Met || mechanism.Attributed {
				t.Fatal("Podman binding was treated as host event attribution")
			}
		}
	}
	workload.Daemon.EventTime = true
	// Use a new name so the refusal specifically concerns attribution coverage.
	workload.Name = "another-target"
	resp = s.Handle(t.Context(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, workload)})
	if resp.Error == nil || resp.Error.Code != "coverage_unavailable" {
		t.Fatalf("unattributed source armed strict event launch: %+v", resp)
	}
}
