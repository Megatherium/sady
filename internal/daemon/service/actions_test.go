package service

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/action"
	"github.com/sloth/sady/internal/daemon/identity"
	"github.com/sloth/sady/internal/daemon/protocol"
	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/hostproc"
	"github.com/sloth/sady/internal/monitor"
	"github.com/sloth/sady/internal/spec"
	"github.com/sloth/sady/internal/verify"
)

type actionProc struct {
	init hostproc.Identity
	cg   string
	gone bool
}

func (p *actionProc) Identity(pid int) (hostproc.Identity, error) {
	if p.gone {
		return hostproc.Identity{}, os.ErrNotExist
	}
	return p.init, nil
}
func (p *actionProc) Cgroup(pid int) (string, error) {
	if pid == 1 || pid == os.Getpid() {
		return "0::/host", nil
	}
	return "0::" + p.cg, nil
}

type actingInventory struct {
	*fakeInventory
	calls  []string
	before func(context.Context, string, string) error
	proc   *actionProc
}

func (a *actingInventory) Action(ctx context.Context, id, verb string) error {
	if a.before != nil {
		if err := a.before(ctx, id, verb); err != nil {
			return err
		}
	}
	a.calls = append(a.calls, id+":"+verb)
	st := a.states[id]
	switch verb {
	case "freeze":
		st.Paused = true
		st.Status = "paused"
	case "unfreeze":
		st.Paused = false
		st.Status = "running"
	case "kill":
		st.Running = false
		st.Paused = false
		st.PID = 0
		st.Status = "exited"
		a.proc.gone = true
	}
	a.states[id] = st
	return nil
}
func armActions(t *testing.T, s *Service, inv *fakeInventory, target BoundTarget) *actingInventory {
	t.Helper()
	s.Config.Interdict.Action = "freeze"
	s.Config.Interdict.RequireConfirmedIdentity = true
	s.Config.Interdict.AutoRules = []string{"boundary.host_namespace", "canary.access"}
	p := &actionProc{init: hostproc.Identity{PID: target.InitPID, StartTicks: 1000}, cg: target.CgroupPath}
	s.actionReader = p
	key := "mine:" + target.Key.ContainerID
	slot := newPollSlot(verify.NewRecord())
	slot.durable = verify.RecordState{Init: p.init}
	if err := s.persist("poll_baseline", pollRecord{Key: target.Key, State: slot.durable}); err != nil {
		t.Fatal(err)
	}
	s.polls[key] = slot
	a := &actingInventory{fakeInventory: inv, proc: p}
	s.inventories["mine"] = a
	return a
}
func nominateAction(t *testing.T, s *Service, target BoundTarget) string {
	t.Helper()
	policy := spec.Default()
	s.reduceSnapshot(t.Context(), target, &policy, namespaceReport(time.Now()))
	for id, i := range s.incidents {
		if i.Action == "freeze" && i.Phase == "pending" {
			return id
		}
	}
	t.Fatalf("no pending incident: %+v", s.incidents)
	return ""
}

func TestDurableIntentOneActorAndTargetLatch(t *testing.T) {
	s, inv, _ := persistentFixture(t)
	defer s.Close()
	target, st := bindForPolling(t, s, inv)
	a := armActions(t, s, inv, target)
	id := nominateAction(t, s, target)
	// Run the actual local monitor against the same critical workload and
	// action adapter. Binding must leave its engine action count at zero.
	st.Privileged = true
	a.states[st.ID] = st
	workload := spec.Default()
	workload.Monitor.ActionOnBreach = "kill"
	m := monitor.New(monitor.Options{Spec: workload, Engine: &monitorActionEngine{a}, Once: true, Stdout: &bytes.Buffer{}, Start: func(context.Context, engine.RunRequest) (monitor.StartResult, error) {
		return monitor.StartResult{ID: st.ID, Bound: true}, nil
	}})
	if _, err := m.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(a.calls) != 0 {
		t.Fatal("CLI acted on bound target")
	}
	a.before = func(_ context.Context, id, verb string) error {
		i := s.incidents[idFromTarget(s, target)]
		if i.Phase != "pending" || i.Init.StartTicks == 0 || i.Candidate == nil {
			t.Fatal("action preceded durable intent")
		}
		// Force a snapshot fsync inside the side-effect hook. It contains the
		// pending intent and demonstrates registry locks aren't held at I/O.
		s.compactAtBytes = 0
		return s.CompactIfNeeded()
	}
	if err := s.executeIncident(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := s.executeIncident(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	i := s.incidents[id]
	if len(a.calls) != 1 || a.calls[0] != st.ID+":freeze" || i.Phase != "verified" || i.Outcome == nil || i.Outcome.Uncertainty == "" {
		t.Fatalf("ownership/result: calls=%v incident=%+v", a.calls, i)
	}
	// Another critical rule can't cause a second actor/decision on this target.
	c := *i.Candidate
	c.ID = "another-rule"
	c.RuleID = "canary.access"
	c.At = time.Now()
	if err := s.recordCandidate(c); err != nil {
		t.Fatal(err)
	}
	if s.incidents[c.ID].Phase != "candidate" {
		t.Fatal("second rule armed another action")
	}
	status := s.status("mine", uint32(os.Getuid()))
	if !status.Targets[0].Untrusted {
		t.Fatal("active intent didn't mark target untrusted")
	}
	for _, reported := range status.Incidents {
		if reported.Outcome != nil {
			reported.Outcome.Uncertainty = "changed"
		}
	}
	if s.incidents[id].Outcome.Uncertainty == "changed" {
		t.Fatal("status mutated outcome")
	}
}
func idFromTarget(s *Service, target BoundTarget) string {
	for id, i := range s.incidents {
		if sameTargetKey(i.Target, target.Key) && i.Phase == "pending" {
			return id
		}
	}
	return ""
}

type monitorActionEngine struct{ *actingInventory }

func (m *monitorActionEngine) Name() string                           { return "fixture" }
func (m *monitorActionEngine) RenderArgs(spec.Spec) ([]string, error) { return nil, nil }
func (m *monitorActionEngine) Run(context.Context, engine.RunRequest) (string, error) {
	return "", errors.New("must use bound launch")
}
func (m *monitorActionEngine) Inspect(c context.Context, id string) (engine.State, error) {
	return m.InspectID(c, id)
}
func (m *monitorActionEngine) Logs(context.Context, string) ([]byte, error) { return nil, nil }
func (m *monitorActionEngine) Remove(context.Context, string) error         { return nil }

func TestCrashPendingRetryChecksDesiredStateAndPreservesLatch(t *testing.T) {
	for _, already := range []bool{false, true} {
		t.Run(map[bool]string{false: "before action", true: "after action before result"}[already], func(t *testing.T) {
			s, inv, reopen := persistentFixture(t)
			target, _ := bindForPolling(t, s, inv)
			a := armActions(t, s, inv, target)
			id := nominateAction(t, s, target)
			cfg := s.Config.Interdict
			if already {
				if err := a.Action(t.Context(), target.Key.ContainerID, "freeze"); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s = reopen()
			defer s.Close()
			s.Config.Interdict = cfg
			s.inventories["mine"] = a
			s.actionReader = a.proc
			if err := s.executeIncident(t.Context(), id); err != nil {
				t.Fatal(err)
			}
			if len(a.calls) != 1 || s.incidents[id].Phase != "verified" || s.incidents[id].Outcome.AlreadyApplied != already || len(s.candidateLatches) != 1 {
				t.Fatalf("retry repeated/lost action: calls=%v incident=%+v", a.calls, s.incidents[id])
			}
			if err := s.CompactIfNeeded(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
func TestActionPolicyAndIdentityGuards(t *testing.T) {
	for _, kind := range []string{"observe", "no allowlist", "no confirmation", "no anchor", "incomplete scan", "low severity", "name reuse", "restart", "pid reuse", "cgroup drift", "new boot", "policy changed"} {
		t.Run(kind, func(t *testing.T) {
			s, inv, _ := persistentFixture(t)
			defer s.Close()
			target, st := bindForPolling(t, s, inv)
			a := armActions(t, s, inv, target)
			policy := spec.Default()
			rep := namespaceReport(time.Now())
			switch kind {
			case "observe":
				s.Config.Interdict.Action = "log"
			case "no allowlist":
				s.Config.Interdict.AutoRules = nil
			case "no confirmation":
				s.Config.Interdict.RequireConfirmedIdentity = false
			case "no anchor":
				s.polls["mine:"+st.ID].durable.Init.StartTicks = 0
			case "incomplete scan":
				rep.Scan.Complete = false
			case "low severity":
				rep.Findings[0].Severity = 1
			}
			s.reduceSnapshot(t.Context(), target, &policy, rep)
			switch kind {
			case "name reuse":
				st.ID = strings.Repeat("b", 64)
				a.states[target.Key.ContainerID] = st
			case "restart":
				st.StartedAt = st.StartedAt.Add(time.Second)
				a.states[st.ID] = st
			case "pid reuse":
				a.proc.init.StartTicks++
			case "cgroup drift":
				a.proc.cg += "-other"
			case "new boot":
				s.bootID = "different"
			case "policy changed":
				s.Config.Interdict.Action = "kill"
			}
			for id := range s.incidents {
				if err := s.executeIncident(t.Context(), id); err != nil {
					t.Fatal(err)
				}
			}
			if len(a.calls) != 0 {
				t.Fatalf("%s acted: %v", kind, a.calls)
			}
			for _, i := range s.incidents {
				if i.Phase == "pending" || i.Phase == "verified" {
					t.Fatalf("guard claimed pending/verified: %+v", i)
				}
			}
		})
	}
}
func TestJournalFailureSuppressesActions(t *testing.T) {
	s, inv, _ := persistentFixture(t)
	target, _ := bindForPolling(t, s, inv)
	a := armActions(t, s, inv, target)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	policy := spec.Default()
	s.reduceSnapshot(t.Context(), target, &policy, namespaceReport(time.Now()))
	if len(s.incidents) != 0 || len(a.calls) != 0 {
		t.Fatal("failed journal armed action")
	}
}
func TestUnfreezeIsDurableAndDoesNotRearm(t *testing.T) {
	s, inv, _ := persistentFixture(t)
	defer s.Close()
	target, _ := bindForPolling(t, s, inv)
	a := armActions(t, s, inv, target)
	id := nominateAction(t, s, target)
	if err := s.executeIncident(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	resp := s.operatorUnfreeze(t.Context(), target.Key.String())
	if resp.Error != nil {
		t.Fatal(resp.Error)
	}
	i := resp.Data.(Incident)
	if i.Phase != "verified" || i.Action != "unfreeze" || len(a.calls) != 2 || s.incidents[id].Phase != "verified" || len(s.candidateLatches) != 1 {
		t.Fatalf("unfreeze rearmed or missing: %+v calls=%v", i, a.calls)
	}
	policy := spec.Default()
	s.reduceSnapshot(t.Context(), target, &policy, namespaceReport(time.Now()))
	if len(a.calls) != 2 || len(s.incidents) != 2 {
		t.Fatal("unfreeze rearmed breach")
	}
}
func TestResetWaitsForActionAndBoundsWait(t *testing.T) {
	s, inv, _ := persistentFixture(t)
	defer s.Close()
	target, _ := bindForPolling(t, s, inv)
	a := armActions(t, s, inv, target)
	id := nominateAction(t, s, target)
	entered, leave := make(chan struct{}), make(chan struct{})
	a.before = func(c context.Context, _ string, _ string) error {
		close(entered)
		select {
		case <-leave:
			return nil
		case <-c.Done():
			return c.Err()
		}
	}
	var wg sync.WaitGroup
	wg.Add(1)
	done := make(chan error, 1)
	go func() { defer wg.Done(); done <- s.executeIncident(t.Context(), id) }()
	<-entered
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	payload := []byte(`{"target_key":"` + target.Key.String() + `"}`)
	r := s.Handle(ctx, protocol.Peer{UID: 0}, protocol.Request{Method: "reset", Payload: payload})
	if r.Error == nil || r.Error.Code != "action_pending" {
		t.Fatalf("reset bypassed executing action: %+v", r)
	}
	close(leave)
	wg.Wait()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	r = s.Handle(t.Context(), protocol.Peer{UID: 0}, protocol.Request{Method: "reset", Payload: payload})
	if r.Error != nil || s.incidents[id].Phase != "reset" {
		t.Fatalf("reset failed: %+v", r)
	}
}

type actionGraphReader struct {
	identityFixtureReader
	processes map[int]hostproc.Process
}

func (r actionGraphReader) Identity(pid int) (hostproc.Identity, error) {
	p, ok := r.processes[pid]
	if !ok {
		return hostproc.Identity{}, os.ErrNotExist
	}
	return p.Identity, nil
}
func (r actionGraphReader) Cgroup(pid int) (string, error) {
	p, ok := r.processes[pid]
	if !ok {
		return "", os.ErrNotExist
	}
	return p.Cgroup, nil
}

func TestEscapedTasksRemainReportedAfterEngineFreeze(t *testing.T) {
	s, inv, _ := persistentFixture(t)
	defer s.Close()
	target, _ := bindForPolling(t, s, inv)
	a := armActions(t, s, inv, target)
	reader := identityFixtureReader{pid: target.InitPID, ticks: 1000, cg: "0::" + target.CgroupPath}
	now := time.Now()
	roots := []identity.Root{{Ref: target.Key.String(), StoreID: "mine", BootID: s.bootID, Init: a.proc.init, CgroupPath: target.CgroupPath}}
	processes := []hostproc.Process{{Identity: hostproc.Identity{PID: 1, StartTicks: 1}, Cgroup: "0::/host"}, {Identity: a.proc.init, Cgroup: reader.cg}, {Identity: hostproc.Identity{PID: 43, StartTicks: 1001, PPID: target.InitPID}, Cgroup: reader.cg}}
	graphReader := actionGraphReader{identityFixtureReader: reader, processes: map[int]hostproc.Process{}}
	for _, p := range processes {
		graphReader.processes[p.Identity.PID] = p
	}
	s.identities = identity.New(s.bootID, graphReader, nil)
	s.identities.SetRunning(true)
	s.identities.Reconcile(t.Context(), identity.Snapshot{StartedAt: now, CapturedAt: now, ValidUntil: now.Add(3 * time.Second), Complete: true, Processes: processes}, roots)
	processes[2].Cgroup = "0::/outside"
	graphReader.processes[43] = processes[2]
	s.identities.Reconcile(t.Context(), identity.Snapshot{StartedAt: now, CapturedAt: now, ValidUntil: now.Add(3 * time.Second), Complete: true, Processes: processes}, roots)
	id := nominateAction(t, s, target)
	if err := s.executeIncident(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	r := s.incidents[id].Outcome
	if r == nil || r.PotentiallyUncontained != 1 || !strings.Contains(r.Uncertainty, "outside") {
		t.Fatalf("escaped task hidden: %+v", r)
	}
}

var _ action.Actor = (*actingInventory)(nil)

func TestActionEndpointTimeoutRecordsUncertainty(t *testing.T) {
	s, inv, _ := persistentFixture(t)
	defer s.Close()
	target, _ := bindForPolling(t, s, inv)
	a := armActions(t, s, inv, target)
	id := nominateAction(t, s, target)
	s.storeTimeout = 20 * time.Millisecond
	a.before = func(c context.Context, _ string, _ string) error { <-c.Done(); return c.Err() }
	started := time.Now()
	if err := s.executeIncident(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	i := s.incidents[id]
	if time.Since(started) > time.Second || i.Phase != "uncertain" || i.Outcome == nil || i.Outcome.Verified || i.Outcome.Error == "" {
		t.Fatalf("unbounded/clean timeout: %+v elapsed=%v", i, time.Since(started))
	}
	if s.targets["mine:"+target.Key.ContainerID].Phase != "uncertain" {
		t.Fatal("store timeout didn't degrade target")
	}
	if err := s.executeIncident(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if len(a.calls) != 0 {
		t.Fatal("uncertain terminal result retried")
	}
}

func TestActionWorkerDrainsJournalAndStops(t *testing.T) {
	s, inv, _ := persistentFixture(t)
	defer s.Close()
	target, _ := bindForPolling(t, s, inv)
	a := armActions(t, s, inv, target)
	id := nominateAction(t, s, target)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() { s.runActions(ctx, "mine"); close(done) }()
	deadline := time.Now().Add(time.Second)
	for {
		s.mu.Lock()
		phase := s.incidents[id].Phase
		s.mu.Unlock()
		if phase == "verified" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("worker failed to drain durable intent")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("action worker did not stop")
	}
	if len(a.calls) != 1 {
		t.Fatalf("worker actions=%v", a.calls)
	}
}
