package service

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/protocol"
	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/spec"
)

func persistentFixture(t *testing.T) (*Service, *fakeInventory, func() *Service) {
	t.Helper()
	c := testConfig(uint32(os.Getuid()))
	c.StateDir = filepath.Join(t.TempDir(), "state")
	inv := &fakeInventory{states: map[string]engine.State{}}
	reopen := func() *Service {
		s, err := OpenWithInventories(c, map[string]engine.Inventory{"mine": inv})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	return reopen(), inv, reopen
}

func TestPreparedLaunchAndBoundTargetRecoverAcrossRestart(t *testing.T) {
	s, inv, reopen := persistentFixture(t)
	peer := protocol.Peer{UID: uint32(os.Getuid())}
	workload := spec.Default()
	prep := s.Handle(t.Context(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, workload)})
	if prep.Error != nil {
		t.Fatal(prep.Error)
	}
	p := prep.Data.(PrepareResult)
	st := managedState(t, p, workload)
	inv.states[st.ID] = st
	_ = s.Close() // Crash after prepare, before bind.
	s = reopen()
	if _, ok := s.prepared[p.LaunchID]; !ok {
		t.Fatal("unexpired prepared launch was not recovered")
	}
	raw, _ := json.Marshal(BindRequest{LaunchID: p.LaunchID, ContainerID: st.ID})
	bound := s.Handle(t.Context(), peer, protocol.Request{Method: "bind", StoreID: "mine", Payload: raw})
	if bound.Error != nil {
		t.Fatal(bound.Error)
	}
	target := bound.Data.(BoundTarget)
	_ = s.Close() // Crash after durable binding, before later lifecycle work.
	s = reopen()
	defer s.Close()
	status := s.Handle(t.Context(), peer, protocol.Request{Method: "status", StoreID: "mine"}).Data.(Status)
	if len(status.Targets) != 1 || !sameTargetKey(status.Targets[0].Key, target.Key) || status.Targets[0].Phase != "monitoring" {
		t.Fatalf("bound identity was not recovered and reconciled: %+v", status)
	}
}

func TestInterruptedBindingRemainsUnboundAfterRestart(t *testing.T) {
	s, _, reopen := persistentFixture(t)
	peer := protocol.Peer{UID: uint32(os.Getuid())}
	prep := s.Handle(t.Context(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, spec.Default())})
	if prep.Error != nil {
		t.Fatal(prep.Error)
	}
	p := prep.Data.(PrepareResult)
	id := strings.Repeat("a", 64)
	if err := s.persist("attempt", bindingAttempt{StoreID: "mine", LaunchID: p.LaunchID, ContainerID: id, At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	_ = s.Close() // Crash after intent, before target binding or failure.
	s = reopen()
	defer s.Close()
	status := s.Handle(t.Context(), peer, protocol.Request{Method: "status", StoreID: "mine"}).Data.(Status)
	if len(status.Unbound) != 1 || status.Unbound[0].Code != "binding_interrupted" || status.Unbound[0].ContainerID != id || len(status.Targets) != 0 {
		t.Fatalf("interrupted binding invented clean state: %+v", status)
	}
	if _, ok := s.prepared[p.LaunchID]; ok {
		t.Fatal("attempted launch became bindable again")
	}
}

func TestCrashAfterDurableTargetBeforeResponse(t *testing.T) {
	s, inv, reopen := persistentFixture(t)
	peer := protocol.Peer{UID: uint32(os.Getuid())}
	workload := spec.Default()
	prep := s.Handle(t.Context(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, workload)})
	if prep.Error != nil {
		t.Fatal(prep.Error)
	}
	p := prep.Data.(PrepareResult)
	st := managedState(t, p, workload)
	inv.states[st.ID] = st
	if err := s.persist("attempt", bindingAttempt{StoreID: "mine", LaunchID: p.LaunchID, ContainerID: st.ID, At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	target := BoundTarget{Key: TargetKey{BootID: s.bootID, StoreID: "mine", ContainerID: st.ID, LaunchID: p.LaunchID, StartedAt: st.StartedAt}, Name: st.Name, InitPID: st.PID, CgroupPath: st.CgroupPath, BoundAt: time.Now(), Phase: "monitoring"}
	target.PolicyDigest, target.ArgsDigest, target.Renderer = p.PolicyDigest, p.ArgsDigest, RendererVersion
	target.CommandDigest = commandDigest(st.CreateCommand)
	if err := s.persist("target", target); err != nil {
		t.Fatal(err)
	}
	_ = s.Close() // Journal contains binding, but no in-memory target or reply.
	s = reopen()
	defer s.Close()
	status := s.Handle(t.Context(), peer, protocol.Request{Method: "status", StoreID: "mine"}).Data.(Status)
	if len(status.Targets) != 1 || status.Targets[0].Phase != "monitoring" || len(status.Unbound) != 0 {
		t.Fatalf("durable bind was lost after crash: %+v", status)
	}
}

func TestStoppedAndUnboundStayDistinctAcrossRestart(t *testing.T) {
	s, inv, reopen := persistentFixture(t)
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
	if resp := s.Handle(t.Context(), peer, protocol.Request{Method: "bind", StoreID: "mine", Payload: raw}); resp.Error != nil {
		t.Fatal(resp.Error)
	}
	st.Running, st.PID = false, 0
	inv.states[st.ID] = st
	if err := s.ReconcileStore(t.Context(), "mine"); err != nil {
		t.Fatal(err)
	}
	if resp := s.rejectBind("mine", BindRequest{LaunchID: strings.Repeat("b", 32), ContainerID: strings.Repeat("b", 64)}, "identity_mismatch", "different target"); resp.Error == nil {
		t.Fatal("expected unbound failure")
	}
	_ = s.Close()
	s = reopen()
	defer s.Close()
	status := s.Handle(t.Context(), peer, protocol.Request{Method: "status", StoreID: "mine"}).Data.(Status)
	if len(status.Targets) != 1 || status.Targets[0].Phase != "stopped" || len(status.Unbound) != 1 || status.Unbound[0].Code != "identity_mismatch" {
		t.Fatalf("stopped and unbound were conflated: %+v", status)
	}
}

func TestRecoveredIdentityChangeStaysUncertain(t *testing.T) {
	for _, variant := range []string{"process", "policy_label", "command"} {
		t.Run(variant, func(t *testing.T) {
			s, inv, reopen := persistentFixture(t)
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
			bound := s.Handle(t.Context(), peer, protocol.Request{Method: "bind", StoreID: "mine", Payload: raw})
			if bound.Error != nil {
				t.Fatal(bound.Error)
			}
			key := bound.Data.(BoundTarget).Key
			_ = s.Close()
			switch variant {
			case "process":
				st.StartedAt = st.StartedAt.Add(time.Second)
				st.PID++
			case "policy_label":
				st.Labels[LabelPolicyDigest] = "different-policy"
			case "command":
				st.CreateCommand = append(st.CreateCommand, "--privileged")
			}
			inv.states[st.ID] = st
			s = reopen()
			defer s.Close()
			status := s.Handle(t.Context(), peer, protocol.Request{Method: "status", StoreID: "mine"}).Data.(Status)
			if len(status.Targets) != 1 || status.Targets[0].Phase != "uncertain" {
				t.Fatalf("changed identity was silently rearmed: %+v", status)
			}
			if err := s.RecordIncidentIntent(key, "unsafe", "freeze"); err == nil {
				t.Fatal("uncertain recovered target gained action authority")
			}
		})
	}
}

func TestTornJournalTailIsReportedAfterReplay(t *testing.T) {
	s, _, reopen := persistentFixture(t)
	peer := protocol.Peer{UID: uint32(os.Getuid())}
	prep := s.Handle(t.Context(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, spec.Default())})
	if prep.Error != nil {
		t.Fatal(prep.Error)
	}
	id := prep.Data.(PrepareResult).LaunchID
	path := filepath.Join(s.Config.StateDir, "state.journal")
	_ = s.Close()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte{0, 0, 0, 20, '{'}); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	s = reopen()
	defer s.Close()
	status := s.Handle(t.Context(), peer, protocol.Request{Method: "status", StoreID: "mine"}).Data.(Status)
	if status.RecoveryWarning == "" {
		t.Fatal("torn tail was not exposed to operator")
	}
	if status.Journal.State != "ok" || status.Journal.Recovery == nil || status.Journal.Recovery.At.IsZero() || status.Journal.Recovery.BootID != s.bootID {
		t.Fatalf("recovery warning lacks journal health/time/boot context: %+v", status.Journal)
	}
	if _, ok := s.prepared[id]; !ok {
		t.Fatal("complete prepare record was lost with torn tail")
	}
	_ = s.Close()
	s = reopen()
	defer s.Close()
	status = s.status("mine", peer.UID)
	if status.RecoveryWarning != "" || status.Journal.Recovery != nil {
		t.Fatalf("old recovery warning survived a clean restart: %+v", status)
	}
}

func TestIncidentIntentResultAndResetSurviveRestart(t *testing.T) {
	s, inv, reopen := persistentFixture(t)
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
	bound := s.Handle(t.Context(), peer, protocol.Request{Method: "bind", StoreID: "mine", Payload: raw})
	if bound.Error != nil {
		t.Fatal(bound.Error)
	}
	key := bound.Data.(BoundTarget).Key
	if err := s.RecordIncidentIntent(key, "incident-1", "freeze"); err != nil {
		t.Fatal(err)
	}
	_ = s.Close() // Crash before action result.
	s = reopen()
	status := s.Handle(t.Context(), peer, protocol.Request{Method: "status", StoreID: "mine"}).Data.(Status)
	if len(status.Incidents) != 1 || status.Incidents[0].Phase != "pending" {
		t.Fatalf("pending intent disappeared: %+v", status)
	}
	if err := s.RecordActionResult("incident-1", "frozen state verified", true); err != nil {
		t.Fatal(err)
	}
	_ = s.Close() // Crash after result, before operator reset.
	s = reopen()
	status = s.Handle(t.Context(), peer, protocol.Request{Method: "status", StoreID: "mine"}).Data.(Status)
	if len(status.Incidents) != 1 || status.Incidents[0].Phase != "verified" {
		t.Fatalf("action result disappeared: %+v", status)
	}
	resetRaw, _ := json.Marshal(TargetRequest{TargetKey: key.String()})
	reset := s.Handle(t.Context(), protocol.Peer{UID: 0}, protocol.Request{Method: "reset", Payload: resetRaw})
	if reset.Error != nil {
		t.Fatal(reset.Error)
	}
	_ = s.Close()
	s = reopen()
	defer s.Close()
	status = s.Handle(t.Context(), peer, protocol.Request{Method: "status", StoreID: "mine"}).Data.(Status)
	if len(status.Incidents) != 1 || status.Incidents[0].Phase != "reset" {
		t.Fatalf("operator reset disappeared: %+v", status)
	}
}

func TestExpiredPrepareAndFinalizedRetention(t *testing.T) {
	s, _, reopen := persistentFixture(t)
	s.prepareTTL = 15 * time.Millisecond
	peer := protocol.Peer{UID: uint32(os.Getuid())}
	prep := s.Handle(t.Context(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, spec.Default())})
	if prep.Error != nil {
		t.Fatal(prep.Error)
	}
	id := prep.Data.(PrepareResult).LaunchID
	now := time.Now()
	oldID := strings.Repeat("0", 64)
	old := BoundTarget{Key: TargetKey{BootID: s.bootID, StoreID: "mine", ContainerID: oldID, LaunchID: id, StartedAt: now.Add(-9 * 24 * time.Hour)}, Name: "expired-finalized", BoundAt: now.Add(-9 * 24 * time.Hour), Phase: "finalized", FinalizedAt: now.Add(-8 * 24 * time.Hour)}
	if err := s.persist("target", old); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= maxFinalizedTargets+5; i++ {
		containerID := fmt.Sprintf("%064x", i)
		target := BoundTarget{Key: TargetKey{BootID: s.bootID, StoreID: "mine", ContainerID: containerID, LaunchID: id, StartedAt: now}, Name: fmt.Sprintf("agent-%d", i), BoundAt: now.Add(-time.Hour), Phase: "finalized", FinalizedAt: now.Add(time.Duration(i) * time.Millisecond)}
		if err := s.persist("target", target); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.Close()
	time.Sleep(20 * time.Millisecond)
	s = reopen()
	if len(s.prepared) != 0 || len(s.targets) != maxFinalizedTargets {
		t.Fatalf("expiry or retention failed: prepared=%d targets=%d", len(s.prepared), len(s.targets))
	}
	if _, exists := s.targets["mine:"+oldID]; exists {
		t.Fatal("finalized target exceeded age retention")
	}
	before, err := s.journal.Size()
	if err != nil {
		t.Fatal(err)
	}
	s.compactAtBytes = 1
	if err := s.CompactIfNeeded(); err != nil {
		t.Fatal(err)
	}
	after, err := s.journal.Size()
	if err != nil || after >= before {
		t.Fatalf("pruned state remained in journal: before=%d after=%d err=%v", before, after, err)
	}
	_ = s.Close()
	s = reopen()
	defer s.Close()
	if len(s.targets) != maxFinalizedTargets {
		t.Fatalf("pruned finalized targets reappeared after replay: %d", len(s.targets))
	}
}

type waitingInventory struct {
	*fakeInventory
	blockID string
	entered chan struct{}
}

func (w *waitingInventory) InspectID(ctx context.Context, id string) (engine.State, error) {
	if id != w.blockID {
		return w.fakeInventory.InspectID(ctx, id)
	}
	close(w.entered)
	<-ctx.Done()
	return engine.State{}, ctx.Err()
}

func TestCompactionPreservesBindingInProgressAndIncidentState(t *testing.T) {
	s, inv, reopen := persistentFixture(t)
	defer s.Close()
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
	bound := s.Handle(t.Context(), peer, protocol.Request{Method: "bind", StoreID: "mine", Payload: raw})
	if bound.Error != nil {
		t.Fatal(bound.Error)
	}
	if err := s.RecordIncidentIntent(bound.Data.(BoundTarget).Key, "pending-incident", "freeze"); err != nil {
		t.Fatal(err)
	}
	workload.Name = "binding-in-progress"
	prep = s.Handle(t.Context(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, workload)})
	if prep.Error != nil {
		t.Fatal(prep.Error)
	}
	pending := prep.Data.(PrepareResult)
	pendingState := managedState(t, pending, workload)
	pendingState.ID = strings.Repeat("b", 64)
	inv.states[pendingState.ID] = pendingState
	workload.Name = "prepared-only"
	prep = s.Handle(t.Context(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, workload)})
	if prep.Error != nil {
		t.Fatal(prep.Error)
	}
	preparedID := prep.Data.(PrepareResult).LaunchID
	waiting := &waitingInventory{fakeInventory: inv, blockID: pendingState.ID, entered: make(chan struct{})}
	s.inventories["mine"] = waiting
	s.compactAtBytes = 1
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan protocol.Response, 1)
	raw, _ = json.Marshal(BindRequest{LaunchID: pending.LaunchID, ContainerID: pendingState.ID})
	go func() { done <- s.Handle(ctx, peer, protocol.Request{Method: "bind", StoreID: "mine", Payload: raw}) }()
	select {
	case <-waiting.entered:
	case <-time.After(time.Second):
		t.Fatal("binding did not enter Podman inspection")
	}
	before, err := s.journal.Size()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompactIfNeeded(); err != nil {
		t.Fatal(err)
	}
	after, err := s.journal.Size()
	if err != nil || after >= before {
		t.Fatalf("journal did not discard prior state records: before=%d after=%d err=%v", before, after, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	cancel() // Crash after compaction while the bind is still awaiting inspect.
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("interrupted bind did not finish")
	}
	s = reopen()
	defer s.Close()
	status := s.Handle(t.Context(), peer, protocol.Request{Method: "status", StoreID: "mine"}).Data.(Status)
	if len(status.Targets) != 1 || status.Targets[0].Phase != "monitoring" || len(status.Incidents) != 1 || status.Incidents[0].Phase != "pending" {
		t.Fatalf("snapshot lost live state: %+v", status)
	}
	if len(status.Unbound) != 1 || status.Unbound[0].LaunchID != pending.LaunchID || status.Unbound[0].Code != "binding_interrupted" {
		t.Fatalf("snapshot lost in-progress binding: %+v", status)
	}
	if _, ok := s.prepared[preparedID]; !ok {
		t.Fatal("snapshot lost unexpired prepare")
	}
}
