package service

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/config"
	"github.com/sloth/sady/internal/daemon/protocol"
	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/engine/podman"
	"github.com/sloth/sady/internal/harden"
	"github.com/sloth/sady/internal/spec"
)

func testConfig(uid uint32) config.Config {
	other := uid + 1
	return config.Config{
		Socket: "/run/sady/daemon.sock", StateDir: "/var/lib/sady", AllowedUsers: []uint32{uid, other},
		Stores: []config.Store{
			{ID: "mine", OwnerUID: uid, Kind: storeKind(uid), Socket: "/run/podman/mine.sock"},
			{ID: "other", OwnerUID: other, Kind: "rootless", Socket: "/run/podman/other.sock"},
		},
		Launch: config.Launch{OnDaemonAbsent: "warn_local"}, Interdict: config.Interdict{Action: "log"},
	}
}

type fakeInventory struct {
	states    map[string]engine.State
	listErr   error
	listCalls int
}

func (f *fakeInventory) InspectID(_ context.Context, id string) (engine.State, error) {
	st, ok := f.states[id]
	if !ok {
		return engine.State{}, engine.ErrNotFound
	}
	return st, nil
}
func (f *fakeInventory) ListManaged(context.Context) ([]engine.State, error) {
	f.listCalls++
	if f.listErr != nil {
		return nil, f.listErr
	}
	var result []engine.State
	for _, st := range f.states {
		result = append(result, st)
	}
	return result, nil
}

func TestEventBurstHasBoundedReconciliation(t *testing.T) {
	uid := uint32(os.Getuid())
	inv := &fakeInventory{states: map[string]engine.State{}}
	svc := NewWithInventories(testConfig(uid), map[string]engine.Inventory{"mine": inv})
	peer := protocol.Peer{UID: uid}
	workload := spec.Default()
	prep := svc.Handle(t.Context(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, workload)})
	if prep.Error != nil {
		t.Fatal(prep.Error)
	}
	p := prep.Data.(PrepareResult)
	st := managedState(t, p, workload)
	inv.states[st.ID] = st
	raw, _ := json.Marshal(BindRequest{LaunchID: p.LaunchID, ContainerID: st.ID})
	if bind := svc.Handle(t.Context(), peer, protocol.Request{Method: "bind", StoreID: "mine", Payload: raw}); bind.Error != nil {
		t.Fatal(bind.Error)
	}
	before := inv.listCalls
	for range 1000 {
		if err := svc.observeEvent(t.Context(), "mine", engine.Event{ContainerID: st.ID, Action: "start"}); err != nil {
			t.Fatal(err)
		}
		if err := svc.observeEvent(t.Context(), "mine", engine.Event{ContainerID: strings.Repeat("b", 64), Action: "remove"}); err != nil {
			t.Fatal(err)
		}
		if err := svc.observeEvent(t.Context(), "mine", engine.Event{ContainerID: st.ID, Action: "remove"}); err != nil {
			t.Fatal(err)
		}
	}
	if got := inv.listCalls - before; got != 1 {
		t.Fatalf("event burst caused %d full store scans, want 1", got)
	}
	delete(inv.states, st.ID)
	if err := svc.ReconcileStore(t.Context(), "mine"); err != nil {
		t.Fatal(err)
	}
	status := svc.Handle(t.Context(), peer, protocol.Request{Method: "status", StoreID: "mine"}).Data.(Status)
	if inv.listCalls-before != 2 || len(status.Targets) != 1 || status.Targets[0].Phase != "finalized" {
		t.Fatalf("periodic backstop did not drain queued removal: calls=%d status=%+v", inv.listCalls-before, status)
	}
}
func (f *fakeInventory) Events(ctx context.Context, _ time.Time, _ func(engine.Event) error) error {
	<-ctx.Done()
	return ctx.Err()
}

func managedState(t *testing.T, p PrepareResult, s spec.Spec) engine.State {
	t.Helper()
	completed, err := s.ApplyDefaults()
	if err != nil {
		t.Fatal(err)
	}
	args, err := harden.Args(completed, harden.Options{Binary: "podman"})
	if err != nil {
		t.Fatal(err)
	}
	labels := LaunchLabels(p)
	labels["sady.managed"] = "true"
	now := time.Now()
	return engine.State{
		ID: strings.Repeat("a", 64), Name: completed.Name, Created: now, StartedAt: now,
		Running: true, PID: 12345, CgroupPath: "/user.slice/libpod-test.scope", Labels: labels,
		CreateCommand: append([]string{"podman"}, podman.LaunchArgs(args, LaunchLabels(p))...),
	}
}

func TestPausedPodmanReconciliationKeepsIdentityGuards(t *testing.T) {
	for _, change := range []string{"unchanged", "pid reused", "cgroup changed"} {
		t.Run(change, func(t *testing.T) {
			inv := &fakeInventory{states: map[string]engine.State{}}
			s := NewWithInventories(testConfig(uint32(os.Getuid())), map[string]engine.Inventory{"mine": inv})
			target, st := bindForPolling(t, s, inv)
			if change == "pid reused" {
				st.PID++
			}
			if change == "cgroup changed" {
				st.CgroupPath += "-other"
			}
			// Exercise the real adapter boundary: paused Podman readback has
			// Running=false while the init still needs live identity checks.
			raw, err := json.Marshal([]any{map[string]any{
				"Id": st.ID, "Name": st.Name,
				"State": map[string]any{"Status": "paused", "Running": false, "Paused": true,
					"Pid": st.PID, "CgroupPath": st.CgroupPath, "StartedAt": st.StartedAt},
				"Config": map[string]any{"Labels": st.Labels, "CreateCommand": st.CreateCommand},
			}})
			if err != nil {
				t.Fatal(err)
			}
			st, err = podman.DecodeInspect(raw)
			if err != nil {
				t.Fatal(err)
			}
			inv.states[st.ID] = st
			if err := s.ReconcileStore(t.Context(), "mine"); err != nil {
				t.Fatal(err)
			}
			got := s.status("mine", uint32(os.Getuid())).Targets[0]
			want := "uncertain"
			if change == "unchanged" {
				want = "monitoring"
			}
			if got.Phase != want || got.Key != target.Key {
				t.Fatalf("paused %s: phase=%s want=%s target=%+v", change, got.Phase, want, got)
			}
		})
	}
}

func TestBindConsumesLaunchAndReconcilesWithoutClient(t *testing.T) {
	uid := uint32(os.Getuid())
	inv := &fakeInventory{states: map[string]engine.State{}}
	svc := NewWithInventories(testConfig(uid), map[string]engine.Inventory{"mine": inv})
	peer := protocol.Peer{UID: uid}
	workload := spec.Default()
	workload.Daemon.Required = true
	prep := svc.Handle(t.Context(), peer, protocol.Request{Method: "prepare", Payload: preparePayload(t, workload)})
	if prep.Error != nil {
		t.Fatalf("prepare: %+v", prep.Error)
	}
	p := prep.Data.(PrepareResult)
	if p.Disposition != "prepared" || p.StoreID != "mine" {
		t.Fatalf("prepare decision: %+v", p)
	}
	st := managedState(t, p, workload)
	inv.states[st.ID] = st
	raw, _ := json.Marshal(BindRequest{LaunchID: p.LaunchID, ContainerID: st.ID})
	bind := svc.Handle(t.Context(), peer, protocol.Request{Method: "bind", StoreID: "mine", Payload: raw})
	if bind.Error != nil {
		t.Fatalf("bind: %+v", bind.Error)
	}
	target := bind.Data.(BoundTarget)
	if target.Key.ContainerID != st.ID || target.InitPID != st.PID || target.Key.StartedAt.IsZero() || target.StartToBindGap < 0 {
		t.Fatalf("bound identity: %+v", target)
	}
	if replay := svc.Handle(t.Context(), peer, protocol.Request{Method: "bind", StoreID: "mine", Payload: raw}); replay.Error == nil || replay.Error.Code != "unknown_launch" {
		t.Fatalf("replayed launch: %+v", replay)
	}
	if err := svc.ReconcileStore(t.Context(), "mine"); err != nil {
		t.Fatal(err)
	}
	status := svc.Handle(t.Context(), peer, protocol.Request{Method: "status", StoreID: "mine"}).Data.(Status)
	if len(status.Targets) != 1 || status.Targets[0].Phase != "monitoring" {
		t.Fatalf("target disappeared after client exit: %+v", status)
	}
	st.Running, st.PID = false, 0
	inv.states[st.ID] = st
	if err := svc.ReconcileStore(t.Context(), "mine"); err != nil {
		t.Fatal(err)
	}
	status = svc.Handle(t.Context(), peer, protocol.Request{Method: "status", StoreID: "mine"}).Data.(Status)
	if status.Targets[0].Phase != "stopped" {
		t.Fatalf("stop not reconciled: %+v", status.Targets[0])
	}
	delete(inv.states, st.ID)
	st.ID = strings.Repeat("b", 64)
	st.Running = true
	inv.states[st.ID] = st
	if err := svc.ReconcileStore(t.Context(), "mine"); err != nil {
		t.Fatal(err)
	}
	status = svc.Handle(t.Context(), peer, protocol.Request{Method: "status", StoreID: "mine"}).Data.(Status)
	if status.Targets[0].Phase != "uncertain" || !strings.Contains(status.Targets[0].Reason, "name reused") {
		t.Fatalf("name reuse not detected: %+v", status.Targets[0])
	}
	delete(inv.states, st.ID)
	if err := svc.observeEvent(t.Context(), "mine", engine.Event{ContainerID: target.Key.ContainerID, Action: "remove", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	status = svc.Handle(t.Context(), peer, protocol.Request{Method: "status", StoreID: "mine"}).Data.(Status)
	if status.Targets[0].Phase != "finalized" {
		t.Fatalf("remove event not reconciled: %+v", status.Targets[0])
	}
	if err := svc.ReconcileStore(t.Context(), "mine"); err != nil {
		t.Fatal(err)
	}
	status = svc.Handle(t.Context(), peer, protocol.Request{Method: "status", StoreID: "mine"}).Data.(Status)
	if status.Targets[0].Phase != "finalized" {
		t.Fatalf("finalized target regressed: %+v", status.Targets[0])
	}
}

func TestBindRejectsLabelAndArgvMismatch(t *testing.T) {
	for _, variant := range []string{"label", "argv", "old"} {
		t.Run(variant, func(t *testing.T) {
			uid := uint32(os.Getuid())
			inv := &fakeInventory{states: map[string]engine.State{}}
			svc := NewWithInventories(testConfig(uid), map[string]engine.Inventory{"mine": inv})
			peer := protocol.Peer{UID: uid}
			workload := spec.Default()
			prep := svc.Handle(t.Context(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, workload)})
			if prep.Error != nil {
				t.Fatal(prep.Error)
			}
			p := prep.Data.(PrepareResult)
			st := managedState(t, p, workload)
			want := ""
			switch variant {
			case "label":
				st.Labels[LabelPolicyDigest] = "wrong"
				want = "label_mismatch"
			case "argv":
				st.CreateCommand = append(st.CreateCommand, "--privileged")
				want = "argv_mismatch"
			case "old":
				st.Created = time.Now().Add(-time.Hour)
				want = "name_reused"
			}
			inv.states[st.ID] = st
			raw, _ := json.Marshal(BindRequest{LaunchID: p.LaunchID, ContainerID: st.ID})
			resp := svc.Handle(t.Context(), peer, protocol.Request{Method: "bind", StoreID: "mine", Payload: raw})
			if resp.Error == nil || resp.Error.Code != want {
				t.Fatalf("%s: %+v", variant, resp)
			}
			status := svc.Handle(t.Context(), peer, protocol.Request{Method: "status", StoreID: "mine"}).Data.(Status)
			if len(status.Unbound) != 1 || status.Unbound[0].ContainerID != st.ID || status.Unbound[0].Code != want {
				t.Fatalf("bind failure not retained: %+v", status)
			}
		})
	}
}

func TestPreparedLaunchExpiresWithoutAnotherPrepare(t *testing.T) {
	uid := uint32(os.Getuid())
	svc := NewWithInventories(testConfig(uid), map[string]engine.Inventory{"mine": &fakeInventory{states: map[string]engine.State{}}})
	svc.prepareTTL = 20 * time.Millisecond
	peer := protocol.Peer{UID: uid}
	resp := svc.Handle(t.Context(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, spec.Default())})
	if resp.Error != nil {
		t.Fatal(resp.Error)
	}
	id := resp.Data.(PrepareResult).LaunchID
	deadline := time.Now().Add(time.Second)
	for {
		svc.mu.Lock()
		_, exists := svc.prepared[id]
		svc.mu.Unlock()
		if !exists {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("prepared launch was not independently expired")
		}
		time.Sleep(5 * time.Millisecond)
	}
	raw, _ := json.Marshal(BindRequest{LaunchID: id, ContainerID: strings.Repeat("a", 64)})
	bind := svc.Handle(t.Context(), peer, protocol.Request{Method: "bind", StoreID: "mine", Payload: raw})
	if bind.Error == nil || bind.Error.Code != "unknown_launch" {
		t.Fatalf("expired launch remained bindable: %+v", bind)
	}
}

func TestPrepareRejectsRawEngineArguments(t *testing.T) {
	uid := uint32(os.Getuid())
	svc := NewWithInventories(testConfig(uid), map[string]engine.Inventory{"mine": &fakeInventory{states: map[string]engine.State{}}})
	var body PrepareRequest
	if err := json.Unmarshal(preparePayload(t, spec.Default()), &body); err != nil {
		t.Fatal(err)
	}
	body.Invocation.ExtraArgs = []string{"--privileged"}
	raw, _ := json.Marshal(body)
	resp := svc.Handle(t.Context(), protocol.Peer{UID: uid}, protocol.Request{Method: "prepare", StoreID: "mine", Payload: raw})
	if resp.Error == nil || resp.Error.Code != "unsupported_invocation" {
		t.Fatalf("raw engine arguments were accepted: %+v", resp)
	}
}

func storeKind(uid uint32) string {
	if uid == 0 {
		return "rootful"
	}
	return "rootless"
}

func preparePayload(t *testing.T, workload spec.Spec) json.RawMessage {
	t.Helper()
	completed, err := workload.ApplyDefaults()
	if err != nil {
		t.Fatal(err)
	}
	args, err := harden.Args(completed, harden.Options{Binary: "podman"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(PrepareRequest{Spec: completed, RenderedArgs: args, RendererVersion: RendererVersion, Invocation: Invocation{Binary: "podman"}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPolicyAndPerMethodAuthorization(t *testing.T) {
	uid := uint32(os.Getuid())
	s := New(testConfig(uid))
	peer := protocol.Peer{UID: uid}
	payload := preparePayload(t, spec.Default())
	prep := s.Handle(context.Background(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: payload})
	if prep.Error != nil {
		t.Fatalf("prepare: %+v", prep.Error)
	}
	result := prep.Data.(PrepareResult)
	if result.Disposition != "local_only" || result.LaunchID == "" || len(result.Requirements) == 0 {
		t.Fatalf("unexpected coverage: %+v", result)
	}
	bindRaw, _ := json.Marshal(BindRequest{LaunchID: result.LaunchID, ContainerID: strings.Repeat("a", 64)})
	bind := s.Handle(context.Background(), peer, protocol.Request{Method: "bind", StoreID: "mine", Payload: bindRaw})
	if bind.Error == nil || bind.Error.Code != "binding_unavailable" {
		t.Fatalf("bind: %+v", bind)
	}
	for _, method := range []string{"prepare", "bind", "status"} {
		resp := s.Handle(context.Background(), peer, protocol.Request{Method: method, StoreID: "other", Payload: payload})
		if resp.Error == nil || resp.Error.Code != "unauthorized" {
			t.Fatalf("%s allowed cross-user store: %+v", method, resp)
		}
	}
	if uid != 0 {
		for _, method := range []string{"reprobe", "reset", "unfreeze"} {
			resp := s.Handle(context.Background(), peer, protocol.Request{Method: method})
			if resp.Error == nil || resp.Error.Code != "unauthorized" {
				t.Fatalf("%s allowed non-root peer: %+v", method, resp)
			}
		}
	} else {
		// Handler authorization is also checked for a synthetic non-root peer.
		resp := s.Handle(context.Background(), protocol.Peer{UID: 1}, protocol.Request{Method: "unfreeze"})
		if resp.Error == nil || resp.Error.Code != "unauthorized" {
			t.Fatalf("unfreeze allowed non-root peer: %+v", resp)
		}
	}
	strict := spec.Default()
	strict.Daemon.EventTime = true
	resp := s.Handle(context.Background(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, strict)})
	if resp.Error == nil || resp.Error.Code != "coverage_unavailable" {
		t.Fatalf("strict launch downgraded: %+v", resp)
	}
	denial := resp.Data.(PrepareResult)
	if denial.Disposition != "refused" || len(denial.Missing) == 0 || denial.LaunchID != "" {
		t.Fatalf("strict result: %+v", denial)
	}
	policy := testConfig(uid)
	policy.Launch.OnDaemonAbsent = "refuse"
	resp = New(policy).Handle(context.Background(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: payload})
	if resp.Error == nil || resp.Error.Code != "coverage_unavailable" {
		t.Fatalf("host strict policy downgraded: %+v", resp)
	}
}

func TestSocketRejectsCrossUserStoreAndTamperedArgs(t *testing.T) {
	uid := uint32(os.Getuid())
	c := testConfig(uid)
	path := filepath.Join(t.TempDir(), "sady.sock")
	l, err := protocol.Listen(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = protocol.Serve(ctx, l, New(c)) }()
	payload := preparePayload(t, spec.Default())
	resp, err := protocol.Call(ctx, path, protocol.Request{Method: "prepare", StoreID: "other", Payload: payload})
	if err != nil || resp.Error == nil || resp.Error.Code != "unauthorized" {
		t.Fatalf("cross-user socket request: %+v %v", resp, err)
	}
	var prep PrepareRequest
	if err := json.Unmarshal(payload, &prep); err != nil {
		t.Fatal(err)
	}
	prep.RenderedArgs = append(prep.RenderedArgs, "--privileged")
	tampered, _ := json.Marshal(prep)
	resp, err = protocol.Call(ctx, path, protocol.Request{Method: "prepare", StoreID: "mine", Payload: tampered})
	if err != nil || resp.Error == nil || resp.Error.Code != "render_mismatch" {
		t.Fatalf("tampered args: %+v %v", resp, err)
	}
}
