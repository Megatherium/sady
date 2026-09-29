package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/protocol"
	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/engine/podman"
	"github.com/sloth/sady/internal/spec"
)

// Model a store that accepts a call and never replies. Like CommandContext,
// this adapter exits only when the daemon cancels its operation context.
type silentInventory struct {
	entered chan string
}

func (i *silentInventory) wait(ctx context.Context, method string) error {
	if _, ok := ctx.Deadline(); !ok {
		return fmt.Errorf("%s has no deadline", method)
	}
	i.entered <- method
	<-ctx.Done()
	return ctx.Err()
}

func (i *silentInventory) ListManaged(ctx context.Context) ([]engine.State, error) {
	return nil, i.wait(ctx, "list")
}

func (i *silentInventory) InspectID(ctx context.Context, _ string) (engine.State, error) {
	return engine.State{}, i.wait(ctx, "inspect")
}

func (i *silentInventory) Events(ctx context.Context, _ time.Time, _ func(engine.Event) error) error {
	return i.wait(ctx, "events")
}

func TestStartupRecoversUncertainAndServesWithSilentStore(t *testing.T) {
	s, _, _ := persistentFixture(t)
	key := TargetKey{BootID: s.bootID, StoreID: "mine", ContainerID: strings.Repeat("a", 64), LaunchID: strings.Repeat("b", 32), StartedAt: time.Now()}
	if err := s.persist("target", BoundTarget{Key: key, Phase: "monitoring"}); err != nil {
		t.Fatal(err)
	}
	c := s.Config
	_ = s.Close()
	i := &silentInventory{entered: make(chan string, 10)}
	start := time.Now()
	s, err := openWithInventories(c, map[string]engine.Inventory{"mine": i, "other": i}, 30*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if time.Since(start) > time.Second {
		t.Fatal("silent store blocked startup")
	}
	status := s.status("mine", uint32(os.Getuid()))
	if len(status.Targets) != 1 || status.Targets[0].Phase != "uncertain" || !strings.Contains(status.Targets[0].Reason, context.DeadlineExceeded.Error()) {
		t.Fatalf("startup timeout did not degrade recovered target: %+v", status)
	}
	socket, stop := serveFixture(t, s)
	defer stop()
	resp, err := protocol.Call(t.Context(), socket, protocol.Request{Method: "status", StoreID: "mine"})
	if err != nil || resp.Error != nil {
		t.Fatalf("startup did not leave a usable control socket: %+v %v", resp, err)
	}
}

func serveFixture(t *testing.T, s *Service) (string, func()) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	l, err := protocol.Listen(socket, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- protocol.Serve(ctx, l, s) }()
	return socket, func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("Serve failed to drain timed-out handlers")
		}
	}
}

func TestSilentPreparesReleaseAllServeSlots(t *testing.T) {
	i := &silentInventory{entered: make(chan string, 64)}
	s := newWithInventories(testConfig(uint32(os.Getuid())), map[string]engine.Inventory{"mine": i}, time.Second)
	socket, stop := serveFixture(t, s)
	defer stop()
	payload := preparePayload(t, spec.Default())
	type result struct {
		response protocol.Response
		err      error
	}
	results := make(chan result, 64)
	for range 64 {
		go func() {
			r, err := protocol.Call(t.Context(), socket, protocol.Request{Method: "prepare", StoreID: "mine", Payload: payload})
			results <- result{r, err}
		}()
	}
	for range 64 {
		select {
		case <-i.entered:
		case <-time.After(2 * time.Second):
			t.Fatal("64 prepare calls did not reach the silent store")
		}
	}
	for range 64 {
		select {
		case r := <-results:
			if r.err != nil || r.response.Error != nil {
				t.Fatalf("prepare did not return a degraded response: %+v %v", r.response, r.err)
			}
			raw, _ := json.Marshal(r.response.Data)
			var prep PrepareResult
			if err := json.Unmarshal(raw, &prep); err != nil || prep.Disposition != "local_only" || !strings.Contains(prep.Requirements[0].Reason, context.DeadlineExceeded.Error()) {
				t.Fatalf("timeout was not reported as unavailable coverage: %s", raw)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("silent prepare permanently held a Serve slot")
		}
	}
	resp, err := protocol.Call(t.Context(), socket, protocol.Request{Method: "status", StoreID: "mine"})
	if err != nil || resp.Error != nil {
		t.Fatalf("status could not use released Serve slots: %+v %v", resp, err)
	}
}

func TestBindAndEventCallsHaveDeadlines(t *testing.T) {
	uid := uint32(os.Getuid())
	inv := &fakeInventory{states: map[string]engine.State{}}
	s := newWithInventories(testConfig(uid), map[string]engine.Inventory{"mine": inv}, 30*time.Millisecond)
	prep := s.Handle(t.Context(), protocol.Peer{UID: uid}, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, spec.Default())})
	if prep.Error != nil {
		t.Fatal(prep.Error)
	}
	p := prep.Data.(PrepareResult)
	i := &silentInventory{entered: make(chan string, 10)}
	s.inventories["mine"] = i
	id := strings.Repeat("a", 64)
	key := TargetKey{StoreID: "mine", ContainerID: strings.Repeat("c", 64)}
	s.targets["mine:"+key.ContainerID] = BoundTarget{Key: key, Phase: "monitoring"}
	raw, _ := json.Marshal(BindRequest{LaunchID: p.LaunchID, ContainerID: id})
	resp := s.Handle(t.Context(), protocol.Peer{UID: uid}, protocol.Request{Method: "bind", StoreID: "mine", Payload: raw})
	if resp.Error == nil || resp.Error.Code != "inspect_failed" || !strings.Contains(resp.Error.Message, context.DeadlineExceeded.Error()) {
		t.Fatalf("bind did not report bounded inspection failure: %+v", resp)
	}
	if s.targets["mine:"+key.ContainerID].Phase != "uncertain" {
		t.Fatal("inspection timeout did not degrade existing store targets")
	}
	if err := s.storeEvents(t.Context(), "mine"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("event subscription is not bounded: %v", err)
	}
}

type responsiveInventory struct{ lists chan struct{} }

func (i *responsiveInventory) ListManaged(context.Context) ([]engine.State, error) {
	i.lists <- struct{}{}
	return nil, nil
}
func (*responsiveInventory) InspectID(context.Context, string) (engine.State, error) {
	return engine.State{}, engine.ErrNotFound
}
func (*responsiveInventory) Events(ctx context.Context, _ time.Time, _ func(engine.Event) error) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestRunReconcilesOtherStoreWhileFirstIsStalled(t *testing.T) {
	silent := &silentInventory{entered: make(chan string, 10)}
	responsive := &responsiveInventory{lists: make(chan struct{}, 10)}
	s := newWithInventories(testConfig(uint32(os.Getuid())), map[string]engine.Inventory{"mine": silent, "other": responsive}, time.Second)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	select {
	case <-responsive.lists:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("stalled first store delayed healthy store reconciliation")
	}
}

func TestReconcileLockWaitIsBounded(t *testing.T) {
	i := &silentInventory{entered: make(chan string, 10)}
	s := newWithInventories(testConfig(uint32(os.Getuid())), map[string]engine.Inventory{"mine": i}, 30*time.Millisecond)
	s.reconcileLocks["mine"] <- struct{}{}
	defer func() { <-s.reconcileLocks["mine"] }()
	if err := s.ReconcileStore(t.Context(), "mine"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("reconcile waited indefinitely for an active scan: %v", err)
	}
}

func TestTimeoutDegradesThenSuccessfulRetryRestoresTarget(t *testing.T) {
	uid := uint32(os.Getuid())
	inv := &fakeInventory{states: map[string]engine.State{}}
	s := newWithInventories(testConfig(uid), map[string]engine.Inventory{"mine": inv}, 30*time.Millisecond)
	peer := protocol.Peer{UID: uid}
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
	s.inventories["mine"] = &silentInventory{entered: make(chan string, 10)}
	if err := s.ReconcileStore(t.Context(), "mine"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline error: %v", err)
	}
	if status := s.status("mine", uid); status.Targets[0].Phase != "uncertain" {
		t.Fatalf("timeout did not degrade target: %+v", status)
	}
	s.inventories["mine"] = inv
	if err := s.ReconcileStore(t.Context(), "mine"); err != nil {
		t.Fatal(err)
	}
	if status := s.status("mine", uid); status.Targets[0].Phase != "monitoring" || status.Targets[0].Reason != "" {
		t.Fatalf("successful corroboration did not restore monitoring: %+v", status)
	}
}

func TestPodmanSilentSocketHonorsDaemonDeadline(t *testing.T) {
	if _, err := exec.LookPath("podman"); err != nil {
		t.Skip("Podman client is unavailable")
	}
	socket := filepath.Join(t.TempDir(), "silent.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	accepted := make(chan struct{}, 10)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := l.AcceptUnix()
			if err != nil {
				return
			}
			// Accept the client's connection, then deliberately send no reply.
			context.AfterFunc(ctx, func() { _ = conn.Close() })
			accepted <- struct{}{}
		}
	}()
	defer func() { cancel(); _ = l.Close(); <-done }()
	s := newWithInventories(testConfig(uint32(os.Getuid())), map[string]engine.Inventory{"mine": podman.New(podman.Options{RemoteSocket: socket})}, 200*time.Millisecond)
	for _, method := range []string{"list", "inspect", "events"} {
		t.Run(method, func(t *testing.T) {
			var err error
			start := time.Now()
			switch method {
			case "list":
				_, err = s.listManaged(t.Context(), "mine")
			case "inspect":
				_, err = s.inspectID(t.Context(), "mine", strings.Repeat("a", 64))
			case "events":
				err = s.storeEvents(t.Context(), "mine")
			}
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
				t.Fatalf("real Podman client was not bounded: %v", err)
			}
			select {
			case <-accepted:
			default:
				t.Fatal("Podman did not reach the silent socket")
			}
		})
	}
}
