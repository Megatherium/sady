package client

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/config"
	"github.com/sloth/sady/internal/daemon/protocol"
	"github.com/sloth/sady/internal/daemon/service"
	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/engine/podman"
	"github.com/sloth/sady/internal/harden"
	"github.com/sloth/sady/internal/spec"
)

const testID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type testStore struct {
	mu     sync.Mutex
	state  engine.State
	exists bool
}

func (s *testStore) InspectID(_ context.Context, id string) (engine.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.exists || s.state.ID != id {
		return engine.State{}, engine.ErrNotFound
	}
	return s.state, nil
}
func (s *testStore) ListManaged(context.Context) ([]engine.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.exists {
		return nil, nil
	}
	return []engine.State{s.state}, nil
}
func (s *testStore) Events(ctx context.Context, _ time.Time, _ func(engine.Event) error) error {
	<-ctx.Done()
	return ctx.Err()
}

type testEngine struct {
	store   *testStore
	tamper  bool
	runs    int
	actions []string
}

func (e *testEngine) Name() string { return "podman" }
func (e *testEngine) RenderArgs(s spec.Spec) ([]string, error) {
	return harden.Args(s, harden.Options{Binary: "podman"})
}
func (e *testEngine) Run(_ context.Context, req engine.RunRequest) (string, error) {
	e.runs++
	labels := map[string]string{"sady.managed": "true"}
	for key, value := range req.Labels {
		labels[key] = value
	}
	if e.tamper {
		labels[service.LabelPolicyDigest] = "tampered"
	}
	now := time.Now()
	st := engine.State{ID: testID, Name: req.Spec.Name, Created: now, StartedAt: now, Running: true, PID: 2345, CgroupPath: "/test/cgroup", Labels: labels, CreateCommand: append([]string{"podman"}, podman.LaunchArgs(req.Args, req.Labels)...)}
	e.store.mu.Lock()
	e.store.state, e.store.exists = st, true
	e.store.mu.Unlock()
	return testID, nil
}
func (e *testEngine) Inspect(ctx context.Context, id string) (engine.State, error) {
	return e.store.InspectID(ctx, id)
}
func (e *testEngine) Action(_ context.Context, id, action string) error {
	e.actions = append(e.actions, id+":"+action)
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	if id != e.store.state.ID {
		return errors.New("wrong ID")
	}
	if action == "stop" || action == "kill" {
		e.store.state.Running, e.store.state.PID = false, 0
	}
	return nil
}
func (e *testEngine) Remove(context.Context, string) error         { return nil }
func (e *testEngine) Logs(context.Context, string) ([]byte, error) { return nil, nil }

func testOptions(path string) Options {
	return Options{Socket: path, Invocation: service.Invocation{Binary: "podman"}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
}
func testRequest(t *testing.T, s spec.Spec) engine.RunRequest {
	t.Helper()
	completed, err := s.ApplyDefaults()
	if err != nil {
		t.Fatal(err)
	}
	args, err := harden.Args(completed, harden.Options{Binary: "podman"})
	if err != nil {
		t.Fatal(err)
	}
	return engine.RunRequest{Spec: completed, Args: args}
}

type replyHook struct {
	protocol.Handler
	hook func(protocol.Request, protocol.Response) protocol.Response
}

func (h replyHook) Handle(c context.Context, p protocol.Peer, r protocol.Request) protocol.Response {
	return h.hook(r, h.Handler.Handle(c, p, r))
}

func startServer(t *testing.T, strictHost bool, store *testStore, hooks ...func(protocol.Request, protocol.Response) protocol.Response) (string, func()) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sady.sock")
	l, err := protocol.Listen(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid())
	kind := "rootless"
	if uid == 0 {
		kind = "rootful"
	}
	c := config.Config{Socket: path, StateDir: "/tmp/sady-test", AllowedUsers: []uint32{uid}, Stores: []config.Store{{ID: "own-store", OwnerUID: uid, Kind: kind, Socket: "/run/test.sock"}}, Launch: config.Launch{OnDaemonAbsent: "warn_local"}, Interdict: config.Interdict{Action: "log"}}
	if strictHost {
		c.Launch.OnDaemonAbsent = "refuse"
	}
	svc := service.NewWithInventories(c, map[string]engine.Inventory{"own-store": store})
	var handler protocol.Handler = svc
	if len(hooks) > 0 {
		handler = replyHook{svc, hooks[0]}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- protocol.Serve(ctx, l, handler) }()
	return path, func() { cancel(); <-done }
}

func TestPrepareRunBindUsesFullIdentity(t *testing.T) {
	store := &testStore{}
	path, stop := startServer(t, false, store)
	defer stop()
	eng := &testEngine{store: store}
	s := spec.Default()
	s.Daemon.Required = true
	result, err := Start(t.Context(), eng, testRequest(t, s), testOptions(path))
	if err != nil || !result.Bound || result.ID != testID || eng.runs != 1 {
		t.Fatalf("managed launch: %+v %v", result, err)
	}
	if len(eng.actions) != 0 {
		t.Fatalf("unexpected action: %v", eng.actions)
	}
}

func TestCommittedBindWithUnusableReplySuppressesLocalActor(t *testing.T) {
	for _, kind := range []string{"malformed reply", "different identity"} {
		t.Run(kind, func(t *testing.T) {
			store := &testStore{}
			path, stop := startServer(t, false, store, func(req protocol.Request, resp protocol.Response) protocol.Response {
				if req.Method == "bind" && resp.Error == nil {
					if kind == "malformed reply" {
						resp.Data = "unusable"
					} else {
						target := resp.Data.(service.BoundTarget)
						target.Key.ContainerID = strings.Repeat("b", 64)
						resp.Data = target
					}
				}
				return resp
			})
			defer stop()
			eng := &testEngine{store: store}
			result, err := Start(t.Context(), eng, testRequest(t, spec.Default()), testOptions(path))
			if err != nil || !result.Bound || len(eng.actions) != 0 {
				t.Fatalf("uncertain ownership rearmed local actor: %+v %v actions=%v", result, err, eng.actions)
			}
			status, err := protocol.Call(t.Context(), path, protocol.Request{Method: "status"})
			var state service.Status
			if err != nil {
				t.Fatal(err)
			}
			if err := decodeData(status, &state); err != nil {
				t.Fatal(err)
			}
			if len(state.Targets) != 1 || state.Targets[0].Key.ContainerID != testID {
				t.Fatal("test did not commit the real binding")
			}
		})
	}
}

func TestHostStrictBindFailureStopsExactID(t *testing.T) {
	store := &testStore{}
	path, stop := startServer(t, true, store)
	defer stop()
	eng := &testEngine{store: store, tamper: true}
	_, err := Start(t.Context(), eng, testRequest(t, spec.Default()), testOptions(path))
	if err == nil || !strings.Contains(err.Error(), "exact-ID exit confirmed") {
		t.Fatalf("strict bind failure: %v", err)
	}
	if eng.runs != 1 || len(eng.actions) != 1 || eng.actions[0] != testID+":stop" {
		t.Fatalf("wrong cleanup target: runs=%d actions=%v", eng.runs, eng.actions)
	}
}

func TestDaemonAbsentPolicy(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.sock")
	store := &testStore{}
	eng := &testEngine{store: store}
	result, err := Start(t.Context(), eng, testRequest(t, spec.Default()), testOptions(missing))
	if err != nil || result.Bound || eng.runs != 1 {
		t.Fatalf("local-only launch: %+v %v", result, err)
	}
	strict := spec.Default()
	strict.Daemon.Required = true
	_, err = Start(t.Context(), eng, testRequest(t, strict), testOptions(missing))
	if err == nil || eng.runs != 1 {
		t.Fatalf("strict launch was not refused: %v runs=%d", err, eng.runs)
	}
}

func TestReplaceRefusedEvenWhenDaemonAbsent(t *testing.T) {
	store := &testStore{}
	eng := &testEngine{store: store}
	opts := testOptions(filepath.Join(t.TempDir(), "missing.sock"))
	opts.Invocation.ExtraArgs = []string{"--replace"}
	_, err := Start(t.Context(), eng, testRequest(t, spec.Default()), opts)
	if err == nil || !strings.Contains(err.Error(), "--replace") || eng.runs != 0 {
		t.Fatalf("replace was allowed: err=%v runs=%d", err, eng.runs)
	}
}
