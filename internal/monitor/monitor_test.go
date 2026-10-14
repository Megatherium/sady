package monitor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/finding"
	"github.com/sloth/sady/internal/report"
	"github.com/sloth/sady/internal/spec"
	"github.com/sloth/sady/internal/verify"
)

// fakeEngine replays a scripted sequence of container states, so the loop can
// be tested without a container runtime.
type fakeEngine struct {
	states         []engine.State
	inspectAt      int
	actions        []string
	removed        bool
	runErr         error
	lastArgs       []string
	id             string
	inspectTargets []string
	actionTargets  []string
}

func (f *fakeEngine) Name() string { return "fake" }

func (f *fakeEngine) RenderArgs(s spec.Spec) ([]string, error) {
	return []string{"--name=" + s.Name, s.Image}, nil
}

func (f *fakeEngine) Run(context.Context, engine.RunRequest) (string, error) {
	if f.runErr != nil {
		return "", f.runErr
	}
	if f.id != "" {
		return f.id, nil
	}
	return runningState().ID, nil
}

func (f *fakeEngine) Inspect(_ context.Context, target string) (engine.State, error) {
	f.inspectTargets = append(f.inspectTargets, target)
	if len(f.states) == 0 {
		return engine.State{}, engine.ErrNotFound
	}
	i := f.inspectAt
	if i >= len(f.states) {
		i = len(f.states) - 1
	} else {
		f.inspectAt++
	}
	return f.states[i], nil
}

func (f *fakeEngine) Logs(context.Context, string) ([]byte, error) { return nil, nil }

func (f *fakeEngine) Action(_ context.Context, target, action string) error {
	f.actions = append(f.actions, action)
	f.actionTargets = append(f.actionTargets, target)
	return nil
}

func (f *fakeEngine) Remove(context.Context, string) error {
	f.removed = true
	return nil
}

func testSpec(t *testing.T) spec.Spec {
	t.Helper()
	s := spec.Default()
	s.Name = "agent"
	s.Image = "alpine"
	s.Monitor.Interval = spec.Duration{Duration: time.Millisecond}
	out, err := s.ApplyDefaults()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func runningState() engine.State {
	return engine.State{
		ID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Name: "agent", Status: "running", Running: true, PID: 1000,
		User: "1000:1000", ReadOnlyRoot: true, NoNewPrivileges: true,
		SeccompProfile:  "/usr/share/containers/seccomp.json",
		EffectiveCaps:   []string{"CAP_CHOWN"},
		AppArmorProfile: "sady",
		SELinuxLabel:    "system_u:system_r:container_t:s0:c1",
		PidMode:         "private", IpcMode: "private", UTSMode: "private",
		NetworkMode: "pasta", CgroupMode: "private", PidsLimit: 512,
	}
}

func exitedState(code int) engine.State {
	st := runningState()
	st.Running = false
	st.Status = "exited"
	st.ExitCode = code
	st.PID = 0
	return st
}

func newMonitor(t *testing.T, s spec.Spec, e engine.Engine, buf *bytes.Buffer, once bool) *Monitor {
	t.Helper()
	log := slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return New(Options{
		Spec:     s,
		Engine:   e,
		Verifier: verify.New().WithProber(verify.StaticProber{H: verify.Host{Available: false, Reason: "no host probe in tests"}}),
		Reporter: report.New(report.Options{Logger: log, Summary: io.Discard, MinSeverity: finding.Low, Deduplicate: true}),
		Logger:   log,
		Stdout:   io.Discard,
		Stderr:   io.Discard,
		Once:     once,
	})
}

func TestRunStopsWhenContainerExits(t *testing.T) {
	s := testSpec(t)
	e := &fakeEngine{states: []engine.State{runningState(), exitedState(0)}}
	var buf bytes.Buffer

	res, err := newMonitor(t, s, e, &buf, false).Run(t.Context())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Stopped {
		t.Error("expected the monitor to stop when the container exited")
	}
	if res.ContainerExitCode != 0 {
		t.Errorf("exit code: got %d", res.ContainerExitCode)
	}
	if res.Passes < 2 {
		t.Errorf("expected at least a final pass after exit, got %d", res.Passes)
	}
}

func TestRunPropagatesRunFailure(t *testing.T) {
	s := testSpec(t)
	e := &fakeEngine{runErr: errors.New("boom")}
	if _, err := newMonitor(t, s, e, &bytes.Buffer{}, true).Run(t.Context()); err == nil {
		t.Fatal("expected the start failure to surface")
	}
}

func TestRunReportsExitCodeFromWorstFinding(t *testing.T) {
	s := testSpec(t)
	bad := runningState()
	bad.Privileged = true
	e := &fakeEngine{states: []engine.State{bad, exitedState(0)}}

	res, err := newMonitor(t, s, e, &bytes.Buffer{}, false).Run(t.Context())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 2 {
		t.Errorf("expected exit code 2 for a critical finding, got %d (worst %v)", res.ExitCode, res.Worst)
	}
}

func TestContainmentActionFiresOnceAtThreshold(t *testing.T) {
	s := testSpec(t)
	s.Monitor.ActionOnBreach = "freeze"
	s.Monitor.ActionSeverity = "critical"
	bad := runningState()
	bad.Privileged = true
	e := &fakeEngine{states: []engine.State{bad, bad, bad, exitedState(0)}}

	if _, err := newMonitor(t, s, e, &bytes.Buffer{}, false).Run(t.Context()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(e.actions) != 1 || e.actions[0] != "freeze" {
		t.Errorf("expected exactly one freeze action, got %v", e.actions)
	}
	if len(e.actionTargets) != 1 || e.actionTargets[0] != runningState().ID {
		t.Errorf("action followed name instead of returned ID: %v", e.actionTargets)
	}
}

func TestIdentityMismatchPreventsAction(t *testing.T) {
	s := testSpec(t)
	s.Monitor.ActionOnBreach = "kill"
	bad := runningState()
	bad.Privileged = true
	e := &fakeEngine{id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", states: []engine.State{bad}}
	_, err := newMonitor(t, s, e, &bytes.Buffer{}, true).Run(t.Context())
	if err == nil || len(e.actions) != 0 {
		t.Fatalf("mismatched inspected ID was accepted: error=%v actions=%v", err, e.actions)
	}
}

func TestNoActionBelowThreshold(t *testing.T) {
	s := testSpec(t)
	s.Monitor.ActionOnBreach = "kill"
	// A medium finding must not kill an agent: an autonomous workload
	// generates enough odd behaviour to DOS itself otherwise.
	meh := runningState()
	meh.EffectiveCaps = []string{"CAP_CHOWN", "CAP_NET_BIND_SERVICE"}
	e := &fakeEngine{states: []engine.State{meh, exitedState(0)}}

	if _, err := newMonitor(t, s, e, &bytes.Buffer{}, false).Run(t.Context()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(e.actions) != 0 {
		t.Errorf("expected no containment action below the threshold, got %v", e.actions)
	}
}

func TestAttachDoesNotStartContainer(t *testing.T) {
	s := testSpec(t)
	e := &fakeEngine{runErr: errors.New("must not run"), states: []engine.State{runningState()}}
	m := newMonitor(t, s, e, &bytes.Buffer{}, true)
	m.opts.NoRun = true

	res, err := m.Run(t.Context())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Passes != 1 {
		t.Errorf("expected a single pass, got %d", res.Passes)
	}
	if res.ContainerID != runningState().ID || len(e.inspectTargets) < 2 || e.inspectTargets[0] != "agent" || e.inspectTargets[1] != runningState().ID {
		t.Fatalf("attach did not lock onto immutable ID: result=%+v targets=%v", res, e.inspectTargets)
	}
}

func TestBoundMonitorTransfersActionOwnershipToDaemon(t *testing.T) {
	s := testSpec(t)
	s.Monitor.ActionOnBreach = "kill"
	bad := runningState()
	bad.Privileged = true
	e := &fakeEngine{states: []engine.State{bad}}
	m := newMonitor(t, s, e, &bytes.Buffer{}, true)
	m.opts.Start = func(context.Context, engine.RunRequest) (StartResult, error) {
		return StartResult{ID: bad.ID, Bound: true}, nil
	}
	result, err := m.Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if result.ContainerID != bad.ID || len(e.actions) != 0 || len(e.inspectTargets) != 1 || e.inspectTargets[0] != bad.ID {
		t.Fatalf("bound monitor acted or used a name: result=%+v actions=%v targets=%v inspect=%v", result, e.actions, e.actionTargets, e.inspectTargets)
	}
}

func TestAttachToManagedTargetDoesNotIntroduceAnotherActor(t *testing.T) {
	s := testSpec(t)
	s.Monitor.ActionOnBreach = "kill"
	bad := runningState()
	bad.Privileged = true
	bad.Labels = map[string]string{"sady.managed": "true"}
	e := &fakeEngine{states: []engine.State{bad}}
	m := newMonitor(t, s, e, &bytes.Buffer{}, true)
	m.opts.NoRun = true
	if _, err := m.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(e.actions) != 0 {
		t.Fatalf("attach introduced actor: %v", e.actions)
	}
}

func TestContextCancellationEndsLoop(t *testing.T) {
	s := testSpec(t)
	e := &fakeEngine{states: []engine.State{runningState()}}
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()

	res, err := newMonitor(t, s, e, &bytes.Buffer{}, false).Run(ctx)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Stopped {
		t.Error("a cancelled monitor should not be reported as a stopped container")
	}
}

func TestVerifyOnceDoesNotMutate(t *testing.T) {
	s := testSpec(t)
	e := &fakeEngine{states: []engine.State{runningState()}}
	rep, err := VerifyOnce(t.Context(), e, s, verify.New().WithProber(verify.StaticProber{}), time.Now())
	if err != nil {
		t.Fatalf("VerifyOnce: %v", err)
	}
	if rep.Subject != "agent" {
		t.Errorf("subject: got %q", rep.Subject)
	}
}
