package action

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/hostproc"
)

type procFixture struct {
	ticks      uint64
	cg         string
	gone       bool
	unreadable bool
}

func (p *procFixture) Identity(pid int) (hostproc.Identity, error) {
	if p.unreadable {
		return hostproc.Identity{}, os.ErrPermission
	}
	if p.gone {
		return hostproc.Identity{}, os.ErrNotExist
	}
	return hostproc.Identity{PID: pid, StartTicks: p.ticks}, nil
}
func (p *procFixture) Cgroup(pid int) (string, error) {
	if pid == 1 || pid == os.Getpid() {
		return "0::/host", nil
	}
	return p.cg, nil
}

type actorFunc func(context.Context, string, string) error

func (f actorFunc) Action(c context.Context, id, verb string) error { return f(c, id, verb) }

func actionFixture() (Target, engine.State, *procFixture) {
	target := Target{ID: strings.Repeat("a", 64), Init: hostproc.Identity{PID: 42, StartTicks: 1000}, CgroupPath: "/target", Matches: func(st engine.State) bool {
		return st.StartedAt.Equal(time.Unix(10, 0)) && (!st.Running || (st.PID == 42 && st.CgroupPath == "/target"))
	}}
	st := engine.State{ID: target.ID, StartedAt: time.Unix(10, 0), PID: 42, CgroupPath: "/target", Running: true, Status: "running"}
	return target, st, &procFixture{ticks: 1000, cg: "0::/target"}
}

func TestVerifiedEngineActionsAndIdempotentRetry(t *testing.T) {
	for _, verb := range []string{"freeze", "kill", "unfreeze"} {
		t.Run(verb, func(t *testing.T) {
			target, st, p := actionFixture()
			if verb == "unfreeze" {
				st.Paused = true
				st.Status = "paused"
			}
			calls := 0
			inspect := func(context.Context, string) (engine.State, error) { return st, nil }
			actor := actorFunc(func(ctx context.Context, id, got string) error {
				if id != target.ID || got != verb {
					t.Fatal("action redirected")
				}
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("unbounded action")
				}
				calls++
				switch verb {
				case "freeze":
					st.Paused = true
					st.Status = "paused"
				case "unfreeze":
					st.Paused = false
					st.Status = "running"
				case "kill":
					st.Running = false
					st.PID = 0
					st.Status = "exited"
					p.gone = true
				}
				return nil
			})
			first := Execute(t.Context(), target, verb, inspect, actor, p)
			second := Execute(t.Context(), target, verb, inspect, actor, p)
			if !first.Verified || !second.Verified || !second.AlreadyApplied || calls != 1 || first.Uncertainty == "" {
				t.Fatalf("first=%+v retry=%+v calls=%d", first, second, calls)
			}
		})
	}
}
func TestIdentityAndCgroupFailuresNeverAct(t *testing.T) {
	for _, kind := range []string{"name reuse", "restart", "pid reuse", "neighbor cgroup", "root cgroup", "host ancestor", "bad path", "missing anchor", "missing backend", "changed on recheck"} {
		t.Run(kind, func(t *testing.T) {
			target, st, p := actionFixture()
			calls, reads := 0, 0
			var actor Actor = actorFunc(func(context.Context, string, string) error { calls++; return nil })
			switch kind {
			case "name reuse":
				st.ID = strings.Repeat("b", 64)
			case "restart":
				st.StartedAt = st.StartedAt.Add(time.Second)
			case "pid reuse":
				p.ticks++
			case "neighbor cgroup":
				p.cg = "0::/target-other"
			case "root cgroup":
				target.CgroupPath = "/"
				st.CgroupPath = "/"
				p.cg = "0::/"
			case "host ancestor":
				target.CgroupPath = "/host"
				st.CgroupPath = "/host"
				p.cg = "0::/host"
			case "bad path":
				target.CgroupPath = "/target/../host"
			case "missing anchor":
				target.Init.StartTicks = 0
			case "missing backend":
				actor = nil
			}
			inspect := func(context.Context, string) (engine.State, error) {
				reads++
				if kind == "changed on recheck" && reads > 1 {
					st.StartedAt = st.StartedAt.Add(time.Second)
				}
				return st, nil
			}
			r := Execute(t.Context(), target, "freeze", inspect, actor, p)
			if r.Verified || r.Error == "" || calls != 0 {
				t.Fatalf("unsafe action: %+v calls=%d", r, calls)
			}
		})
	}
}
func TestAcknowledgementIsNotVerificationAndCallsAreBounded(t *testing.T) {
	target, st, p := actionFixture()
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	calls := 0
	r := Execute(ctx, target, "freeze", func(context.Context, string) (engine.State, error) { return st, nil }, actorFunc(func(context.Context, string, string) error { calls++; return nil }), p)
	if r.Verified || calls != 1 || !strings.Contains(r.Error, "deadline") {
		t.Fatalf("accepted command acknowledgement: %+v calls=%d", r, calls)
	}
	ctx2, cancel2 := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel2()
	r = Execute(ctx2, target, "freeze", func(c context.Context, _ string) (engine.State, error) { <-c.Done(); return st, c.Err() }, actorFunc(func(context.Context, string, string) error { t.Fatal("acted after timeout"); return nil }), p)
	if r.Verified || r.Error == "" {
		t.Fatalf("stalled inspect passed: %+v", r)
	}
}
func TestPostActionContradictionsAndLostAcknowledgement(t *testing.T) {
	for _, kind := range []string{"pid reuse", "cgroup drift", "engine restart", "live init after kill", "unreadable init after kill", "lost acknowledgement"} {
		t.Run(kind, func(t *testing.T) {
			target, st, p := actionFixture()
			verb := "freeze"
			if strings.Contains(kind, "kill") {
				verb = "kill"
			}
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
			defer cancel()
			r := Execute(ctx, target, verb, func(context.Context, string) (engine.State, error) { return st, nil }, actorFunc(func(context.Context, string, string) error {
				st.Paused = true
				st.Status = "paused"
				switch kind {
				case "pid reuse":
					p.ticks++
				case "cgroup drift":
					p.cg = "0::/target/child"
				case "engine restart":
					st.StartedAt = st.StartedAt.Add(time.Second)
				case "live init after kill":
					st.Paused = false
					st.Status = "exited"
					st.Running = false
					st.PID = 0
				case "unreadable init after kill":
					st.Paused = false
					st.Status = "exited"
					st.Running = false
					st.PID = 0
					p.unreadable = true
				case "lost acknowledgement":
					return errors.New("reply lost")
				}
				return nil
			}), p)
			if (kind == "lost acknowledgement") != r.Verified {
				t.Fatalf("contradiction handling: %+v", r)
			}
		})
	}
}
