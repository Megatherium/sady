// Package action executes an already persisted decision. It never nominates
// incidents and never accepts reusable names or caller-selected host paths.
package action

import (
	"context"
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/hostproc"
)

const Timeout = 4 * time.Second

type Actor interface {
	Action(context.Context, string, string) error
}
type Reader interface {
	Identity(int) (hostproc.Identity, error)
	Cgroup(int) (string, error)
}
type Target struct {
	ID         string
	Init       hostproc.Identity
	CgroupPath string
	// Matches checks persisted start time, labels and launch command.
	Matches func(engine.State) bool
}
type Result struct {
	Verified               bool   `json:"verified"`
	Method                 string `json:"method"`
	State                  string `json:"state,omitempty"`
	Error                  string `json:"error,omitempty"`
	AlreadyApplied         bool   `json:"already_applied,omitempty"`
	PotentiallyUncontained int    `json:"potentially_uncontained"`
	AttributionReady       bool   `json:"attribution_ready"`
	Uncertainty            string `json:"uncertainty"`
}

var fullID = regexp.MustCompile(`^[a-f0-9]{64}$`)

// Execute checks the immutable identity on every inspection. Engine success
// alone is insufficient: a separate read must show the requested state. An
// ambiguous result is terminal; crash-pending retries first check that state.
func Execute(ctx context.Context, target Target, verb string, inspect func(context.Context, string) (engine.State, error), actor Actor, reader Reader) Result {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	r := Result{Method: "engine_" + verb, Uncertainty: "engine state covers the bound container only; tasks already outside its cgroup and unobserved tasks may remain active; escape containment is not guaranteed"}
	fail := func(err error) Result { r.Error = err.Error(); return r }
	if !fullID.MatchString(target.ID) || target.Init.PID <= 1 || target.Init.PID == os.Getpid() || target.Init.StartTicks == 0 || target.CgroupPath == "/" || !strings.HasPrefix(target.CgroupPath, "/") || path.Clean(target.CgroupPath) != target.CgroupPath || target.Matches == nil {
		return fail(fmt.Errorf("incomplete or unsafe immutable action identity"))
	}
	if verb != "freeze" && verb != "kill" && verb != "unfreeze" {
		return fail(fmt.Errorf("unsupported action"))
	}
	if actor == nil || reader == nil {
		return fail(fmt.Errorf("action backend unavailable"))
	}
	read := func() (engine.State, error) {
		st, err := inspect(ctx, target.ID)
		if ctx.Err() != nil {
			return engine.State{}, ctx.Err()
		}
		if err != nil {
			return engine.State{}, err
		}
		if st.ID != target.ID || !target.Matches(st) {
			return engine.State{}, fmt.Errorf("bound container incarnation changed")
		}
		return st, nil
	}
	var originalCgroup string
	measure := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		before, err := reader.Identity(target.Init.PID)
		if err != nil || !target.Init.Same(before) {
			return fmt.Errorf("host init identity unavailable or reused: %v", err)
		}
		cg, err := reader.Cgroup(target.Init.PID)
		if err != nil || !exactCgroup(cg, target.CgroupPath) {
			return fmt.Errorf("host init does not match exact non-root cgroup: %v", err)
		}
		if originalCgroup != "" && cg != originalCgroup {
			return fmt.Errorf("host init controller membership changed")
		}
		for _, pid := range []int{1, os.Getpid()} {
			host, err := reader.Cgroup(pid)
			if err != nil {
				return fmt.Errorf("cannot exclude host/daemon cgroup: %w", err)
			}
			if hostproc.InCgroup(host, cg) {
				return fmt.Errorf("target cgroup contains host init or daemon")
			}
		}
		after, err := reader.Identity(target.Init.PID)
		if err != nil || !target.Init.Same(after) {
			return fmt.Errorf("host init changed during cgroup measurement")
		}
		originalCgroup = cg
		return ctx.Err()
	}
	desired := func(st engine.State) bool {
		switch verb {
		case "freeze":
			return st.Running && st.Paused
		case "unfreeze":
			return st.Running && !st.Paused
		case "kill":
			return !st.Running && !st.Paused && st.PID == 0 && (st.Status == "exited" || st.Status == "stopped")
		}
		return false
	}
	verify := func(st engine.State) error {
		if verb != "kill" {
			return measure()
		}
		// A vanished/reused init does not prove that every descendant stopped.
		// It does prove we are not reporting exit while the anchored init lives.
		live, err := reader.Identity(target.Init.PID)
		if err == nil && target.Init.Same(live) {
			return fmt.Errorf("engine reports exit while anchored host init still exists")
		}
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("cannot verify host init exit: %w", err)
		}
		return ctx.Err()
	}
	st, err := read()
	if err != nil {
		return fail(err)
	}
	if desired(st) {
		if err := verify(st); err != nil {
			return fail(err)
		}
		r.Verified, r.AlreadyApplied, r.State = true, true, st.Status
		return r
	}
	if !st.Running || st.PID != target.Init.PID || st.CgroupPath != target.CgroupPath {
		return fail(fmt.Errorf("bound init is not running in its anchored cgroup"))
	}
	if err := measure(); err != nil {
		return fail(err)
	}
	// Recheck the engine after proc reads, immediately before its ID action.
	if st, err = read(); err != nil {
		return fail(err)
	}
	if desired(st) {
		if err := verify(st); err != nil {
			return fail(err)
		}
		r.Verified, r.AlreadyApplied, r.State = true, true, st.Status
		return r
	}
	if !st.Running || st.PID != target.Init.PID || st.CgroupPath != target.CgroupPath {
		return fail(fmt.Errorf("target stopped during pre-action verification"))
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	commandErr := actor.Action(ctx, target.ID, verb)
	// An error can follow a completed command (lost reply); still inspect.
	for {
		st, err = read()
		if err != nil {
			return fail(fmt.Errorf("verify action: %w (command error: %v)", err, commandErr))
		}
		if desired(st) {
			if err := verify(st); err == nil {
				r.Verified, r.State = true, st.Status
				return r
			} else if verb != "kill" {
				return fail(err)
			}
		}
		if commandErr != nil {
			return fail(fmt.Errorf("engine action failed: %w", commandErr))
		}
		select {
		case <-ctx.Done():
			return fail(fmt.Errorf("requested engine state was not verified: %w", ctx.Err()))
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func exactCgroup(raw, expected string) bool {
	found := false
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) != 3 || f[0] == "" || !strings.HasPrefix(f[2], "/") || path.Clean(f[2]) != f[2] || seen[f[0]+":"+f[1]] {
			return false
		}
		seen[f[0]+":"+f[1]] = true
		if f[2] == expected {
			found = true
		}
	}
	return found
}
