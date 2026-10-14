// Package monitor runs a container and keeps checking that it stays contained.
//
// The loop is the product: starting the container hardened is a one-shot
// event, but an agent that runs for hours is exposed to drift, and the whole
// point is to notice. The loop therefore re-reads engine state on every tick
// and treats each pass as an independent audit rather than trusting the
// initial configuration.
package monitor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/finding"
	"github.com/sloth/sady/internal/report"
	"github.com/sloth/sady/internal/spec"
	"github.com/sloth/sady/internal/verify"
)

// Options configure a Monitor.
type Options struct {
	// Spec is the sandbox definition to enforce.
	Spec spec.Spec
	// Engine starts and inspects the container.
	Engine engine.Engine
	// Verifier runs the checks; defaults to verify.New().
	Verifier *verify.Verifier
	// Reporter emits findings; defaults to a reporter at the spec's
	// minimum severity.
	Reporter *report.Reporter
	// Logger is the monitor's own logger, separate from findings.
	Logger *slog.Logger
	// Stdout and Stderr receive the workload's output. Defaults to
	// discarding both, so container output never corrupts the finding log.
	Stdout, Stderr io.Writer
	// OnPass, if set, is called after every verification pass with the
	// report. Useful for shipping to a collector.
	OnPass func(finding.Report)
	// Clock is injected for tests.
	Clock func() time.Time
	// Once runs a single verification pass and returns, for CI use.
	Once bool
	// NoRun attaches to an already-running container instead of starting a
	// new one.
	NoRun bool
	// Start may prepare, launch and bind a managed target. Binding transfers
	// containment ownership to the daemon, including its observe-only policy.
	Start func(context.Context, engine.RunRequest) (StartResult, error)
}

type StartResult struct {
	ID    string
	Bound bool
}

// Result summarises a monitor run.
type Result struct {
	// ExitCode is 0 when no high-or-worse finding was ever observed.
	ExitCode int
	// Worst is the highest severity observed across all passes.
	Worst finding.Severity
	// Passes is how many verification passes ran.
	Passes int
	// ContainerExitCode is the workload's exit code, when it stopped.
	ContainerExitCode int
	// LastReport is the final verification report.
	LastReport finding.Report
	// Stopped is true when the loop ended because the container stopped.
	Stopped     bool
	ContainerID string
}

// Monitor supervises one container.
type Monitor struct {
	opts Options
}

// New returns a Monitor, filling in defaults.
func New(opts Options) *Monitor {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Verifier == nil {
		opts.Verifier = verify.New()
	}
	if opts.Reporter == nil {
		minSev := finding.Low
		if s, err := finding.ParseSeverity(opts.Spec.Monitor.MinSeverity); err == nil {
			minSev = s
		}
		opts.Reporter = report.New(report.Options{Logger: opts.Logger, MinSeverity: minSev, Deduplicate: true})
	}
	if opts.Stdout == nil {
		opts.Stdout = io.Discard
	}
	if opts.Stderr == nil {
		opts.Stderr = io.Discard
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	return &Monitor{opts: opts}
}

// Run starts (or attaches to) the container and supervises it until the
// context is cancelled, the container stops, or a single pass completes.
func (m *Monitor) Run(ctx context.Context) (Result, error) {
	var res Result
	log := m.opts.Logger

	args, err := m.opts.Engine.RenderArgs(m.opts.Spec)
	if err != nil {
		return res, fmt.Errorf("render hardened args: %w", err)
	}
	log.Info("starting container", "engine", m.opts.Engine.Name(), "name", m.opts.Spec.Name,
		"image", m.opts.Spec.Image, "args", args)

	target := m.opts.Spec.Name
	bound := false
	if m.opts.NoRun {
		st, err := m.opts.Engine.Inspect(ctx, m.opts.Spec.Name)
		if err != nil {
			return res, fmt.Errorf("inspect attached container: %w", err)
		}
		if st.ID == "" {
			return res, fmt.Errorf("attached container has no immutable ID")
		}
		target = st.ID
		// A managed launch may already be owned by a daemon, including one
		// currently unavailable to this attaching reporter. Its label cannot
		// authorize a second local containment actor.
		bound = st.Labels["sady.managed"] == "true"
		res.ContainerID = st.ID
	} else {
		req := engine.RunRequest{
			Spec:   m.opts.Spec,
			Args:   args,
			Stdout: m.opts.Stdout,
			Stderr: m.opts.Stderr,
		}
		var started StartResult
		if m.opts.Start != nil {
			started, err = m.opts.Start(ctx, req)
		} else {
			started.ID, err = m.opts.Engine.Run(ctx, req)
		}
		if err != nil {
			return res, fmt.Errorf("run container %s: %w", m.opts.Spec.Name, err)
		}
		if started.ID == "" {
			return res, fmt.Errorf("engine returned no container ID")
		}
		target, bound = started.ID, started.Bound
		res.ContainerID = target
		log.Info("container started", "id", target, "daemon_bound", bound)
	}

	actionSev := finding.Critical
	if s, err := finding.ParseSeverity(m.opts.Spec.Monitor.ActionSeverity); err == nil {
		actionSev = s
	}
	acted := false
	record := verify.NewRecord()

	for {
		rep, st, err := m.pass(ctx, target, record)
		if err != nil {
			if errors.Is(err, engine.ErrNotFound) {
				log.Warn("container no longer exists, stopping supervision", "name", m.opts.Spec.Name)
				res.ExitCode = report.ExitCode(res.Worst, true)
				return res, nil
			}
			return res, err
		}
		res.Passes++
		res.LastReport = rep
		if m.opts.OnPass != nil {
			m.opts.OnPass(rep)
		}
		worst, any := m.opts.Reporter.Pass(ctx, rep)
		if any && worst > res.Worst {
			res.Worst = worst
		}
		res.ExitCode = report.ExitCode(res.Worst, true)

		// Liveness: the workload decides when the loop ends, so the last
		// pass is always run and container output can be collected after.
		if !st.Running {
			res.Stopped = true
			res.ContainerExitCode = st.ExitCode
			log.Info("container stopped", "status", st.Status, "exit_code", st.ExitCode)
			break
		}

		// Bound targets have one action owner: the daemon's host policy.
		// Containment action only fires once, and only for the configured
		// severity: an agent that merely calls mount() is not grounds for
		// killing it, but a critical finding already means containment
		// failed.
		if !bound && !acted && any && worst >= actionSev && m.opts.Spec.Monitor.ActionOnBreach != "log" {
			acted = true
			action := m.opts.Spec.Monitor.ActionOnBreach
			log.Error("containment threshold reached, taking action", "action", action, "worst", worst.String())
			if err := m.opts.Engine.Action(ctx, target, action); err != nil {
				log.Error("containment action failed", "action", action, "error", err)
			}
		}

		if m.opts.Once {
			return res, nil
		}
		select {
		case <-ctx.Done():
			log.Info("context cancelled, stopping supervision")
			return res, nil
		case <-time.After(m.opts.Spec.Monitor.Interval.Duration):
		}
	}

	// Final inspection after exit so the recorded state reflects the last
	// thing the workload actually did.
	if final, _, err := m.pass(ctx, target, record); err == nil {
		res.Passes++
		res.LastReport = final
		if worst, any := m.opts.Reporter.Pass(ctx, final); any && worst > res.Worst {
			res.Worst = worst
		}
		res.ExitCode = report.ExitCode(res.Worst, true)
	}
	return res, nil
}

// pass inspects the container and runs the verifier over the result.
func (m *Monitor) pass(ctx context.Context, target string, record *verify.Record) (finding.Report, engine.State, error) {
	st, err := m.opts.Engine.Inspect(ctx, target)
	if err != nil {
		return finding.Report{}, engine.State{}, err
	}
	if st.ID != target {
		return finding.Report{}, engine.State{}, fmt.Errorf("inspected container ID %q differs from bound ID %q", st.ID, target)
	}
	rep := record.Verify(ctx, m.opts.Verifier, m.opts.Spec, st, m.opts.Clock())
	return rep, st, nil
}

// VerifyOnce attaches to an existing container and returns a single report
// without starting or stopping anything.
func VerifyOnce(ctx context.Context, eng engine.Engine, s spec.Spec, v *verify.Verifier, now time.Time) (finding.Report, error) {
	if v == nil {
		v = verify.New()
	}
	st, err := eng.Inspect(ctx, s.Name)
	if err != nil {
		return finding.Report{}, err
	}
	return v.Verify(ctx, s, st, now), nil
}
