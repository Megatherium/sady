// Package verify answers one question repeatedly: is this running container
// still as contained as the spec asked for?
//
// A Check is a small function from observed state to findings. Checks never
// mutate anything and never shell out; they are pure predicates over
// engine.State, the spec, and whatever the host probe could observe, so they
// are trivially testable against recorded inspect output.
package verify

import (
	"context"
	"sync"
	"time"

	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/finding"
	"github.com/sloth/sady/internal/hostproc"
	"github.com/sloth/sady/internal/spec"
)

// Host holds host-side observations of the container's init process. Any
// field may be zero-valued when the probe could not read it; Check should
// treat that as "cannot verify" and say so, never as a pass.
type Host struct {
	// Available is false when nothing could be probed, e.g. the container
	// is not running or /proc is not readable.
	Available bool
	// Reason explains why probing failed.
	Reason string

	// Namespaces of the container init process.
	Namespaces map[string]string
	// HostNamespaces of the host, for comparison. Normally read from
	// pid 1; see HostReference for which process was actually used.
	HostNamespaces map[string]string
	// HostReference names the process the host namespaces came from.
	HostReference string
	// Credentials of the container init process, in host id space.
	Credentials *hostproc.Credentials
	// Mounts is the live mount table of the container init process.
	Mounts []hostproc.MountEntry
	// Cgroup is /proc/<pid>/cgroup of the container init process.
	Cgroup string
}

// Check evaluates one containment invariant.
type Check interface {
	// Name is a stable identifier, e.g. "privilege.capabilities".
	Name() string
	// Category groups the check in reports.
	Category() finding.Category
	// Run returns the findings for the observed input. Returning nil means
	// the invariant holds.
	Run(ctx context.Context, in Input) []finding.Finding
}

// CheckFunc adapts a function into a Check.
type CheckFunc struct {
	CheckName string
	Cat       finding.Category
	Fn        func(ctx context.Context, in Input) []finding.Finding
}

func (c CheckFunc) Name() string               { return c.CheckName }
func (c CheckFunc) Category() finding.Category { return c.Cat }

// Run stamps the check name, category and timestamp onto every finding, so a
// check can also be exercised directly, outside a Verifier, and still produce
// fully identified findings.
func (c CheckFunc) Run(ctx context.Context, in Input) []finding.Finding {
	out := c.Fn(ctx, in)
	for i := range out {
		if out[i].Check == "" {
			out[i].Check = c.CheckName
		}
		if out[i].Category == "" {
			out[i].Category = c.Cat
		}
		if out[i].Time.IsZero() {
			out[i].Time = in.Now
		}
	}
	return out
}

// Input is everything a check may look at.
type Input struct {
	Spec  spec.Spec
	State engine.State
	Host  Host
	// BaselineMounts is the mount table observed on the first pass of this
	// run. Bind mounts are reported by the kernel under their real path, so
	// a target that is merely part of the engine's own set can only be told
	// apart from a mount the workload created by comparing against what was
	// there to begin with.
	BaselineMounts map[string]hostproc.MountEntry
	// Now is the evaluation time, injected so reports are reproducible.
	Now time.Time
}

// Verifier runs a set of checks over one observed container. It is stateful
// only in that it remembers the first mount table it saw, which is what makes
// runtime mount drift detectable.
type Verifier struct {
	checks []Check
	// Prober observes host-side state; nil means no host probing.
	Prober Prober

	mu       sync.Mutex
	baseline map[string]hostproc.MountEntry
}

// New returns a Verifier with the standard check set.
func New() *Verifier {
	return &Verifier{checks: DefaultChecks(), Prober: ProcProber{}}
}

// Baseline returns the mount table recorded on the first successful probe.
func (v *Verifier) Baseline() map[string]hostproc.MountEntry {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.baseline
}

// WithChecks returns a copy of the Verifier with a custom check set.
func (v *Verifier) WithChecks(checks ...Check) *Verifier {
	return &Verifier{checks: checks, Prober: v.Prober, baseline: v.baseline}
}

// WithProber returns a copy of the Verifier using a different host prober.
func (v *Verifier) WithProber(p Prober) *Verifier {
	return &Verifier{checks: v.checks, Prober: p, baseline: v.baseline}
}

// Checks returns the registered checks.
func (v *Verifier) Checks() []Check { return v.checks }

// Verify runs every check and returns the findings, worst first.
func (v *Verifier) Verify(ctx context.Context, s spec.Spec, st engine.State, now time.Time) finding.Report {
	in := Input{Spec: s, State: st, Now: now}
	if v.Prober != nil && st.PID > 0 && st.Running {
		in.Host = v.Prober.Observe(st.PID)
		if len(in.Host.Mounts) > 0 {
			v.mu.Lock()
			if v.baseline == nil {
				v.baseline = hostproc.Targets(in.Host.Mounts)
			}
			in.BaselineMounts = v.baseline
			v.mu.Unlock()
		}
	}
	rep := finding.Report{Subject: st.Name, Time: now}
	if rep.Subject == "" {
		rep.Subject = s.Name
	}
	for _, c := range v.checks {
		rep.Findings = append(rep.Findings, c.Run(ctx, in)...)
	}
	return rep
}

// DefaultChecks is the standard check set: identity, privilege, filesystem,
// isolation, host boundary and runtime liveness.
func DefaultChecks() []Check {
	return []Check{
		CheckIdentity,
		CheckPrivileged,
		CheckCapabilities,
		CheckNoNewPrivileges,
		CheckSeccomp,
		CheckAppArmor,
		CheckSELinux,
		CheckRootfsReadOnly,
		CheckMounts,
		CheckMountOptions,
		CheckDevices,
		CheckTmpfs,
		CheckNamespaces,
		CheckHostNetwork,
		CheckUserNamespace,
		CheckResourceLimits,
		CheckHostNamespaceLeak,
		CheckHostCredentials,
		CheckMountDrift,
		CheckLiveness,
	}
}
