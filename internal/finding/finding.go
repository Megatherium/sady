// Package finding defines the single vocabulary shared by every check: a
// statement that the running container deviates from (or satisfies) the
// containment policy we intended.
package finding

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Severity ranks a finding. Ordering is deliberate: higher is worse and the
// numeric values are used for threshold comparisons.
type Severity int

const (
	// Info is purely descriptive, e.g. "scratch dir is writable". Not a
	// violation, but recorded so an operator can see the full picture.
	Info Severity = iota
	// Low is a hardening gap worth fixing but with little escape value.
	Low
	// Medium is a real weakening of containment.
	Medium
	// High is an escape primitive left reachable.
	High
	// Critical means containment is already broken or trivially breakable.
	Critical
)

var severityNames = map[Severity]string{
	Info:     "info",
	Low:      "low",
	Medium:   "medium",
	High:     "high",
	Critical: "critical",
}

func (s Severity) String() string {
	if n, ok := severityNames[s]; ok {
		return n
	}
	return fmt.Sprintf("severity(%d)", int(s))
}

// ParseSeverity parses a severity name as accepted in config files.
func ParseSeverity(s string) (Severity, error) {
	for sev, name := range severityNames {
		if strings.EqualFold(name, strings.TrimSpace(s)) {
			return sev, nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q", s)
}

// Category groups findings by the containment layer they belong to, which
// keeps report output readable and lets callers filter by layer.
type Category string

const (
	CategoryIdentity   Category = "identity"   // who the workload is
	CategoryPrivilege  Category = "privilege"  // caps, no-new-privileges, seccomp
	CategoryFilesystem Category = "filesystem" // rootfs, mounts, devices
	CategoryIsolation  Category = "isolation"  // namespaces, cgroups
	CategoryBoundary   Category = "boundary"   // host-side invariants
	CategoryRuntime    Category = "runtime"    // liveness, drift, health
)

// Finding is a single observation. Check and Resource form a stable key so
// repeated observations of the same condition can be deduplicated across
// monitor iterations.
type Finding struct {
	Time     time.Time         `json:"time"`
	Check    string            `json:"check"`
	Category Category          `json:"category"`
	Severity Severity          `json:"severity"`
	Title    string            `json:"title"`
	Detail   string            `json:"detail,omitempty"`
	Resource string            `json:"resource,omitempty"`
	Evidence map[string]string `json:"evidence,omitempty"`
}

// Key is the identity of a finding across observations.
func (f Finding) Key() string {
	return f.Check + "\x00" + f.Resource
}

// LogValue renders a finding compactly for structured logs.
func (f Finding) String() string {
	var b strings.Builder
	b.WriteString(f.Severity.String())
	b.WriteString(" ")
	b.WriteString(string(f.Category))
	b.WriteString("/")
	b.WriteString(f.Check)
	if f.Resource != "" {
		b.WriteString(" ")
		b.WriteString(f.Resource)
	}
	b.WriteString(": ")
	b.WriteString(f.Title)
	if f.Detail != "" {
		b.WriteString(" -- ")
		b.WriteString(f.Detail)
	}
	return b.String()
}

// Report is the result of one verification pass.
type Report struct {
	Subject  string    `json:"subject"`
	Time     time.Time `json:"time"`
	Findings []Finding `json:"findings"`
	Scan     *Scan     `json:"scan,omitempty"`
}

// Scan records observation health separately from containment findings.
// Complete applies to this live snapshot, not to short-lived or previously
// escaped tasks outside its scope.
type Scan struct {
	IdentityVerified   bool          `json:"identity_verified"`
	TaskCount          int           `json:"task_count"`
	UnreadableTasks    int           `json:"unreadable_tasks"`
	CensusUnreadable   int           `json:"census_unreadable"`
	CensusStartedAt    time.Time     `json:"census_started_at,omitempty"`
	CensusCapturedAt   time.Time     `json:"census_captured_at,omitempty"`
	CensusValidUntil   time.Time     `json:"census_valid_until,omitempty"`
	CensusTimedOut     bool          `json:"census_timed_out"`
	CensusStale        bool          `json:"census_stale"`
	CensusReason       string        `json:"census_reason,omitempty"`
	Duration           time.Duration `json:"duration"`
	TimedOut           bool          `json:"timed_out"`
	Complete           bool          `json:"complete"`
	Scope              string        `json:"scope"`
	Reason             string        `json:"reason,omitempty"`
	LastSuccess        time.Time     `json:"last_success,omitempty"`
	BaselineCapturedAt time.Time     `json:"baseline_captured_at,omitempty"`
	BaselineTrust      string        `json:"baseline_trust,omitempty"`
}

// Worst returns the highest severity present, and whether any finding exists.
func (r Report) Worst() (Severity, bool) {
	worst, ok := Info, false
	for _, f := range r.Findings {
		if !ok || f.Severity > worst {
			worst, ok = f.Severity, true
		}
	}
	return worst, ok
}

// BySeverity returns findings at or above min, worst first. Ties keep a
// stable, key-sorted order so output is diff-friendly.
func (r Report) BySeverity(min Severity) []Finding {
	out := make([]Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if f.Severity >= min {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].Key() < out[j].Key()
	})
	return out
}

// CountBySeverity tallies findings per severity.
func (r Report) CountBySeverity() map[Severity]int {
	counts := make(map[Severity]int, len(severityNames))
	for _, f := range r.Findings {
		counts[f.Severity]++
	}
	return counts
}
