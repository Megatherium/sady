// Package report turns findings into operator-facing output: deduplicated
// structured logs, human-readable summaries, and the process exit code the
// caller should use.
package report

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sloth/sady/internal/finding"
)

// Options configure a Reporter.
type Options struct {
	// Logger receives structured finding records. Defaults to slog.Default.
	Logger *slog.Logger
	// Summary receives the human-readable per-pass summary.
	Summary io.Writer
	// MinSeverity is the lowest severity that is emitted.
	MinSeverity finding.Severity
	// Deduplicate suppresses repeat log lines for a finding key that was
	// already reported in an earlier pass. The state is only suppressed
	// when the severity is unchanged, so an escalation is always logged.
	Deduplicate bool
	// Clock is injected for tests.
	Clock func() time.Time
}

// Reporter emits findings and tracks what it has already said.
type Reporter struct {
	opts   Options
	mu     sync.Mutex
	seen   map[string]finding.Severity
	counts map[finding.Severity]int
	passes int
}

// New returns a Reporter.
func New(opts Options) *Reporter {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Summary == nil {
		opts.Summary = io.Discard
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	return &Reporter{opts: opts, seen: map[string]finding.Severity{}, counts: map[finding.Severity]int{}}
}

// LogLevels maps a finding severity onto a slog level above the given base
// level, so callers can raise the floor of their whole logger.
func LogLevels(base slog.Leveler) func(finding.Severity) slog.Level {
	return func(s finding.Severity) slog.Level {
		return base.Level() + slog.Level(levelOffset(s))
	}
}

func levelOffset(s finding.Severity) int {
	switch s {
	case finding.Critical:
		return 8
	case finding.High:
		return 4
	case finding.Medium:
		return 2
	case finding.Low:
		return 0
	default:
		return -4
	}
}

// Emit writes one finding. It reports whether the line was actually written
// (false means it was suppressed as a duplicate).
func (r *Reporter) Emit(ctx context.Context, subject string, f finding.Finding) bool {
	if f.Severity < r.opts.MinSeverity {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.counts[f.Severity]++
	if r.opts.Deduplicate {
		if prev, ok := r.seen[f.Key()]; ok && prev == f.Severity {
			return false
		}
		r.seen[f.Key()] = f.Severity
	}

	level := LogLevels(slog.LevelInfo)(f.Severity)
	args := []any{
		"check", f.Check,
		"category", string(f.Category),
		"severity", f.Severity.String(),
		"subject", subject,
		"title", f.Title,
	}
	if f.Resource != "" {
		args = append(args, "resource", f.Resource)
	}
	if f.Detail != "" {
		args = append(args, "detail", f.Detail)
	}
	for k, v := range f.Evidence {
		args = append(args, "evidence."+k, v)
	}
	r.opts.Logger.Log(ctx, level, f.Title, args...)
	return true
}

// Pass records a whole verification report: emits the findings and writes a
// one-line summary. It returns the worst severity seen, and whether any
// finding reached that level.
func (r *Reporter) Pass(ctx context.Context, rep finding.Report) (finding.Severity, bool) {
	for _, f := range rep.BySeverity(r.opts.MinSeverity) {
		r.Emit(ctx, rep.Subject, f)
	}
	r.mu.Lock()
	r.passes++
	pass := r.passes
	r.mu.Unlock()

	worst, any := rep.Worst()
	if _, line := r.summaryLine(rep, worst, any); line != "" {
		fmt.Fprintf(r.opts.Summary, "pass %d %s\n", pass, line)
	}
	if rep.Scan != nil {
		writeScan(r.opts.Summary, rep.Scan)
	}
	return worst, any
}

func (r *Reporter) summaryLine(rep finding.Report, worst finding.Severity, any bool) (finding.Severity, string) {
	if !any {
		return worst, fmt.Sprintf("%s: no findings, containment invariants hold", rep.Subject)
	}
	var parts []string
	counts := rep.CountBySeverity()
	for _, sev := range []finding.Severity{finding.Critical, finding.High, finding.Medium, finding.Low, finding.Info} {
		if counts[sev] > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", sev, counts[sev]))
		}
	}
	return worst, fmt.Sprintf("%s: worst=%s %s", rep.Subject, worst, joinComma(parts))
}

// Totals returns the number of findings emitted per severity across all
// passes, for the final summary or a deadman heartbeat.
func (r *Reporter) Totals() map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]int, len(r.counts))
	for sev, n := range r.counts {
		out[sev.String()] = n
	}
	return out
}

// Passes returns how many reports have been processed.
func (r *Reporter) Passes() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.passes
}

// ExitCode maps a worst-severity to a process exit code: 0 for nothing at or
// above high, 1 for a high finding, 2 for critical. This gives CI and
// supervisors a usable signal without parsing logs.
func ExitCode(worst finding.Severity, any bool) int {
	switch {
	case !any:
		return 0
	case worst >= finding.Critical:
		return 2
	case worst >= finding.High:
		return 1
	default:
		return 0
	}
}

// JSON renders a report as indented JSON, for shipping to a collector.
func JSON(w io.Writer, rep finding.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// Text renders a report as a plain-text block, for humans reading a log.
func Text(w io.Writer, rep finding.Report) error {
	if rep.Scan != nil {
		if err := writeScan(w, rep.Scan); err != nil {
			return err
		}
	}
	for _, f := range rep.BySeverity(finding.Info) {
		if _, err := fmt.Fprintf(w, "[%s] %s %s: %s\n", strings.ToUpper(f.Severity.String()), f.Category, f.Check, f.Title); err != nil {
			return err
		}
		if f.Detail != "" {
			if _, err := fmt.Fprintf(w, "        %s\n", f.Detail); err != nil {
				return err
			}
		}
		if len(f.Evidence) > 0 {
			keys := make([]string, 0, len(f.Evidence))
			for k := range f.Evidence {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if _, err := fmt.Fprintf(w, "        %s=%s\n", k, f.Evidence[k]); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func writeScan(w io.Writer, s *finding.Scan) error {
	if !s.CensusCapturedAt.IsZero() {
		if _, err := fmt.Fprintf(w, "census: started_at=%s captured_at=%s valid_until=%s stale=%t timeout=%t reason=%s\n", s.CensusStartedAt.Format(time.RFC3339Nano), s.CensusCapturedAt.Format(time.RFC3339Nano), s.CensusValidUntil.Format(time.RFC3339Nano), s.CensusStale, s.CensusTimedOut, s.CensusReason); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(w, "scan: scope=%s tasks=%d unreadable=%d census_unreadable=%d duration=%s timeout=%t complete=%t last_success=%s baseline=%s captured_at=%s\n", s.Scope, s.TaskCount, s.UnreadableTasks, s.CensusUnreadable, s.Duration, s.TimedOut, s.Complete, s.LastSuccess.Format(time.RFC3339Nano), s.BaselineTrust, s.BaselineCapturedAt.Format(time.RFC3339Nano))
	return err
}

func joinComma(parts []string) string { return strings.Join(parts, " ") }
