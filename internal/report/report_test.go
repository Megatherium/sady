package report

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/sloth/sady/internal/finding"
)

func newTestReporter(buf *bytes.Buffer, min finding.Severity) *Reporter {
	log := slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug - 8}))
	return New(Options{Logger: log, Summary: buf, MinSeverity: min, Deduplicate: true, Clock: time.Now})
}

func sample() finding.Report {
	now := time.Unix(0, 0).UTC()
	return finding.Report{
		Subject: "agent",
		Time:    now,
		Findings: []finding.Finding{
			{Check: "filesystem.mounts", Category: finding.CategoryFilesystem, Severity: finding.Info, Title: "approved exception: /var/sady/scratch is writable at /scratch", Resource: "/scratch", Time: now},
			{Check: "privilege.capabilities", Category: finding.CategoryPrivilege, Severity: finding.High, Title: "unexpected capability", Resource: "CAP_X", Time: now},
		},
	}
}

func TestMinSeverityFiltersFindings(t *testing.T) {
	var buf bytes.Buffer
	r := newTestReporter(&buf, finding.High)
	worst, any := r.Pass(context.Background(), sample())
	if !any || worst != finding.High {
		t.Fatalf("worst=%v any=%v", worst, any)
	}
	if strings.Contains(buf.String(), "approved exception") {
		t.Errorf("info finding leaked past the severity floor:\n%s", buf.String())
	}
}

func TestDeduplicateSuppressesRepeatsButNotEscalation(t *testing.T) {
	var buf bytes.Buffer
	r := newTestReporter(&buf, finding.Info)
	ctx := context.Background()

	r.Pass(ctx, sample())
	first := strings.Count(buf.String(), "unexpected capability")
	if first == 0 {
		t.Fatalf("first pass did not log the finding:\n%s", buf.String())
	}
	r.Pass(ctx, sample())
	if got := strings.Count(buf.String(), "unexpected capability"); got != first {
		t.Errorf("repeat pass re-logged the same finding: %d -> %d", first, got)
	}

	// The same check escalating must be logged again.
	escalated := sample()
	escalated.Findings[1].Severity = finding.Critical
	r.Pass(ctx, escalated)
	if !strings.Contains(buf.String(), "severity=critical") {
		t.Errorf("escalation was suppressed:\n%s", buf.String())
	}
}

func TestSummaryReportsWorstSeverity(t *testing.T) {
	var buf bytes.Buffer
	r := New(Options{Logger: slog.New(slog.NewTextHandler(&buf, nil)), Summary: &buf, MinSeverity: finding.Info})
	r.Pass(context.Background(), sample())
	if !strings.Contains(buf.String(), "worst=high") {
		t.Errorf("summary missing worst severity:\n%s", buf.String())
	}
}

func TestExitCodeMapping(t *testing.T) {
	cases := []struct {
		worst finding.Severity
		any   bool
		want  int
	}{
		{finding.Info, true, 0},
		{finding.Medium, true, 0},
		{finding.High, true, 1},
		{finding.Critical, true, 2},
		{finding.Info, false, 0},
	}
	for _, c := range cases {
		if got := ExitCode(c.worst, c.any); got != c.want {
			t.Errorf("ExitCode(%v, %v) = %d, want %d", c.worst, c.any, got, c.want)
		}
	}
}

func TestTotalsAccumulate(t *testing.T) {
	var buf bytes.Buffer
	r := newTestReporter(&buf, finding.Info)
	ctx := context.Background()
	r.Pass(ctx, sample())
	r.Pass(ctx, sample())
	totals := r.Totals()
	if totals["high"] != 2 {
		t.Errorf("totals: got %v", totals)
	}
	if r.Passes() != 2 {
		t.Errorf("passes: got %d", r.Passes())
	}
}
