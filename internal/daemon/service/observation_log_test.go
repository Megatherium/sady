package service

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/identity"
	"github.com/sloth/sady/internal/daemon/source"
)

type capturedLog struct {
	message string
	attrs   map[string]any
}
type captureHandler struct {
	mu      sync.Mutex
	records []capturedLog
	delay   time.Duration
}

func (*captureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	if h.delay > 0 {
		time.Sleep(h.delay)
	}
	a := map[string]any{}
	r.Attrs(func(attr slog.Attr) bool { a[attr.Key] = attr.Value.Any(); return true })
	h.mu.Lock()
	h.records = append(h.records, capturedLog{r.Message, a})
	h.mu.Unlock()
	return nil
}
func (h *captureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *captureHandler) WithGroup(string) slog.Handler      { return h }
func (h *captureHandler) snapshot() []capturedLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]capturedLog(nil), h.records...)
}

func TestLifecycleLogSamplingPreservesFindingEvidenceAndSequenceSummary(t *testing.T) {
	h := &captureHandler{}
	l := newObservationLogger(slog.New(h))
	now := time.Unix(1000, 0)
	obs := source.Observation{Source: "sensor", SourceRunID: "run", Session: 2, Kind: "process.fork", Result: "observed"}
	a := identity.Attribution{Confidence: "matched", TargetRef: "target"}
	for seq := 1; seq <= 1000; seq++ {
		obs.ID, obs.Sequence, obs.SeenAt = fmt.Sprintf("sensor/run/2/%d", seq), uint64(seq), now
		l.record(t.Context(), obs, a, now)
	}
	// Denials/canary/object evidence and migrated tasks cannot disappear into
	// a routine lifecycle summary, even after the sampling budget is spent.
	obs.ID, obs.Kind, obs.RawPath = "finding-provenance", "operation", "/host/canary"
	obs.SourceEventID = "native-record"
	obs.Payload = map[string]string{"syscall": "openat"}
	l.record(t.Context(), obs, a, now)
	obs.ID, obs.Kind = "migration", "process.fork"
	a.Confidence, a.Migrated = "ambiguous", true
	l.record(t.Context(), obs, a, now)
	l.flushDue(t.Context(), now.Add(time.Second))
	records := h.snapshot()
	if len(records) != lifecycleLogSamples+3 {
		t.Fatalf("unbounded lifecycle logging: %d records", len(records))
	}
	full := records[lifecycleLogSamples].attrs
	if full["observation_id"] != "finding-provenance" || full["source_event_id"] != "native-record" || full["raw_path"] != "/host/canary" || full["source_run_id"] != "run" || full["target_ref"] != "target" {
		t.Fatalf("matched finding lost provenance: %+v", full)
	}
	summary := records[len(records)-1].attrs
	if summary["suppressed"] != uint64(980) || summary["first_sequence"] != uint64(21) || summary["last_sequence"] != uint64(1000) || summary["matched"] != uint64(980) || summary["session"] != uint64(2) {
		t.Fatalf("summary lost sequence/count evidence: %+v", summary)
	}
}

func TestLifecycleLogSummaryIncludesUnknownsAndResetsAcrossSessions(t *testing.T) {
	h := &captureHandler{}
	l := newObservationLogger(slog.New(h))
	now := time.Unix(1000, 0)
	obs := source.Observation{Source: "sensor", SourceRunID: "run", Session: 1, Kind: "process.exit"}
	for seq := 1; seq <= 100; seq++ {
		obs.ID, obs.Sequence = fmt.Sprintf("one-%d", seq), uint64(seq)
		l.record(t.Context(), obs, identity.Attribution{Confidence: "unknown"}, now)
	}
	obs.Session, obs.ID, obs.Sequence = 2, "new-session", 1
	l.record(t.Context(), obs, identity.Attribution{Confidence: "matched"}, now)
	l.flush(t.Context())
	records := h.snapshot()
	if len(records) != lifecycleLogSamples+2 || records[lifecycleLogSamples].attrs["unknown"] != uint64(80) || records[lifecycleLogSamples+1].attrs["session"] != uint64(2) {
		t.Fatal("sampling erased uncertainty or mixed attachment sessions")
	}
}
