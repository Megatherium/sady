package service

import (
	"log/slog"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
)

func TestStoreTrustStatusIsScopedToAuthorizedOwner(t *testing.T) {
	s := New(testConfig(1000))
	rows := s.storeStatuses("", 1000)
	if len(rows) != 1 || rows[0].ID != "mine" || len(rows[0].Limitations) != 2 {
		t.Fatalf("missing rootless limits or cross-user disclosure: %+v", rows)
	}
	if rows := s.storeStatuses("other", 1000); len(rows) != 0 {
		t.Fatalf("cross-user store trust exposed: %+v", rows)
	}
	if rows := s.storeStatuses("", 0); len(rows) != 2 {
		t.Fatalf("root cannot inspect all store trust: %+v", rows)
	}
	if status := s.status("mine", 1000); len(status.Stores) != 1 || status.Stores[0].Trust == "" {
		t.Fatalf("runtime status missing trust: %+v", status.Stores)
	}
}

func TestHealthReportsInitialStateAndTransitionsWithoutTimestampNoise(t *testing.T) {
	h := &captureHandler{}
	r := healthReporter{logger: slog.New(h), last: map[string]sourceHealthSummary{}}
	status := source.Status{Name: "sensor", State: "unprobed", Reason: "not attached"}
	r.report(t.Context(), []source.Status{status})
	status.State, status.Reason = "active", ""
	status.Available, status.Active, status.Healthy = true, true, true
	status.Session = 1
	r.report(t.Context(), []source.Status{status})
	for i := range 100 {
		status.LastCheck, status.LastEvent = time.Now().Add(time.Duration(i)*time.Second), time.Now()
		r.report(t.Context(), []source.Status{status})
	}
	status.State, status.Reason, status.Healthy, status.LossCount = "degraded", "observation loss", false, 1
	r.report(t.Context(), []source.Status{status})
	status.State, status.Reason, status.Healthy, status.Session = "active", "", true, 2
	r.report(t.Context(), []source.Status{status})
	records := h.snapshot()
	if len(records) != 4 || records[2].attrs["loss_count"] != uint64(1) || records[2].attrs["reason"] != "observation loss" || records[3].attrs["session"] != uint64(2) {
		t.Fatalf("health transition logging: %+v", records)
	}
}
