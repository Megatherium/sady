package service

import (
	"context"
	"log/slog"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
)

// StoreStatus explains trust separately from measured source/target health.
type StoreStatus struct {
	ID          string   `json:"id"`
	Kind        string   `json:"kind"`
	OwnerUID    uint32   `json:"owner_uid"`
	Trust       string   `json:"trust"`
	Limitations []string `json:"limitations,omitempty"`
}

func (s *Service) storeStatuses(storeID string, uid uint32) []StoreStatus {
	rows := []StoreStatus{}
	for _, store := range s.Config.Stores {
		if (storeID != "" && store.ID != storeID) || (uid != 0 && store.OwnerUID != uid) {
			continue
		}
		row := StoreStatus{ID: store.ID, Kind: store.Kind, OwnerUID: store.OwnerUID, Trust: "operator-owned engine API; actions require host process corroboration"}
		if store.Kind == "rootless" {
			row.Trust = "store owner controls the engine endpoint and inspection metadata"
			row.Limitations = []string{
				"engine readback is not independent host freezer verification",
				"rootless helper network paths have no verified packet attribution or managed egress enforcement",
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// Only meaningful changes produce journal messages; fresh check/event times
// alone must not turn a quiet service into a repeating log stream.
type sourceHealthSummary struct {
	state, reason              string
	available, active, healthy bool
	session, loss              uint64
}

type healthReporter struct {
	logger *slog.Logger
	last   map[string]sourceHealthSummary
}

func (r *healthReporter) report(ctx context.Context, statuses []source.Status) {
	for _, status := range statuses {
		current := sourceHealthSummary{status.State, status.Reason, status.Available, status.Active, status.Healthy, status.Session, status.LossCount}
		if previous, ok := r.last[status.Name]; ok && previous == current {
			continue
		}
		r.last[status.Name] = current
		level := slog.LevelInfo
		if status.State == "absent" || status.State == "failed" || status.State == "degraded" {
			level = slog.LevelWarn
		}
		r.logger.Log(ctx, level, "daemon source health", "source", status.Name,
			"state", status.State, "available", status.Available, "active", status.Active,
			"healthy", status.Healthy, "reason", status.Reason, "session", status.Session,
			"loss_count", status.LossCount, "last_check", status.LastCheck,
			"scope", status.Scope, "capabilities", status.Capabilities)
	}
}

func (s *Service) reportHealth(ctx context.Context) {
	logger := slog.Default()
	for _, store := range s.storeStatuses("", 0) {
		logger.InfoContext(ctx, "daemon store trust", "store", store.ID, "kind", store.Kind,
			"owner_uid", store.OwnerUID, "trust", store.Trust, "limitations", store.Limitations)
	}
	reporter := healthReporter{logger: logger, last: map[string]sourceHealthSummary{}}
	reporter.report(ctx, s.sourceStatuses())
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			reporter.report(ctx, s.sourceStatuses())
		}
	}
}
