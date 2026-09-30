package service

import (
	"context"
	"log/slog"
	"time"

	"github.com/sloth/sady/internal/daemon/identity"
	"github.com/sloth/sady/internal/daemon/source"
)

const lifecycleLogSamples = 20

type lifecycleLogWindow struct {
	source, run                 string
	session                     uint64
	start                       time.Time
	nextSample                  time.Time
	samples, suppressed         uint64
	matched, ambiguous, unknown uint64
	first, last                 source.Observation
}

// Only routine lifecycle telemetry is sampled. Operation evidence and
// migrations keep their complete provenance, including uncertain findings.
// This logger does not sit between observations and a finding/evidence sink.
type observationLogger struct {
	logger  *slog.Logger
	windows map[string]*lifecycleLogWindow
}

func newObservationLogger(logger *slog.Logger) *observationLogger {
	return &observationLogger{logger: logger, windows: map[string]*lifecycleLogWindow{}}
}

func (l *observationLogger) record(ctx context.Context, obs source.Observation, a identity.Attribution, now time.Time) {
	lifecycle := obs.Kind == "process.fork" || obs.Kind == "process.exec" || obs.Kind == "process.exit"
	if lifecycle && !a.Migrated {
		w := l.windows[obs.Source]
		if w == nil || w.run != obs.SourceRunID || w.session != obs.Session || !now.Before(w.start.Add(time.Second)) {
			if w != nil {
				l.summary(ctx, w)
			}
			w = &lifecycleLogWindow{source: obs.Source, run: obs.SourceRunID, session: obs.Session, start: now}
			l.windows[obs.Source] = w
		}
		// Space samples across the window: twenty slow writes in succession
		// can fill ingress at the start of a lifecycle burst.
		if w.samples >= lifecycleLogSamples || now.Before(w.nextSample) {
			switch a.Confidence {
			case "matched":
				w.matched++
			case "ambiguous":
				w.ambiguous++
			default:
				w.unknown++
			}
			if w.suppressed == 0 {
				w.first = obs
			}
			w.last = obs
			// Summary needs provenance only, never retains arbitrary payloads.
			w.first.Payload, w.first.NamespaceIDs = nil, nil
			w.last.Payload, w.last.NamespaceIDs = nil, nil
			w.suppressed++
			return
		}
		w.samples++
		w.nextSample = now.Add(time.Second / lifecycleLogSamples)
	}
	level := slog.LevelInfo
	if a.Confidence != "matched" || a.Migrated {
		level = slog.LevelWarn
	}
	l.logger.Log(ctx, level, "host observation attributed", "observation_id", obs.ID, "source", obs.Source, "source_run_id", obs.SourceRunID, "session", obs.Session, "sequence", obs.Sequence, "source_event_id", obs.SourceEventID, "seen_at", obs.SeenAt, "source_time", obs.SourceTime, "kind", obs.Kind, "pid", obs.PID, "start_ticks", obs.PIDStartTicks, "parent_pid", obs.ParentPID, "parent_start_ticks", obs.ParentStartTicks, "cgroup_id", obs.CgroupID, "namespace_ids", obs.NamespaceIDs, "object_device", obs.ObjectDevice, "object_inode", obs.ObjectInode, "payload", obs.Payload, "confidence", a.Confidence, "target_ref", a.TargetRef, "candidates", a.Candidates, "evidence", a.Evidence, "facts_at", a.FactsAt, "facts_valid_until", a.FactsValidUntil, "result", obs.Result, "raw_path", obs.RawPath)
}

func (l *observationLogger) summary(ctx context.Context, w *lifecycleLogWindow) {
	if w.suppressed == 0 {
		return
	}
	level := slog.LevelInfo
	if w.ambiguous > 0 || w.unknown > 0 {
		level = slog.LevelWarn
	}
	l.logger.Log(ctx, level, "lifecycle observation logs sampled", "source", w.source, "source_run_id", w.run, "session", w.session, "sampled", w.samples, "suppressed", w.suppressed, "matched", w.matched, "ambiguous", w.ambiguous, "unknown", w.unknown, "first_observation_id", w.first.ID, "last_observation_id", w.last.ID, "first_sequence", w.first.Sequence, "last_sequence", w.last.Sequence, "first_seen_at", w.first.SeenAt, "last_seen_at", w.last.SeenAt)
}

func (l *observationLogger) flushDue(ctx context.Context, now time.Time) {
	for name, w := range l.windows {
		if !now.Before(w.start.Add(time.Second)) {
			l.summary(ctx, w)
			delete(l.windows, name)
		}
	}
}

func (l *observationLogger) flush(ctx context.Context) {
	for _, w := range l.windows {
		l.summary(ctx, w)
	}
	clear(l.windows)
}
