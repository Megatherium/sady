package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/sloth/sady/internal/daemon/sensor/network"
	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/finding"
	"github.com/sloth/sady/internal/hostproc"
	"github.com/sloth/sady/internal/report"
	"github.com/sloth/sady/internal/spec"
	"github.com/sloth/sady/internal/verify"
)

const pollWorkers = 4
const pollScheduleInterval = 250 * time.Millisecond

// PollStatus exposes health without putting an unbounded finding set into the
// control socket. Findings are emitted to the daemon's structured log and
// configured collector. This worker nominates through the reducer; a separate
// executor handles already persisted decisions.
type PollStatus struct {
	At       time.Time    `json:"at"`
	Scan     finding.Scan `json:"scan"`
	Findings int          `json:"findings"`
	Worst    string       `json:"worst"`
	Reason   string       `json:"reason,omitempty"`
}
type pollSlot struct {
	record   *verify.Record
	durable  verify.RecordState
	reporter *report.Reporter
	running  bool
	next     time.Time
	status   *PollStatus
}

func newPollSlot(record *verify.Record) *pollSlot {
	return &pollSlot{record: record, reporter: report.New(report.Options{Logger: slog.Default(), MinSeverity: finding.Low, Deduplicate: true})}
}

type pollJob struct {
	key      string
	target   BoundTarget
	policy   spec.Spec
	slot     *pollSlot
	verifier *verify.Verifier
}

func (s *Service) runPolls(ctx context.Context, ready chan<- struct{}) {
	s.mu.Lock()
	s.pollRunning = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.pollRunning = false; s.mu.Unlock() }()
	jobs := make(chan pollJob)
	available := make(chan struct{}, pollWorkers)
	for range pollWorkers {
		available <- struct{}{}
	}
	var workers sync.WaitGroup
	for range pollWorkers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for job := range jobs {
				s.pollTarget(ctx, job)
				available <- struct{}{}
			}
		}()
	}
	defer func() { close(jobs); workers.Wait() }()
	close(ready)
	ticker := time.NewTicker(pollScheduleInterval)
	defer ticker.Stop()
	// Coalesce each target's overdue passes; no per-target goroutine or backlog.
	// Rotate the sorted traversal to keep busy targets from starving later IDs.
	cursor := 0
	for {
		cursor = s.dispatchPollBatch(ctx, jobs, available, cursor)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Service) dispatchPollBatch(ctx context.Context, jobs chan<- pollJob, available chan struct{}, cursor int) int {
	now := time.Now()
	s.mu.Lock()
	keys := orderedKeys(s.targets)
	var batch []pollJob
	for i := 0; i < len(keys) && ctx.Err() == nil; i++ {
		key := keys[(cursor+i)%len(keys)]
		target := s.targets[key]
		policy := s.policies[key]
		if target.Phase != "monitoring" || policy == nil {
			continue
		}
		slot := s.polls[key]
		if slot == nil {
			slot = newPollSlot(verify.NewRecord())
			s.polls[key] = slot
		}
		if slot.running || now.Before(slot.next) {
			continue
		}
		select {
		case <-available:
			slot.running = true
			batch = append(batch, pollJob{key: key, target: target, policy: *policy, slot: slot})
		default:
		}
	}
	if len(keys) > 0 {
		cursor = (cursor + 1) % len(keys)
	}
	s.mu.Unlock()
	s.mu.Lock()
	refreshIdentity := s.identities.Status().Running && time.Since(s.lastIdentityCensus) >= identityCensusInterval
	s.mu.Unlock()
	if len(batch) == 0 && !refreshIdentity {
		return cursor
	}
	v := s.verifier
	if p, ok := v.Prober.(verify.CensusProber); ok {
		// The full host census has its own bounded budget, outside both the
		// registry lock and each target's field-reading budget.
		census := p.CaptureCensus(ctx)
		v = v.WithProber(p.WithCensus(census))
		s.queueIdentityCensus(census)
	}
	for i, job := range batch {
		job.verifier = v
		select {
		case jobs <- job:
		case <-ctx.Done():
			s.mu.Lock()
			for _, pending := range batch[i:] {
				pending.slot.running = false
				available <- struct{}{}
			}
			s.mu.Unlock()
			return cursor
		}
	}
	return cursor
}

func (s *Service) pollTarget(ctx context.Context, job pollJob) {
	now := time.Now()
	stats := PollStatus{At: now, Scan: finding.Scan{Scope: "unknown"}}
	callCtx, cancel := context.WithTimeout(ctx, s.storeTimeout+verify.ScanTimeout)
	defer cancel()
	st, err := s.inspectID(callCtx, job.target.Key.StoreID, job.target.Key.ContainerID)
	var rep finding.Report
	var networkMode string
	if err != nil {
		stats.Reason = err.Error()
		stats.Scan.TimedOut = callCtx.Err() == context.DeadlineExceeded || isDeadline(err)
	} else if st.ID != job.target.Key.ContainerID || !st.Running || !boundStateMatches(job.target, st) {
		stats.Reason = "bound identity is no longer running and verified"
	} else {
		networkMode = st.NetworkMode
		v := job.verifier
		if v == nil {
			v = s.verifier
		}
		rep = job.slot.record.Verify(callCtx, v, job.policy, st, now)
		stats.Scan = *rep.Scan
		stats.Findings = len(rep.Findings)
		if worst, any := rep.Worst(); any {
			stats.Worst = worst.String()
		}
	}
	if stats.Reason != "" {
		stats.Scan.Reason = stats.Reason
		stats.Scan.Duration = time.Since(now)
	}
	state := job.slot.record.State()
	stats.Scan.Duration = time.Since(now)
	s.mu.Lock()
	job.slot.running = false
	interval := job.policy.Monitor.Interval.Duration
	if interval <= 0 {
		interval = time.Second
	}
	job.slot.next = time.Now().Add(interval)
	target, ok := s.targets[job.key]
	if !ok || !sameTargetKey(target.Key, job.target.Key) || s.polls[job.key] != job.slot {
		s.mu.Unlock()
		return
	}
	if target.Phase != "monitoring" {
		stats.Scan.Complete = false
		stats.Reason = "target is no longer verified and monitoring"
	}
	// Persist the anchor and first usable baseline before publishing that
	// capture. A failed write cannot replace a durable baseline or claim health.
	if state.Init.PID > 0 && (job.slot.durable.Init.PID == 0 || (job.slot.durable.Baseline == nil && state.Baseline != nil)) {
		if err := s.persist("poll_baseline", pollRecord{Key: target.Key, State: state}); err != nil {
			stats.Scan.Complete = false
			stats.Reason = "baseline persistence failed: " + err.Error()
		} else {
			job.slot.durable = state
		}
	}
	if !stats.Scan.Complete {
		stats.Scan.LastSuccess = time.Time{}
		if job.slot.status != nil {
			stats.Scan.LastSuccess = job.slot.status.Scan.LastSuccess
		}
	}
	job.slot.status = &stats
	s.mu.Unlock()
	if s.canaries != nil {
		if target.Phase == "monitoring" && stats.Scan.IdentityVerified && stats.Scan.Complete {
			s.canaries.RefreshView(callCtx, target.Key.String(), state.Init)
		} else {
			s.canaries.Forget(target.Key.String())
		}
	}
	if s.networks != nil {
		measurement, done := context.WithTimeout(ctx, network.CallTimeout)
		if target.Phase == "monitoring" && stats.Scan.IdentityVerified && stats.Scan.Complete {
			st, _ := s.Config.Store(target.Key.StoreID)
			v := s.networks.Refresh(measurement, network.Target{Ref: target.Key.String(), StoreKind: st.Kind, Mode: networkMode, Init: state.Init, Policy: job.policy.Network})
			s.queueCollector("network_status", struct {
				TargetRef string       `json:"target_ref"`
				Network   network.View `json:"network"`
			}{target.Key.String(), v})
		} else {
			if err := s.networks.Forget(measurement, target.Key.String()); err != nil {
				slog.WarnContext(ctx, "network rule cleanup failed", "target_ref", target.Key.String(), "error", err)
			}
		}
		done()
	}
	if rep.Scan == nil {
		rep = finding.Report{Subject: target.Key.ContainerID, Time: now, Scan: &stats.Scan}
	}
	if stats.Reason != "" {
		rep.Scan.Complete = false
		rep.Scan.Reason = stats.Reason
	}
	s.reduceSnapshot(ctx, target, &job.policy, rep)
	s.queueCollector("snapshot", struct {
		TargetRef string         `json:"target_ref"`
		Report    finding.Report `json:"report"`
	}{target.Key.String(), rep})
	// Logging is independent of action execution, which runs in another worker.
	if target.Phase == "monitoring" && stats.Reason == "" {
		job.slot.reporter.Pass(ctx, rep)
	}
}
func isDeadline(err error) bool { return errors.Is(err, context.DeadlineExceeded) }

func (s *Service) pollStatusLocked(target BoundTarget, now time.Time) *PollStatus {
	key := target.Key.StoreID + ":" + target.Key.ContainerID
	if s.policies[key] == nil {
		return &PollStatus{Scan: finding.Scan{Scope: "unknown", Reason: "prepared policy is absent from legacy target record"}, Reason: "snapshot polling unavailable without prepared policy"}
	}
	slot := s.polls[key]
	if slot == nil || slot.status == nil {
		return &PollStatus{Scan: finding.Scan{Scope: "unknown", Reason: "awaiting first target scan"}}
	}
	status := *slot.status
	policy := s.policies[key]
	interval := policy.Monitor.Interval.Duration
	if interval <= 0 {
		interval = time.Second
	}
	if !s.pollRunning || target.Phase != "monitoring" || now.Sub(status.At) > 2*interval+s.storeTimeout+verify.ScanTimeout {
		status.Scan.Complete = false
		status.Reason = "target scan is stale or target is no longer monitoring"
	}
	return &status
}
func applyPollCoverage(coverage []source.Coverage, status *PollStatus, monitoring bool) {
	for i := range coverage {
		if coverage[i].Objective != source.Namespaces && coverage[i].Objective != source.Credentials && coverage[i].Objective != source.Mounts && coverage[i].Objective != source.Processes {
			continue
		}
		m := source.Mechanism{Source: "poll", Mode: source.Poll, Available: true, Active: monitoring, InScope: monitoring}
		if status != nil {
			m.LastCheck = status.At
			m.Reason = status.Reason
			if m.Reason == "" {
				m.Reason = status.Scan.Reason
			}
			m.Attributed = status.Scan.IdentityVerified
			m.Healthy = status.Scan.Complete && monitoring
			m.Met = m.Active && m.Healthy && m.Attributed
		}
		// Poll attribution only applies to this snapshot. It never sets the
		// event attribution readiness bit, and cannot satisfy event requirements.
		replaced := false
		for j := range coverage[i].Mechanisms {
			if coverage[i].Mechanisms[j].Source == "poll" {
				coverage[i].Mechanisms[j] = m
				replaced = true
			}
		}
		if !replaced {
			coverage[i].Mechanisms = append(coverage[i].Mechanisms, m)
		}
	}
}

// pollSource supervises the bounded scheduler, not its individual targets.
// Per-target read results override poll mechanisms in TargetStatus.Coverage.
type pollSource struct {
	service *Service
	mu      sync.Mutex
	cancel  context.CancelFunc
	done    chan error
}

func (*pollSource) Name() string { return "poll" }
func (p *pollSource) Probe(ctx context.Context) (source.Probe, error) {
	if err := ctx.Err(); err != nil {
		return source.Probe{}, err
	}
	_, err := (hostproc.Reader{}).Identity(os.Getpid())
	probe := source.Probe{Available: err == nil, Scope: source.Scope{Host: true}, Capabilities: []source.Capability{}}
	for _, objective := range []string{source.Namespaces, source.Credentials, source.Mounts, source.Processes} {
		probe.Capabilities = append(probe.Capabilities, source.Capability{Objective: objective, Mode: source.Poll, NeedsAttribution: true})
	}
	if err != nil {
		probe.Reason = err.Error()
	}
	return probe, nil
}
func (p *pollSource) Start(ctx context.Context, _ source.Emit) (source.Activation, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cancel != nil {
		return source.Activation{}, fmt.Errorf("poll scheduler already started")
	}
	if err := ctx.Err(); err != nil {
		return source.Activation{}, err
	}
	runCtx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	p.done = make(chan error, 1)
	ready := make(chan struct{})
	done := p.done
	go func() { p.service.runPolls(runCtx, ready); done <- nil; close(done) }()
	select {
	case <-ready:
		return source.Activation{Evidence: "bounded snapshot worker pool started after live proc identity probe", Done: done}, nil
	case <-ctx.Done():
		cancel()
		return source.Activation{}, ctx.Err()
	}
}
func (p *pollSource) Health(ctx context.Context) (source.Health, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return source.Health{}, err
	}
	if p.done == nil {
		return source.Health{Reason: "poll scheduler inactive", CheckedAt: time.Now()}, nil
	}
	select {
	case <-p.done:
		return source.Health{Reason: "poll scheduler exited", CheckedAt: time.Now()}, nil
	default:
		return source.Health{Healthy: true, CheckedAt: time.Now()}, nil
	}
}
func (p *pollSource) Stop(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cancel == nil {
		return nil
	}
	p.cancel()
	select {
	case <-p.done:
		p.cancel = nil
		p.done = nil
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
