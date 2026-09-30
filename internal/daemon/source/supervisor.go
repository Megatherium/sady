package source

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

type Options struct {
	QueueCapacity  int
	HealthInterval time.Duration
	StaleAfter     time.Duration
	CallTimeout    time.Duration
	Clock          func() time.Time
}

var ErrReprobePending = errors.New("source reprobe continues asynchronously; inspect source reprobe status")

// ReprobeWaitError consistently describes an expired/canceled operator wait.
// Pending distinguishes accepted work from expiry before anything was queued.
// The context cause and, when applicable, ErrReprobePending remain matchable.
type ReprobeWaitError struct {
	Cause   error
	Pending bool
}

func (e *ReprobeWaitError) Error() string {
	if e.Pending {
		return fmt.Sprintf("%s: %v", ErrReprobePending, e.Cause)
	}
	return fmt.Sprintf("source reprobe wait ended before queueing: %v", e.Cause)
}
func (e *ReprobeWaitError) Unwrap() error { return e.Cause }
func (e *ReprobeWaitError) Is(target error) bool {
	return e.Pending && target == ErrReprobePending
}

type probeRequest struct {
	done   chan error
	status *ReprobeStatus
}

type entry struct {
	mu               sync.Mutex
	adapter          Source
	status           Status
	ingress          chan Observation
	reprobe          chan probeRequest
	accepting        bool
	sequence         uint64
	sensorCounter    uint64
	gap              bool
	stopFailed       bool
	lifecycleStopped bool
	watchCancel      context.CancelFunc
}

type Supervisor struct {
	mu           sync.Mutex
	opts         Options
	entries      map[string]*entry
	started      bool
	running      bool
	observations chan Observation
	done         chan struct{}
	runID        string
}

func New(opts Options) *Supervisor {
	if opts.QueueCapacity <= 0 {
		opts.QueueCapacity = 128
	}
	if opts.HealthInterval <= 0 {
		opts.HealthInterval = 5 * time.Second
	}
	if opts.StaleAfter <= 0 {
		opts.StaleAfter = 15 * time.Second
	}
	if opts.CallTimeout <= 0 {
		opts.CallTimeout = 10 * time.Second
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	return &Supervisor{opts: opts, entries: map[string]*entry{}, observations: make(chan Observation, opts.QueueCapacity), done: make(chan struct{}), runID: rand.Text()}
}

// Register installs one adapter per host mechanism before Run starts.
func (s *Supervisor) Register(adapter Source) error {
	if adapter == nil {
		return errors.New("source is required")
	}
	name := adapter.Name()
	if len(name) == 0 || len(name) > 64 || strings.IndexFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.')
	}) >= 0 {
		return fmt.Errorf("invalid source name %q", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return errors.New("cannot register sources after Run starts")
	}
	if len(s.entries) >= 32 {
		return errors.New("source capacity exceeded")
	}
	if _, exists := s.entries[name]; exists {
		return fmt.Errorf("source %s already registered", name)
	}
	s.entries[name] = &entry{adapter: adapter, status: Status{Name: name, RunID: s.runID, State: "unprobed", Reason: "source has not been probed or attached"}, ingress: make(chan Observation, s.opts.QueueCapacity), reprobe: make(chan probeRequest, 1)}
	return nil
}

func (s *Supervisor) entryList() []*entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := make([]*entry, 0, len(s.entries))
	for _, e := range s.entries {
		result = append(result, e)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].status.Name < result[j].status.Name })
	return result
}

// Run owns adapter lifecycle and health workers. Each source's ingress has an
// independent bounded queue; forwarding or a slow consumer never blocks Emit.
func (s *Supervisor) Run(ctx context.Context) error {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return errors.New("source supervisor has already started")
	}
	s.started, s.running = true, true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
		close(s.done)
	}()
	var workers sync.WaitGroup
	for _, e := range s.entryList() {
		workers.Add(2)
		go func() {
			defer workers.Done()
			s.runSource(ctx, e)
		}()
		go func() {
			defer workers.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case obs := <-e.ingress:
					select {
					case <-ctx.Done():
						return
					case s.observations <- obs:
					}
				}
			}
		}()
	}
	<-ctx.Done()
	workers.Wait()
	return nil
}

func (s *Supervisor) Next(ctx context.Context) (Observation, error) {
	select {
	case <-ctx.Done():
		return Observation{}, ctx.Err()
	case <-s.done:
		return Observation{}, io.EOF
	case obs := <-s.observations:
		return obs, nil
	}
}

// Reprobe requests a fresh stop/probe/attach for every mechanism, concurrently.
// All adapter calls for one source remain serialized by its lifecycle worker.
// An expired wait does not cancel queued lifecycle work. Per-source status
// records its eventual outcome; one queued request per source bounds retries.
func (s *Supervisor) Reprobe(ctx context.Context) error {
	s.mu.Lock()
	running := s.running
	s.mu.Unlock()
	if !running {
		return errors.New("source supervisor is not running")
	}
	var pending []chan error
	var errs []error
	for _, e := range s.entryList() {
		if err := ctx.Err(); err != nil {
			return &ReprobeWaitError{Cause: err, Pending: len(pending) != 0}
		}
		e.mu.Lock()
		if e.lifecycleStopped {
			errs = append(errs, fmt.Errorf("source %s supervisor stopped", e.status.Name))
			e.mu.Unlock()
			continue
		}
		request := probeRequest{done: make(chan error, 1), status: &ReprobeStatus{State: "queued", RequestedAt: s.opts.Clock()}}
		select {
		case e.reprobe <- request:
			e.status.Reprobe = request.status
			pending = append(pending, request.done)
		default:
			errs = append(errs, fmt.Errorf("source %s already has a queued reprobe", e.status.Name))
		}
		e.mu.Unlock()
	}
	for _, done := range pending {
		select {
		case err := <-done:
			errs = append(errs, err)
		case <-ctx.Done():
			return &ReprobeWaitError{Cause: ctx.Err(), Pending: true}
		case <-s.done:
			return errors.New("source supervisor stopped")
		}
	}
	return errors.Join(errs...)
}

func (s *Supervisor) Status() []Status {
	result := []Status{}
	now := s.opts.Clock()
	for _, e := range s.entryList() {
		result = append(result, s.statusEntry(e, now))
	}
	return result
}

// StatusFor avoids scanning all mechanisms in the observation hot path.
func (s *Supervisor) StatusFor(name string) Status {
	s.mu.Lock()
	e := s.entries[name]
	s.mu.Unlock()
	if e == nil {
		return Status{Name: name, Reason: "source is not registered"}
	}
	return s.statusEntry(e, s.opts.Clock())
}
func (s *Supervisor) statusEntry(e *entry, now time.Time) Status {
	e.mu.Lock()
	status := e.status
	status.Scope.Stores = slices.Clone(status.Scope.Stores)
	status.Capabilities = slices.Clone(status.Capabilities)
	if status.Reprobe != nil {
		progress := *status.Reprobe
		status.Reprobe = &progress
	}
	e.mu.Unlock()
	if status.Active && (status.LastCheck.IsZero() || now.Sub(status.LastCheck) > s.opts.StaleAfter) {
		status.State, status.Healthy, status.Reason = "degraded", false, "source health is stale or missing"
	}
	return status
}

func (s *Supervisor) runSource(ctx context.Context, e *entry) {
	ticker := time.NewTicker(s.opts.HealthInterval)
	defer ticker.Stop()
	activation, attachErr := s.attach(ctx, e)
	for {
		select {
		case <-ctx.Done():
			e.mu.Lock()
			e.lifecycleStopped = true
			e.mu.Unlock()
			_ = s.stop(e, "source supervisor stopped")
			for {
				select {
				case request := <-e.reprobe:
					s.finishReprobe(e, request, ctx.Err())
				default:
					return
				}
			}
		case request := <-e.reprobe:
			e.mu.Lock()
			request.status.State, request.status.StartedAt = "running", s.opts.Clock()
			e.mu.Unlock()
			if err := s.stop(e, "source reprobe requested"); err != nil {
				s.finishReprobe(e, request, err)
				activation = Activation{}
				continue
			}
			activation, attachErr = s.attach(ctx, e)
			s.finishReprobe(e, request, attachErr)
		case err := <-activation.Done:
			reason := "source worker exited"
			if err != nil {
				reason += ": " + err.Error()
			}
			_ = s.stop(e, reason)
			activation = Activation{}
		case <-ticker.C:
			if activation.Done == nil {
				e.mu.Lock()
				stopFailed := e.stopFailed
				e.mu.Unlock()
				if stopFailed && s.stop(e, "retrying failed source stop") != nil {
					continue // Never attach a second worker until Stop succeeds.
				}
				activation, attachErr = s.attach(ctx, e)
				_ = attachErr // Failure is visible in source status.
			} else {
				s.checkHealth(ctx, e)
			}
		}
	}
}

func (s *Supervisor) finishReprobe(e *entry, request probeRequest, err error) {
	e.mu.Lock()
	request.status.State, request.status.CompletedAt = "completed", s.opts.Clock()
	if err != nil {
		request.status.State, request.status.Error = "failed", err.Error()
	}
	e.mu.Unlock()
	request.done <- err
}

func (s *Supervisor) attach(ctx context.Context, e *entry) (Activation, error) {
	call, cancel := context.WithTimeout(ctx, s.opts.CallTimeout)
	probe, err := e.adapter.Probe(call)
	if call.Err() != nil {
		err = call.Err()
	}
	cancel()
	if err == nil {
		err = validateProbe(probe)
	}
	e.mu.Lock()
	e.status.LastProbe = s.opts.Clock()
	e.status.Scope = Scope{Host: probe.Scope.Host, Stores: slices.Clone(probe.Scope.Stores)}
	e.status.Capabilities = slices.Clone(probe.Capabilities)
	e.status.Available, e.status.Active, e.status.Healthy = probe.Available && err == nil, false, false
	e.status.State, e.status.Reason = "absent", probe.Reason
	if err != nil {
		e.status.State, e.status.Reason = "failed", "source probe failed: "+err.Error()
	}
	if !e.status.Available {
		if e.status.Reason == "" {
			e.status.Reason = "source is unavailable"
		}
		e.mu.Unlock()
		return Activation{}, err
	}
	e.status.Session++
	e.status.State, e.status.Reason = "unprobed", "awaiting verified attachment"
	e.status.LastCheck = time.Time{}
	e.status.AttachEvidence = ""
	e.sensorCounter, e.gap = 0, false
	e.accepting = true
	session := e.status.Session
	e.mu.Unlock()
	call, cancel = context.WithTimeout(ctx, s.opts.CallTimeout)
	activation, err := e.adapter.Start(call, func(obs Observation) bool { return s.emit(e, session, obs) })
	if call.Err() != nil {
		err = call.Err()
	}
	cancel()
	if err == nil && (activation.Evidence == "" || activation.Done == nil) {
		err = errors.New("attachment requires real attach/test evidence and a worker exit channel")
	}
	if err != nil {
		stopErr := s.stop(e, "source attach failed: "+err.Error())
		if stopErr == nil {
			e.mu.Lock()
			e.status.State = "failed"
			e.mu.Unlock()
		}
		return Activation{}, errors.Join(err, stopErr)
	}
	e.mu.Lock()
	e.status.Active, e.status.AttachEvidence = true, activation.Evidence
	e.mu.Unlock()
	activation.Done = s.watchExit(ctx, e, session, activation.Done)
	s.checkHealth(ctx, e)
	return activation, nil
}

// Monitor exits independently of possibly slow health calls. A late health
// response cannot rearm a source whose worker has already exited.
func (s *Supervisor) watchExit(ctx context.Context, e *entry, session uint64, exited <-chan error) <-chan error {
	ctx, cancel := context.WithCancel(ctx)
	e.mu.Lock()
	e.watchCancel = cancel
	e.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		defer cancel()
		select {
		case <-ctx.Done():
			done <- ctx.Err()
		case err := <-exited:
			reason := "source worker exited"
			if err != nil {
				reason += ": " + err.Error()
			}
			e.mu.Lock()
			if e.status.Session == session {
				e.accepting = false
				e.status.Active, e.status.Healthy = false, false
				e.status.State, e.status.Reason = "failed", reason
			}
			e.mu.Unlock()
			done <- err
		}
	}()
	return done
}

func (s *Supervisor) stop(e *entry, reason string) error {
	e.mu.Lock()
	e.accepting = false
	e.status.Active, e.status.Healthy = false, false
	e.status.State, e.status.Reason = "stopped", reason
	watchCancel := e.watchCancel
	e.watchCancel = nil
	e.mu.Unlock()
	if watchCancel != nil {
		watchCancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.opts.CallTimeout)
	defer cancel()
	err := e.adapter.Stop(ctx)
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		e.mu.Lock()
		e.stopFailed = true
		e.status.State, e.status.Reason = "failed", "source stop failed: "+err.Error()
		e.mu.Unlock()
	} else {
		e.mu.Lock()
		e.stopFailed = false
		e.mu.Unlock()
	}
	return err
}

func (s *Supervisor) checkHealth(ctx context.Context, e *entry) {
	call, cancel := context.WithTimeout(ctx, s.opts.CallTimeout)
	health, err := e.adapter.Health(call)
	if call.Err() != nil {
		err = call.Err()
	}
	cancel()
	now := s.opts.Clock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.status.Active {
		return
	}
	// A health sample captured before a concurrent loss notification must not
	// roll the counter backward or acknowledge a later gap.
	if err == nil && !health.CheckedAt.Before(e.status.LastLoss) {
		s.accountSensorLoss(e, health.SensorLoss, now)
	}
	// A failed or invalid check disarms coverage without discarding the last
	// successful sample timestamp or advancing it with an unusable response.
	validTimestamp := !health.CheckedAt.IsZero() && now.Sub(health.CheckedAt) <= s.opts.StaleAfter && !health.CheckedAt.After(now.Add(time.Second))
	if err == nil && validTimestamp && !health.CheckedAt.Before(e.status.LastCheck) {
		e.status.LastCheck = health.CheckedAt
	}
	e.status.Healthy = health.Healthy && err == nil
	e.status.State, e.status.Reason = "active", health.Reason
	if err != nil {
		e.status.Healthy, e.status.Reason = false, "source health failed: "+err.Error()
	} else if !validTimestamp {
		e.status.Healthy, e.status.Reason = false, "source health is stale or missing"
	}
	if e.gap {
		if e.status.Healthy && !health.ResyncedAt.Before(e.status.LastLoss) && !health.ResyncedAt.After(health.CheckedAt) && !health.ResyncedAt.After(now) {
			e.gap = false
		} else {
			e.status.Healthy = false
			if health.Healthy || e.status.Reason == "" {
				e.status.Reason = "source has unreconciled observation loss"
			}
		}
	}
	if !e.status.Healthy {
		e.status.State = "degraded"
		if e.status.Reason == "" {
			e.status.Reason = "source reported unhealthy"
		}
	}
}

// Caller holds e.mu. Source loss notifications and Health share one counter.
func (s *Supervisor) accountSensorLoss(e *entry, count uint64, now time.Time) {
	if count > e.sensorCounter {
		delta := count - e.sensorCounter
		addCount(&e.status.SensorLoss, delta)
		addCount(&e.status.LossCount, delta)
		e.status.LastLoss, e.gap = now, true
	} else if count < e.sensorCounter {
		addCount(&e.status.LossCount, 1)
		e.status.LastLoss, e.gap = now, true
	}
	e.sensorCounter = count
	if e.gap {
		e.status.State, e.status.Healthy, e.status.Reason = "degraded", false, "source has unreconciled observation loss"
	}
}

func addCount(count *uint64, amount uint64) {
	if ^uint64(0)-*count < amount {
		*count = ^uint64(0)
	} else {
		*count += amount
	}
}

func (s *Supervisor) emit(e *entry, session uint64, obs Observation) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.accepting || e.status.Session != session {
		e.status.Rejected++
		return false
	}
	now := s.opts.Clock()
	if err := validateObservation(obs); err != nil {
		e.status.Rejected++
		addCount(&e.status.LossCount, 1)
		e.status.LastLoss, e.gap = now, true
		e.status.State, e.status.Healthy, e.status.Reason = "degraded", false, "invalid source observation: "+err.Error()
		return false
	}
	e.sequence++
	obs.Source, obs.Session, obs.Sequence, obs.SeenAt = e.status.Name, session, e.sequence, now
	obs.SourceRunID = s.runID
	obs.ID = fmt.Sprintf("%s/%s/%d/%d", obs.Source, s.runID, session, obs.Sequence)
	obs.NamespaceIDs, obs.Payload = maps.Clone(obs.NamespaceIDs), maps.Clone(obs.Payload)
	if obs.Kind == "source.loss" {
		s.accountSensorLoss(e, obs.SensorLoss, now)
		if e.gap && obs.LossReason != "" {
			e.status.Reason = obs.LossReason
		}
	}
	e.status.LastEvent = now
	select {
	case e.ingress <- obs:
		return true
	default:
		e.status.QueueDrops++
		addCount(&e.status.LossCount, 1)
		e.status.LastLoss, e.gap = now, true
		e.status.State, e.status.Healthy, e.status.Reason = "degraded", false, "source ingress queue overflow"
		return false
	}
}

func validateProbe(probe Probe) error {
	if len(probe.Scope.Stores) > 256 || len(probe.Capabilities) > 32 {
		return errors.New("source scope/capabilities exceed limits")
	}
	seen := map[string]bool{}
	for _, cap := range probe.Capabilities {
		key := cap.Objective + "/" + string(cap.Mode)
		if !slices.Contains(objectives, cap.Objective) || (cap.Mode != Poll && cap.Mode != Event && cap.Mode != Delivery) || seen[key] {
			return fmt.Errorf("invalid or duplicate capability %s", key)
		}
		seen[key] = true
		// Host task/object events always need independent attribution. An
		// adapter cannot bypass this by omitting NeedsAttribution in Probe.
		if cap.Mode == Event && !cap.NeedsAttribution {
			return fmt.Errorf("event capability %s requires attribution", key)
		}
	}
	return nil
}

func validateObservation(obs Observation) error {
	if obs.Kind == "" || len(obs.Kind) > 128 || len(obs.LossReason) > 512 || len(obs.SourceEventID) > 4096 || len(obs.RawPath) > 4096 || obs.PID < 0 || obs.ParentPID < 0 || len(obs.Payload) > 32 || len(obs.NamespaceIDs) > 32 {
		return errors.New("observation fields exceed limits or omit kind")
	}
	if obs.Result != "attempted" && obs.Result != "denied" && obs.Result != "succeeded" && obs.Result != "observed" {
		return errors.New("unknown operation result")
	}
	bytes := len(obs.Kind) + len(obs.SourceEventID) + len(obs.RawPath) + len(obs.Result) + len(obs.LossReason)
	for key, value := range obs.Payload {
		if len(key) > 128 || len(value) > 4096 {
			return errors.New("payload fields exceed limits")
		}
		bytes += len(key) + len(value)
	}
	for key := range obs.NamespaceIDs {
		if len(key) > 128 {
			return errors.New("namespace fields exceed limits")
		}
		bytes += len(key)
	}
	if bytes > MaxObservationEvidenceBytes {
		return errors.New("summed observation evidence exceeds byte limit")
	}
	return nil
}
