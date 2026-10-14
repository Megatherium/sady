package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/sloth/sady/internal/daemon/action"
	"github.com/sloth/sady/internal/daemon/protocol"
	"github.com/sloth/sady/internal/engine"
)

func (s *Service) autoRule(rule string) bool {
	if (s.Config.Interdict.Action != "freeze" && s.Config.Interdict.Action != "kill") || !s.Config.Interdict.RequireConfirmedIdentity {
		return false
	}
	if rule != "canary.access" && rule != "boundary.host_namespace" {
		return false
	}
	for _, allowed := range s.Config.Interdict.AutoRules {
		if allowed == rule {
			return true
		}
	}
	return false
}

type storeAction struct {
	service *Service
	storeID string
	actor   action.Actor
}

func (a storeAction) Action(ctx context.Context, id, verb string) error {
	ctx, cancel := context.WithTimeout(ctx, a.service.storeTimeout)
	defer cancel()
	err := a.actor.Action(ctx, id, verb)
	if ctx.Err() != nil {
		return a.service.storeUnavailable(a.storeID, ctx.Err())
	}
	return err
}

// Callers hold s.mu. An active action decision latches the whole target as
// untrusted, even if a second rule nominates another candidate. Reset is the
// sole automatic rearming operation; unfreeze does not rearm decisions.
func (s *Service) hasActionLocked(key TargetKey) bool {
	return s.actionLatches[key.String()] > 0
}
func (s *Service) wakeActions(storeID string) {
	select {
	case s.actionWake[storeID] <- struct{}{}:
	default:
	}
}
func (s *Service) actionGate(ctx context.Context, storeID string) (func(), error) {
	gate := s.actionGates[storeID]
	if gate == nil {
		return nil, fmt.Errorf("action store is unavailable")
	}
	select {
	case gate <- struct{}{}:
		return func() { <-gate }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// One worker per configured store isolates hostile or stalled endpoints. The
// journal is the queue; wake hints coalesce and a ticker is the backstop.
func (s *Service) runActions(ctx context.Context, storeID string) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		s.mu.Lock()
		ids := orderedKeys(s.pendingActions[storeID])
		s.mu.Unlock()
		for _, id := range ids {
			if ctx.Err() != nil {
				return
			}
			if err := s.executeIncident(ctx, id); err != nil {
				slog.ErrorContext(ctx, "daemon action result persistence failed", "incident_id", id, "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-s.actionWake[storeID]:
		case <-ticker.C:
		}
	}
}

func (s *Service) executeIncident(ctx context.Context, id string) error {
	s.mu.Lock()
	i, ok := s.incidents[id]
	s.mu.Unlock()
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, action.Timeout)
	defer cancel()
	release, err := s.actionGate(ctx, i.Target.StoreID)
	if err != nil {
		return err
	} // Keep queued intent; no attempt began.
	defer release()
	return s.executeIncidentLocked(ctx, id)
}

// The store action gate serializes executor, reset and unfreeze. Registry
// locks are released around every engine call and host measurement.
func (s *Service) executeIncidentLocked(ctx context.Context, id string) error {
	s.mu.Lock()
	i, ok := s.incidents[id]
	if !ok || i.Phase != "pending" {
		s.mu.Unlock()
		return nil
	}
	t, retained := s.targets[i.Target.StoreID+":"+i.Target.ContainerID]
	var disarmed string
	switch {
	case s.journal == nil:
		disarmed = "durable journal unavailable"
	case s.journal.Err() != nil:
		disarmed = "durable journal faulted"
	case !retained || !sameTargetKey(t.Key, i.Target) || t.Key.BootID != s.bootID || t.Phase == "finalized":
		disarmed = "target identity no longer retained in this boot"
	case i.Action != "unfreeze" && (i.Candidate == nil || !s.autoRule(i.RuleID) || s.Config.Interdict.Action != i.Action):
		disarmed = "pending decision is no longer authorized by host policy"
	}
	s.mu.Unlock()
	r := action.Result{Method: "engine_" + i.Action, Uncertainty: "escape containment is not guaranteed"}
	if disarmed != "" {
		r.Error = disarmed
	} else {
		actor, _ := s.inventories[i.Target.StoreID].(action.Actor)
		if actor != nil {
			actor = storeAction{s, i.Target.StoreID, actor}
		}
		// inspectID bounds each endpoint call within the whole action deadline.
		r = action.Execute(ctx, action.Target{ID: i.Target.ContainerID, Init: i.Init, CgroupPath: t.CgroupPath, Matches: func(st engine.State) bool { return boundStateMatches(t, st) }}, i.Action, func(call context.Context, exactID string) (engine.State, error) {
			return s.inspectID(call, i.Target.StoreID, exactID)
		}, actor, s.actionReader)
		if store, ok := s.Config.Store(i.Target.StoreID); ok && store.Kind == "rootless" {
			r.Uncertainty += "; engine state is reported by the rootless store owner and is not independent host freezer verification"
		}
	}
	health := s.identities.TargetStatus(i.Target.String())
	r.PotentiallyUncontained, r.AttributionReady = health.PotentiallyUncontained, health.Ready
	if !health.Ready {
		r.Uncertainty += "; attribution incomplete or stale: " + health.Reason
	}
	return s.recordExecutionResult(id, r)
}

func (s *Service) recordExecutionResult(id string, result action.Result) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.incidents[id]
	if !ok || i.Phase != "pending" {
		return fmt.Errorf("incident has no pending action intent")
	}
	i.Phase = "uncertain"
	if result.Verified {
		i.Phase = "verified"
	}
	i.Outcome = &result
	raw, _ := json.Marshal(result)
	i.Result, i.UpdatedAt = string(raw), time.Now()
	if err := s.saveIncidentLocked(i); err != nil {
		return err
	}
	return nil
}

func (s *Service) operatorUnfreeze(ctx context.Context, ref string) protocol.Response {
	ctx, cancel := context.WithTimeout(ctx, action.Timeout)
	defer cancel()
	s.mu.Lock()
	var target BoundTarget
	for _, t := range s.targets {
		if t.Key.String() == ref {
			target = t
			break
		}
	}
	s.mu.Unlock()
	if target.Key.ContainerID == "" {
		return protocol.Failure("target_unbound", "no exact bound target; unfreeze was not performed")
	}
	release, err := s.actionGate(ctx, target.Key.StoreID)
	if err != nil {
		return protocol.Failure("action_pending", err.Error())
	}
	defer release()
	s.mu.Lock()
	var prior Incident
	for id := range s.incidentTargets[target.Key.String()] {
		i := s.incidents[id]
		if sameTargetKey(i.Target, target.Key) && i.Action == "freeze" && i.Init.StartTicks != 0 && i.Phase != "candidate" && i.Phase != "pending" && (prior.ID == "" || i.IntentAt.After(prior.IntentAt)) {
			prior = i
		}
	}
	if prior.ID == "" {
		s.mu.Unlock()
		return protocol.Failure("action_unavailable", "no recorded freeze anchor; use the out-of-band engine procedure")
	}
	if s.journal == nil {
		s.mu.Unlock()
		return protocol.Failure("storage_unavailable", "unfreeze requires a durable journal")
	}
	// A new operator request gets a new intent. Pending retries retain its ID.
	var token [16]byte
	_, err = rand.Read(token[:])
	if err != nil {
		s.mu.Unlock()
		return protocol.Failure("internal_error", err.Error())
	}
	now := time.Now()
	i := Incident{ID: "unfreeze-" + hex.EncodeToString(token[:]), Target: target.Key, Init: prior.Init, Action: "unfreeze", Phase: "pending", IntentAt: now, UpdatedAt: now}
	if err := s.saveIncidentLocked(i); err != nil {
		s.mu.Unlock()
		return protocol.Failure("storage_unavailable", err.Error())
	}
	s.mu.Unlock()
	if err := s.executeIncidentLocked(ctx, i.ID); err != nil {
		return protocol.Failure("storage_unavailable", err.Error())
	}
	s.mu.Lock()
	out := s.incidents[i.ID]
	s.mu.Unlock()
	if out.Phase != "verified" {
		return protocol.Response{Version: protocol.Version, Error: &protocol.Error{Code: "action_unverified", Message: out.Outcome.Error}, Data: out}
	}
	return protocol.Response{Version: protocol.Version, Data: out}
}
