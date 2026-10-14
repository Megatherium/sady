package service

import (
	"fmt"
	"sort"
	"time"
)

const maxIncidents = 1024
const maxHistoricalIncidents = 256
const maxPendingActions = 256
const incidentRetention = 7 * 24 * time.Hour

type incidentDelete struct {
	ID string `json:"id"`
}

func executablePending(i Incident) bool {
	return i.Phase == "pending" && (i.Candidate != nil || i.Action == "unfreeze")
}
func actionLatched(i Incident) bool {
	return (i.Action == "freeze" || i.Action == "kill") && i.Phase != "candidate" && i.Phase != "reset"
}
func (s *Service) incidentTargetRetained(i Incident) bool {
	t, ok := s.targets[i.Target.StoreID+":"+i.Target.ContainerID]
	return ok && sameTargetKey(t.Key, i.Target)
}

// All index mutations occur under s.mu, after journal fsync. Replay uses the
// same transitions, then rebuilds once after the final target records are known.
func (s *Service) setIncidentLocked(i Incident) {
	if old, ok := s.incidents[i.ID]; ok {
		s.unindexIncidentLocked(old)
	}
	s.incidents[i.ID] = i
	ref := i.Target.String()
	if s.incidentTargets[ref] == nil {
		s.incidentTargets[ref] = map[string]struct{}{}
	}
	s.incidentTargets[ref][i.ID] = struct{}{}
	if s.incidentTargetRetained(i) {
		if actionLatched(i) {
			s.actionLatches[ref]++
		}
		if i.RuleID != "" && i.Phase != "reset" {
			s.candidateLatches[ref+"\x00"+i.RuleID] = i.ID
		}
	}
	if executablePending(i) {
		if s.pendingActions[i.Target.StoreID] == nil {
			s.pendingActions[i.Target.StoreID] = map[string]struct{}{}
		}
		s.pendingActions[i.Target.StoreID][i.ID] = struct{}{}
		s.pendingActionCount++
	}
}
func (s *Service) unindexIncidentLocked(i Incident) {
	ref := i.Target.String()
	delete(s.incidentTargets[ref], i.ID)
	if len(s.incidentTargets[ref]) == 0 {
		delete(s.incidentTargets, ref)
	}
	if actionLatched(i) && s.actionLatches[ref] > 0 {
		s.actionLatches[ref]--
		if s.actionLatches[ref] == 0 {
			delete(s.actionLatches, ref)
		}
	}
	latch := ref + "\x00" + i.RuleID
	if s.candidateLatches[latch] == i.ID {
		delete(s.candidateLatches, latch)
	}
	if _, ok := s.pendingActions[i.Target.StoreID][i.ID]; ok {
		delete(s.pendingActions[i.Target.StoreID], i.ID)
		s.pendingActionCount--
		if len(s.pendingActions[i.Target.StoreID]) == 0 {
			delete(s.pendingActions, i.Target.StoreID)
		}
	}
}
func (s *Service) deleteIncidentLocked(id string) {
	if i, ok := s.incidents[id]; ok {
		s.unindexIncidentLocked(i)
		delete(s.incidents, id)
	}
}
func (s *Service) rebuildIncidentIndexesLocked() {
	incidents := s.incidents
	s.incidents = map[string]Incident{}
	s.incidentTargets = map[string]map[string]struct{}{}
	s.actionLatches = map[string]int{}
	s.candidateLatches = map[string]string{}
	s.pendingActions = map[string]map[string]struct{}{}
	s.pendingActionCount = 0
	// Stable ordering makes legacy repeated-rule records deterministic.
	for _, id := range orderedKeys(incidents) {
		s.setIncidentLocked(incidents[id])
	}
}

func (s *Service) saveIncidentLocked(i Incident) error {
	old, exists := s.incidents[i.ID]
	if !exists {
		if err := s.pruneIncidentsLocked(time.Now()); err != nil {
			return err
		}
		if len(s.incidents) >= maxIncidents {
			return fmt.Errorf("incident capacity reached; active decisions retained, new intent refused")
		}
	}
	if executablePending(i) && (!exists || !executablePending(old)) && s.pendingActionCount >= maxPendingActions {
		return fmt.Errorf("pending action capacity reached; new intent refused")
	}
	if err := s.persist("incident", i); err != nil {
		return err
	}
	s.setIncidentLocked(i)
	return nil
}

func incidentTime(i Incident) time.Time {
	at := i.IntentAt
	if i.UpdatedAt.After(at) {
		at = i.UpdatedAt
	}
	if i.RetiredAt.After(at) {
		at = i.RetiredAt
	}
	return at
}

// No pending intent is evicted, including legacy/manual intents and those
// whose target just disappeared. Their result/reset must become durable first.
// Non-finalized retained targets keep all decision and reset semantics. Only
// historical incidents expire, by age and oldest-first count; deletion fsyncs
// before changing indexes and compaction omits deleted records.
func (s *Service) pruneIncidentsLocked(now time.Time) error {
	type historical struct {
		id string
		at time.Time
	}
	var history []historical
	for id, i := range s.incidents {
		if i.Phase == "pending" {
			continue
		}
		t, retained := s.targets[i.Target.StoreID+":"+i.Target.ContainerID]
		if retained && sameTargetKey(t.Key, i.Target) && t.Phase != "finalized" {
			continue
		}
		at := incidentTime(i)
		if retained && sameTargetKey(t.Key, i.Target) {
			finalized := t.FinalizedAt
			if finalized.IsZero() {
				finalized = t.BoundAt
			}
			if finalized.After(at) {
				at = finalized
			}
		}
		history = append(history, historical{id, at})
	}
	sort.Slice(history, func(i, j int) bool {
		if history[i].at.Equal(history[j].at) {
			return history[i].id < history[j].id
		}
		return history[i].at.Before(history[j].at)
	})
	for n, i := range history {
		if n >= len(history)-maxHistoricalIncidents && !i.at.IsZero() && now.Sub(i.at) <= incidentRetention {
			continue
		}
		if err := s.persist("incident_delete", incidentDelete{ID: i.id}); err != nil {
			return err
		}
		s.deleteIncidentLocked(i.id)
	}
	return nil
}

func (s *Service) retireTargetIncidentsLocked(key TargetKey, at time.Time) {
	ref := key.String()
	for id := range s.incidentTargets[ref] {
		i := s.incidents[id]
		if i.RetiredAt.IsZero() {
			// Legacy target_delete records have no clock. Use their last known
			// incident time so each restart cannot extend history indefinitely.
			i.RetiredAt = at
			if at.IsZero() {
				i.RetiredAt = incidentTime(i)
			}
			s.incidents[id] = i
		}
		latch := ref + "\x00" + i.RuleID
		if s.candidateLatches[latch] == id {
			delete(s.candidateLatches, latch)
		}
	}
	delete(s.actionLatches, ref)
}
