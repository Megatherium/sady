package service

import (
	"fmt"
	"strings"
	"testing"
	"time"

	ruleeval "github.com/sloth/sady/internal/daemon/evaluate"
	"github.com/sloth/sady/internal/daemon/store"
)

func storeTestIncident(t *testing.T, s *Service, i Incident) {
	t.Helper()
	if err := s.persist("incident", i); err != nil {
		t.Fatal(err)
	}
	s.setIncidentLocked(i)
}
func historicalIncident(id string, key TargetKey, at time.Time) Incident {
	return Incident{ID: id, Target: key, Action: "freeze", Phase: "verified", RuleID: "boundary.host_namespace", IntentAt: at, UpdatedAt: at}
}

func TestIncidentRetentionPreservesLiveDecisionsAndResetState(t *testing.T) {
	s, inv, reopen := persistentFixture(t)
	target, _ := bindForPolling(t, s, inv)
	now := time.Now()
	old := now.Add(-incidentRetention - time.Hour)
	for _, phase := range []string{"candidate", "pending", "verified", "uncertain", "reset"} {
		i := historicalIncident("live-"+phase, target.Key, old)
		i.Phase = phase
		if phase == "candidate" {
			i.Action = "log"
			i.RuleID = "canary.access"
		}
		if phase == "pending" {
			i.Candidate = &ruleeval.Candidate{ID: i.ID}
		}
		storeTestIncident(t, s, i)
	}
	archived := target
	archived.Key.ContainerID = strings.Repeat("b", 64)
	archived.Phase = "finalized"
	archived.FinalizedAt = old
	s.targets["mine:"+archived.Key.ContainerID] = archived
	if err := s.persist("target", archived); err != nil {
		t.Fatal(err)
	}
	storeTestIncident(t, s, historicalIncident("expired", archived.Key, old))
	reset := historicalIncident("recent-reset", archived.Key, old)
	reset.Phase = "reset"
	reset.UpdatedAt = now
	storeTestIncident(t, s, reset)
	pending := historicalIncident("historical-pending", archived.Key, old)
	pending.Phase = "pending"
	pending.Candidate = &ruleeval.Candidate{ID: pending.ID}
	storeTestIncident(t, s, pending)
	s.mu.Lock()
	err := s.pruneFinalizedLocked(now)
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := s.incidents["expired"]; exists {
		t.Fatal("finalized target expiry restarted incident retention")
	}
	if len(s.incidents) != 7 || s.incidents["recent-reset"].Phase != "reset" || s.incidents["historical-pending"].Phase != "pending" {
		t.Fatalf("active/reset state lost: %+v", s.incidents)
	}
	if s.pendingActionCount != 2 || len(s.pendingActions["mine"]) != 2 || !s.hasActionLocked(target.Key) {
		t.Fatal("retention corrupted active indexes")
	}
	if _, exists := s.candidateLatches[archived.Key.String()+"\x00boundary.host_namespace"]; exists {
		t.Fatal("deleted target retained a rule latch")
	}
	// Deletion tombstones survive restart even below the compaction threshold.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen()
	if _, exists := s.incidents["expired"]; exists {
		t.Fatal("replay resurrected pruned history")
	}
	if s.incidents["recent-reset"].Phase != "reset" || s.pendingActionCount != 2 || !s.hasActionLocked(target.Key) {
		t.Fatal("replay lost reset/active indexes")
	}
	s.mu.Lock()
	err = s.pruneIncidentsLocked(now.Add(incidentRetention + time.Hour))
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := s.incidents["recent-reset"]; exists {
		t.Fatal("historical reset did not expire")
	}
	if len(s.incidents) != 6 || s.pendingActionCount != 2 {
		t.Fatal("expired history removed live/pending decisions")
	}
	s.compactAtBytes = 0
	if err := s.CompactIfNeeded(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen()
	defer s.Close()
	if len(s.incidents) != 6 || s.pendingActionCount != 2 || s.incidents["live-reset"].Phase != "reset" {
		t.Fatal("snapshot lost active reset/pending semantics")
	}
}

func TestIncidentHistoryCountBoundAndDeletionClockSurviveCompaction(t *testing.T) {
	s, inv, reopen := persistentFixture(t)
	target, _ := bindForPolling(t, s, inv)
	now := time.Now()
	// Use retired identities so active target decisions remain protected.
	for n := 0; n < maxHistoricalIncidents+8; n++ {
		key := target.Key
		key.ContainerID = fmt.Sprintf("%064x", n+1)
		i := historicalIncident(fmt.Sprintf("history-%04d", n), key, now.Add(time.Duration(n-maxHistoricalIncidents)*time.Millisecond))
		storeTestIncident(t, s, i)
	}
	s.mu.Lock()
	err := s.pruneIncidentsLocked(now)
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.incidents) != maxHistoricalIncidents || len(s.incidentTargets) != maxHistoricalIncidents {
		t.Fatalf("unbounded history/index: incidents=%d targets=%d", len(s.incidents), len(s.incidentTargets))
	}
	for n := 0; n < 8; n++ {
		if _, ok := s.incidents[fmt.Sprintf("history-%04d", n)]; ok {
			t.Fatal("oldest history wasn't evicted")
		}
	}
	// An explicitly deleted live identity starts retention at deletion, even
	// when its last action was old; this clock must survive snapshot/restart.
	i := historicalIncident("deleted-recently", target.Key, now.Add(-30*24*time.Hour))
	storeTestIncident(t, s, i)
	if err := s.persist("target_delete", targetDelete{StoreID: "mine", ContainerID: target.Key.ContainerID, At: now}); err != nil {
		t.Fatal(err)
	}
	s.deleteTargetLocked("mine:"+target.Key.ContainerID, now)
	if !s.incidents[i.ID].RetiredAt.Equal(now) || s.hasActionLocked(target.Key) {
		t.Fatal("deletion didn't retire index with a stable clock")
	}
	s.compactAtBytes = 0
	if err := s.CompactIfNeeded(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen()
	defer s.Close()
	if !s.incidents[i.ID].RetiredAt.Equal(now) || s.hasActionLocked(target.Key) {
		t.Fatal("compaction/replay lost deletion clock or restored a latch")
	}
	s.mu.Lock()
	err = s.pruneIncidentsLocked(now.Add(incidentRetention + time.Second))
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.incidents)+len(s.incidentTargets)+len(s.actionLatches)+len(s.candidateLatches)+s.pendingActionCount != 0 {
		t.Fatal("history expiry leaked indexes")
	}
}

func TestIncidentIndexesFollowResultResetReplayAndDeletion(t *testing.T) {
	s, inv, reopen := persistentFixture(t)
	target, _ := bindForPolling(t, s, inv)
	armActions(t, s, inv, target)
	id := nominateAction(t, s, target)
	if s.pendingActionCount != 1 || len(s.pendingActions["mine"]) != 1 || !s.hasActionLocked(target.Key) {
		t.Fatal("pending intent not indexed")
	}
	if err := s.executeIncident(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if s.pendingActionCount != 0 || len(s.pendingActions) != 0 || !s.hasActionLocked(target.Key) {
		t.Fatal("result left pending work or cleared breach latch")
	}
	s.compactAtBytes = 0
	if err := s.CompactIfNeeded(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen()
	defer s.Close()
	if s.pendingActionCount != 0 || !s.hasActionLocked(target.Key) {
		t.Fatal("replay rebuilt wrong action index")
	}
	if _, _, err := s.resetIncidents(target.Key.String()); err != nil {
		t.Fatal(err)
	}
	if s.hasActionLocked(target.Key) || len(s.candidateLatches) != 0 || len(s.incidentTargets[target.Key.String()]) != 1 {
		t.Fatal("reset retained an action/rule latch or discarded its history")
	}
	if err := s.recordCandidate(*s.incidents[id].Candidate); err != nil {
		t.Fatal(err)
	}
	if s.incidents[id].Phase != "reset" || s.pendingActionCount != 0 {
		t.Fatal("old evidence rearmed reset after indexed lookup")
	}
}

func TestPendingAndTotalCapacityRefuseNewIntentsWithoutLosingDecisions(t *testing.T) {
	s, inv, _ := persistentFixture(t)
	defer s.Close()
	target, _ := bindForPolling(t, s, inv)
	now := time.Now()
	for n := 0; n < maxPendingActions; n++ {
		i := historicalIncident(fmt.Sprintf("pending-%04d", n), target.Key, now)
		i.RuleID = ""
		i.Phase = "pending"
		i.Candidate = &ruleeval.Candidate{ID: i.ID}
		storeTestIncident(t, s, i)
	}
	i := historicalIncident("pending-overflow", target.Key, now)
	i.Phase = "pending"
	i.Candidate = &ruleeval.Candidate{ID: i.ID}
	if err := s.saveIncidentLocked(i); err == nil || !strings.Contains(err.Error(), "pending action capacity") {
		t.Fatalf("unbounded pending admission: %v", err)
	}
	if s.pendingActionCount != maxPendingActions || len(s.pendingActions["mine"]) != maxPendingActions {
		t.Fatal("pending overflow damaged queue")
	}
	for n := maxPendingActions; n < maxIncidents; n++ {
		i := historicalIncident(fmt.Sprintf("reset-%04d", n), target.Key, now)
		i.Phase = "reset"
		i.RuleID = ""
		storeTestIncident(t, s, i)
	}
	if err := s.RecordIncidentIntent(target.Key, "total-overflow", "freeze"); err == nil || !strings.Contains(err.Error(), "incident capacity") {
		t.Fatalf("unbounded history admission: %v", err)
	}
	// Results/reset remain possible at capacity, freeing a pending slot while
	// retaining the old incident as a reset/replay guard for its active target.
	if err := s.RecordActionResult("pending-0000", "frozen", true); err != nil {
		t.Fatal(err)
	}
	if s.pendingActionCount != maxPendingActions-1 || len(s.incidents) != maxIncidents {
		t.Fatal("full capacity blocked a terminal result")
	}
	if _, _, err := s.resetIncidents(target.Key.String()); err != nil {
		t.Fatal(err)
	}
	if s.pendingActionCount != 0 || s.hasActionLocked(target.Key) {
		t.Fatal("reset didn't drain bounded pending/latch indexes")
	}
}

func TestRetentionJournalFailureLeavesHistoryAndIndexesIntact(t *testing.T) {
	s, inv, _ := persistentFixture(t)
	target, _ := bindForPolling(t, s, inv)
	i := historicalIncident("expired", target.Key, time.Now().Add(-incidentRetention-time.Hour))
	key := "mine:" + target.Key.ContainerID
	target.Phase = "finalized"
	target.FinalizedAt = i.IntentAt
	s.targets[key] = target
	storeTestIncident(t, s, i)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.pruneIncidentsLocked(time.Now()); err == nil {
		t.Fatal("closed journal pruned without durability")
	}
	if len(s.incidents) != 1 || !s.hasActionLocked(target.Key) || len(s.candidateLatches) != 1 {
		t.Fatal("failed durable deletion changed indexes")
	}
}

func TestReplayRefusesOverflowRatherThanDroppingPendingDecisions(t *testing.T) {
	s, inv, _ := persistentFixture(t)
	defer s.Close()
	target, _ := bindForPolling(t, s, inv)
	var records []store.Record
	for n := 0; n <= maxPendingActions; n++ {
		i := historicalIncident(fmt.Sprintf("legacy-%04d", n), target.Key, time.Now())
		i.Phase = "pending"
		i.Candidate = &ruleeval.Candidate{ID: i.ID}
		i.RuleID = ""
		r, err := store.NewRecord("incident", i)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, r)
	}
	if err := s.replay(records); err == nil || !strings.Contains(err.Error(), "active incident state exceeds capacity") {
		t.Fatalf("overflow replay was silently accepted: %v", err)
	}
	if len(s.incidents) != maxPendingActions+1 {
		t.Fatal("overflow replay discarded an unresolved decision")
	}
}
