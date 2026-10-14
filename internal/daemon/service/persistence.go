package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/sloth/sady/internal/daemon/action"
	"github.com/sloth/sady/internal/daemon/config"
	ruleeval "github.com/sloth/sady/internal/daemon/evaluate"
	"github.com/sloth/sady/internal/daemon/store"
	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/engine/podman"
	"github.com/sloth/sady/internal/hostproc"
	"github.com/sloth/sady/internal/spec"
	"github.com/sloth/sady/internal/verify"
)

const maxFinalizedTargets = 256
const finalizedRetention = 7 * 24 * time.Hour
const compactGrowthBytes = 8 << 20

// Policy is stored atomically with the verified binding. Old target records
// remain readable but cannot be polled without their operator-prepared policy.
type targetRecord struct {
	BoundTarget
	Policy *spec.Spec `json:"policy,omitempty"`
}
type pollRecord struct {
	Key   TargetKey          `json:"key"`
	State verify.RecordState `json:"state"`
}

type preparedRecord struct {
	ID           string    `json:"id"`
	Owner        uint32    `json:"owner"`
	Store        string    `json:"store"`
	Expires      time.Time `json:"expires"`
	PreparedAt   time.Time `json:"prepared_at"`
	Spec         spec.Spec `json:"spec"`
	Args         []string  `json:"args"`
	PolicyDigest string    `json:"policy_digest"`
	ArgsDigest   string    `json:"args_digest"`
	BindReady    bool      `json:"bind_ready"`
}

type bindingAttempt struct {
	StoreID     string    `json:"store_id"`
	LaunchID    string    `json:"launch_id"`
	ContainerID string    `json:"container_id"`
	At          time.Time `json:"at"`
}

type targetDelete struct {
	StoreID     string    `json:"store_id"`
	ContainerID string    `json:"container_id"`
	At          time.Time `json:"at,omitempty"`
}

type Incident struct {
	ID          string              `json:"id"`
	Target      TargetKey           `json:"target"`
	Action      string              `json:"action"`
	Phase       string              `json:"phase"` // candidate, pending, verified, uncertain, reset
	RuleID      string              `json:"rule_id,omitempty"`
	EvidenceIDs []string            `json:"evidence_ids,omitempty"`
	Candidate   *ruleeval.Candidate `json:"candidate,omitempty"`
	Result      string              `json:"result,omitempty"`
	IntentAt    time.Time           `json:"intent_at"`
	UpdatedAt   time.Time           `json:"updated_at"`
	Init        hostproc.Identity   `json:"action_init,omitempty"`
	Outcome     *action.Result      `json:"outcome,omitempty"`
	RetiredAt   time.Time           `json:"retired_at,omitempty"`
}

type RecoveryNotice struct {
	Message string    `json:"message"`
	BootID  string    `json:"boot_id"`
	At      time.Time `json:"at"`
}

type JournalHealth struct {
	State    string          `json:"state"` // ok, faulted, disabled
	Error    string          `json:"error,omitempty"`
	Recovery *RecoveryNotice `json:"recovery,omitempty"`
}

func (s *Service) journalHealth() JournalHealth {
	result := JournalHealth{State: "disabled"}
	if s.journal != nil {
		result.State = "ok"
		if err := s.journal.Err(); err != nil {
			result.State, result.Error = "faulted", err.Error()
		}
	}
	if s.recoveryWarning != "" {
		result.Recovery = &RecoveryNotice{Message: s.recoveryWarning, BootID: s.bootID, At: s.recoveryAt}
	}
	return result
}

func (k TargetKey) String() string {
	return fmt.Sprintf("%s/%s/%s/%s/%s", k.BootID, k.StoreID, k.ContainerID, k.LaunchID, k.StartedAt.UTC().Format(time.RFC3339Nano))
}

// Open starts the runtime service from its operator-configured durable state.
func Open(c config.Config) (*Service, error) {
	inventories := make(map[string]engine.Inventory, len(c.Stores))
	for _, configured := range c.Stores {
		inventories[configured.ID] = podman.New(podman.Options{RemoteSocket: configured.Socket})
	}
	return OpenWithInventories(c, inventories)
}

// OpenWithInventories permits deterministic crash/restart tests.
func OpenWithInventories(c config.Config, inventories map[string]engine.Inventory) (*Service, error) {
	return openWithInventories(c, inventories, storeCallTimeout)
}

func openWithInventories(c config.Config, inventories map[string]engine.Inventory, timeout time.Duration) (*Service, error) {
	s := newWithInventories(c, inventories, timeout)
	j, recovered, err := store.Open(c.StateDir)
	if err != nil {
		return nil, err
	}
	s.journal = j
	if recovered.TornTail {
		s.recoveryWarning = "discarded incomplete journal tail; recovered only complete records"
		s.recoveryAt = time.Now().UTC()
	}
	if err := s.replay(recovered.Records); err != nil {
		_ = j.Close()
		return nil, err
	}
	if err := s.openCollector(); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("open collector: %w", err)
	}
	var workers sync.WaitGroup
	for _, configured := range c.Stores {
		// An unavailable store leaves recovered targets uncertain; the periodic
		// worker tries again without inventing clean state.
		workers.Add(1)
		go func() {
			defer workers.Done()
			_ = s.ReconcileStore(context.Background(), configured.ID)
		}()
	}
	workers.Wait()
	if err := j.Err(); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("persist startup reconciliation: %w", err)
	}
	if err := s.CompactIfNeeded(); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("compact recovered state: %w", err)
	}
	return s, nil
}

func (s *Service) Close() error {
	var errs []error
	if s.outbox != nil {
		errs = append(errs, s.outbox.Close())
	}
	if s.journal != nil {
		errs = append(errs, s.journal.Close())
	}
	return errors.Join(errs...)
}

func (s *Service) persist(kind string, value any) error {
	if s.journal == nil {
		return nil
	}
	if target, ok := value.(BoundTarget); ok && kind == "target" {
		value = targetRecord{BoundTarget: target, Policy: s.policies[target.Key.StoreID+":"+target.Key.ContainerID]}
	}
	if err := s.journal.Append(kind, value); err != nil {
		return err
	}
	// Local fsync gates decisions; a bounded remote spool cannot block
	// containment. Its status and durable loss report expose rejected evidence.
	if s.outbox != nil {
		_ = s.outbox.Append("registry."+kind, value)
	}
	return nil
}

// CompactIfNeeded retains a complete state snapshot after another 8 MiB of
// journal growth. Holding the registry lock preserves attempts currently
// waiting on Podman inspection as well as completed state transitions.
func (s *Service) CompactIfNeeded() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.journal == nil {
		return nil
	}
	if err := s.pruneFinalizedLocked(time.Now()); err != nil {
		return err
	}
	size, err := s.journal.Size()
	if err != nil {
		return err
	}
	if size < s.compactAtBytes {
		return nil
	}
	records, err := s.snapshotLocked()
	if err != nil {
		return err
	}
	if err := s.journal.Compact(records); err != nil {
		return err
	}
	size, err = s.journal.Size()
	if err != nil {
		return err
	}
	s.compactAtBytes = size + compactGrowthBytes
	return nil
}

func (s *Service) snapshotLocked() ([]store.Record, error) {
	var records []store.Record
	add := func(kind string, value any) error {
		record, err := store.NewRecord(kind, value)
		if err == nil {
			records = append(records, record)
		}
		return err
	}
	for _, id := range orderedKeys(s.prepared) {
		p := s.prepared[id]
		if !time.Now().Before(p.expires) {
			delete(s.prepared, id)
			continue
		}
		if err := add("prepare", preparedRecord{ID: id, Owner: p.owner, Store: p.store, Expires: p.expires, PreparedAt: p.preparedAt, Spec: p.spec, Args: p.args, PolicyDigest: p.policyDigest, ArgsDigest: p.argsDigest, BindReady: p.bindReady}); err != nil {
			return nil, err
		}
	}
	for _, id := range orderedKeys(s.bindingAttempts) {
		if err := add("attempt", s.bindingAttempts[id]); err != nil {
			return nil, err
		}
	}
	for _, failure := range s.failures {
		if err := add("failure", failure); err != nil {
			return nil, err
		}
	}
	for _, id := range orderedKeys(s.targets) {
		if err := add("target", targetRecord{BoundTarget: s.targets[id], Policy: s.policies[id]}); err != nil {
			return nil, err
		}
		if slot := s.polls[id]; slot != nil && slot.durable.Init.PID > 0 {
			if err := add("poll_baseline", pollRecord{Key: s.targets[id].Key, State: slot.durable}); err != nil {
				return nil, err
			}
		}
	}
	for _, id := range orderedKeys(s.incidents) {
		if err := add("incident", s.incidents[id]); err != nil {
			return nil, err
		}
	}
	return records, nil
}

func orderedKeys[T any](values map[string]T) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func (s *Service) replay(records []store.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	pending := map[string]bindingAttempt{}
	for _, record := range records {
		switch record.Kind {
		case "prepare":
			var value preparedRecord
			if err := decodeRecord(record.Data, &value); err != nil {
				return err
			}
			s.prepared[value.ID] = prepared{owner: value.Owner, store: value.Store, expires: value.Expires, preparedAt: value.PreparedAt, spec: value.Spec, args: value.Args, policyDigest: value.PolicyDigest, argsDigest: value.ArgsDigest, bindReady: value.BindReady}
		case "attempt":
			var value bindingAttempt
			if err := decodeRecord(record.Data, &value); err != nil {
				return err
			}
			delete(s.prepared, value.LaunchID)
			pending[value.LaunchID] = value
		case "failure":
			var value BindingFailure
			if err := decodeRecord(record.Data, &value); err != nil {
				return err
			}
			delete(pending, value.LaunchID)
			s.failures = append(s.failures, value)
		case "target":
			var value targetRecord
			if err := decodeRecord(record.Data, &value); err != nil {
				return err
			}
			delete(pending, value.Key.LaunchID)
			delete(s.prepared, value.Key.LaunchID)
			key := value.Key.StoreID + ":" + value.Key.ContainerID
			s.targets[key] = value.BoundTarget
			s.policies[key] = value.Policy
		case "poll_baseline":
			var value pollRecord
			if err := decodeRecord(record.Data, &value); err != nil {
				return err
			}
			key := value.Key.StoreID + ":" + value.Key.ContainerID
			if target, ok := s.targets[key]; !ok || !sameTargetKey(target.Key, value.Key) {
				return fmt.Errorf("poll baseline has no matching target")
			}
			s.polls[key] = newPollSlot(verify.RestoreRecord(value.State))
			s.polls[key].durable = value.State
		case "target_delete":
			var value targetDelete
			if err := decodeRecord(record.Data, &value); err != nil {
				return err
			}
			s.deleteTargetLocked(value.StoreID+":"+value.ContainerID, value.At)
		case "incident":
			var value Incident
			if err := decodeRecord(record.Data, &value); err != nil {
				return err
			}
			s.setIncidentLocked(value)
		case "incident_delete":
			var value incidentDelete
			if err := decodeRecord(record.Data, &value); err != nil {
				return err
			}
			s.deleteIncidentLocked(value.ID)
		default:
			return fmt.Errorf("unknown journal record kind %q", record.Kind)
		}
	}
	s.rebuildIncidentIndexesLocked()
	for _, value := range pending {
		s.failures = append(s.failures, BindingFailure{StoreID: value.StoreID, LaunchID: value.LaunchID, ContainerID: value.ContainerID, Code: "binding_interrupted", Reason: "daemon exited after bind attempt but before verified binding", At: value.At})
	}
	if len(s.failures) > 1024 {
		s.failures = append([]BindingFailure(nil), s.failures[len(s.failures)-1024:]...)
	}
	for id, value := range s.prepared {
		if !time.Now().Before(value.expires) {
			delete(s.prepared, id)
			continue
		}
		id := id
		time.AfterFunc(time.Until(value.expires), func() { s.mu.Lock(); delete(s.prepared, id); s.mu.Unlock() })
	}
	for key, value := range s.targets {
		if value.Phase == "monitoring" {
			value.Phase, value.Reason = "uncertain", "awaiting Podman reconciliation after daemon restart"
			s.targets[key] = value
		}
	}
	if err := s.pruneFinalizedLocked(time.Now()); err != nil {
		return err
	}
	if len(s.incidents) > maxIncidents || s.pendingActionCount > maxPendingActions {
		return fmt.Errorf("recovered active incident state exceeds capacity; journal preserved for operator reconciliation")
	}
	return nil
}

func decodeRecord(raw json.RawMessage, into any) error {
	if err := json.Unmarshal(raw, into); err != nil {
		return fmt.Errorf("decode journal state: %w", err)
	}
	return nil
}

// pruneFinalizedLocked bounds retained finalized identities; callers hold s.mu
// after the service begins accepting requests. Deletions are durable first.
func (s *Service) pruneFinalizedLocked(now time.Time) error {
	type item struct {
		key    string
		target BoundTarget
	}
	var finalized []item
	for key, target := range s.targets {
		if target.Phase == "finalized" {
			finalized = append(finalized, item{key, target})
		}
	}
	sort.Slice(finalized, func(i, j int) bool {
		left, right := finalized[i].target.FinalizedAt, finalized[j].target.FinalizedAt
		if left.IsZero() {
			left = finalized[i].target.BoundAt
		}
		if right.IsZero() {
			right = finalized[j].target.BoundAt
		}
		return left.Before(right)
	})
	for i, entry := range finalized {
		at := entry.target.FinalizedAt
		if at.IsZero() {
			at = entry.target.BoundAt
		}
		if i < len(finalized)-maxFinalizedTargets || now.Sub(at) > finalizedRetention {
			if err := s.persist("target_delete", targetDelete{StoreID: entry.target.Key.StoreID, ContainerID: entry.target.Key.ContainerID, At: now}); err != nil {
				return err
			}
			s.deleteTargetLocked(entry.key, now)
		}
	}
	return s.pruneIncidentsLocked(now)
}

// Callers durably record deletion first. Recent incident history is retained
// within its own bound; no live rule/action latch outlives its target.
func (s *Service) deleteTargetLocked(key string, at time.Time) {
	if target, ok := s.targets[key]; ok {
		// Expiring a finalized target must not restart its incident clock.
		if target.Phase == "finalized" {
			finalized := target.FinalizedAt
			if finalized.IsZero() {
				finalized = target.BoundAt
			}
			if at.IsZero() || (!finalized.IsZero() && finalized.Before(at)) {
				at = finalized
			}
		}
		s.retireTargetIncidentsLocked(target.Key, at)
		s.rules.Forget(target.Key.String())
		if s.canaries != nil {
			s.canaries.Forget(target.Key.String())
		}
	}
	delete(s.targets, key)
	delete(s.policies, key)
	delete(s.polls, key)
}

// RecordIncidentIntent syncs an immutable-target intent for callers recording
// external decisions. Automatic execution requires a reducer candidate too.
func (s *Service) RecordIncidentIntent(key TargetKey, id, action string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id == "" || action == "" {
		return fmt.Errorf("incident ID and action are required")
	}
	if existing, exists := s.incidents[id]; exists {
		if sameTargetKey(existing.Target, key) && existing.Action == action && existing.Phase == "pending" {
			return nil
		}
		return fmt.Errorf("incident %s already exists with different identity or reset state", id)
	}
	target, ok := s.targets[key.StoreID+":"+key.ContainerID]
	if !ok || !sameTargetKey(target.Key, key) || target.Phase != "monitoring" {
		return fmt.Errorf("incident target is not verified and monitoring")
	}
	now := time.Now()
	incident := Incident{ID: id, Target: key, Action: action, Phase: "pending", IntentAt: now, UpdatedAt: now}
	if err := s.saveIncidentLocked(incident); err != nil {
		return err
	}
	return nil
}

func sameTargetKey(left, right TargetKey) bool {
	return left.BootID == right.BootID && left.StoreID == right.StoreID && left.ContainerID == right.ContainerID && left.LaunchID == right.LaunchID && left.StartedAt.Equal(right.StartedAt)
}

func commandDigest(command []string) string {
	raw, _ := json.Marshal(command)
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func (s *Service) RecordActionResult(id, result string, verified bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	incident, ok := s.incidents[id]
	if !ok || result == "" {
		return fmt.Errorf("incident %s has no pending intent", id)
	}
	if incident.Phase == "verified" || incident.Phase == "uncertain" {
		if incident.Result == result && (incident.Phase == "verified") == verified {
			return nil
		}
		return fmt.Errorf("incident %s already has a different result", id)
	}
	if incident.Phase != "pending" {
		return fmt.Errorf("incident %s has no pending intent", id)
	}
	incident.Phase = "uncertain"
	if verified {
		incident.Phase = "verified"
	}
	incident.Result, incident.UpdatedAt = result, time.Now()
	if err := s.saveIncidentLocked(incident); err != nil {
		return err
	}
	return nil
}

func (s *Service) resetIncidents(targetKey string) (int, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	known := false
	for _, target := range s.targets {
		if target.Key.String() == targetKey {
			known = true
			break
		}
	}
	for _, id := range orderedKeys(s.incidentTargets[targetKey]) {
		incident := s.incidents[id]
		known = true
		if incident.Phase == "reset" {
			continue
		}
		incident.Phase, incident.UpdatedAt = "reset", time.Now()
		if err := s.saveIncidentLocked(incident); err != nil {
			return count, known, err
		}
		count++
	}
	return count, known, nil
}
