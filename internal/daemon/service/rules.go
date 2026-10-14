package service

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"time"

	ruleeval "github.com/sloth/sady/internal/daemon/evaluate"
	"github.com/sloth/sady/internal/daemon/identity"
	"github.com/sloth/sady/internal/daemon/sensor/canary"
	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/finding"
	"github.com/sloth/sady/internal/hostproc"
	"github.com/sloth/sady/internal/spec"
)

func ruleTarget(target BoundTarget, policy *spec.Spec) ruleeval.Target {
	t := ruleeval.Target{Ref: target.Key.String(), StoreID: target.Key.StoreID, Monitoring: target.Phase == "monitoring", AllowedNamespaces: map[string]bool{}}
	if policy != nil {
		if policy.Policy.DisallowHostNetwork != nil && !*policy.Policy.DisallowHostNetwork {
			t.AllowedNamespaces["net"] = true
		}
		if policy.Policy.PrivateNamespaces != nil && !*policy.Policy.PrivateNamespaces {
			for _, ns := range []string{"pid", "ipc", "cgroup"} {
				t.AllowedNamespaces[ns] = true
			}
		}
	}
	return t
}
func (s *Service) reduceObservation(ctx context.Context, obs source.Observation, attribution identity.Attribution) {
	status := s.sources.StatusFor(obs.Source)
	// Handle has just verified matched attribution. Sources without measured
	// namespace support have no lifecycle rule to evaluate; avoid per-fork
	// target lookup, policy allocation and graph locking in a sustained burst.
	if ruleeval.IsLifecycle(obs.Kind) && attribution.Confidence == "matched" && status.Active && status.Healthy && !ruleeval.NeedsTaskProof(obs, status) {
		return
	}
	input := ruleeval.EventInput{Observation: obs, Attribution: attribution, Source: status}
	if ruleeval.NeedsTaskProof(obs, status) {
		s.mu.Lock()
		input.HostNamespaces, input.HostNamespacesAt, input.HostNamespacesValidUntil = s.hostNamespaces, s.hostReferenceAt, s.hostReferenceUntil
		s.mu.Unlock()
	}
	if attribution.Confidence == "matched" {
		parts := strings.SplitN(attribution.TargetRef, "/", 4)
		if len(parts) == 4 {
			s.mu.Lock()
			target, ok := s.targets[attribution.StoreID+":"+parts[2]]
			if ok && target.Key.String() == attribution.TargetRef {
				input.Target = ruleTarget(target, s.policies[attribution.StoreID+":"+parts[2]])
			}
			s.mu.Unlock()
		}
		input.Target.IdentityReady = s.identities.Ready(attribution.TargetRef)
		if ruleeval.NeedsTaskProof(obs, status) {
			if ns, at, until, ok := s.identities.NamespaceFacts(attribution.TargetRef, obs.PID, obs.PIDStartTicks); ok {
				input.Task = &ruleeval.TaskProof{PID: obs.PID, StartTicks: obs.PIDStartTicks, Namespaces: ns, At: at, ValidUntil: until}
			}
		}
	}
	if s.canaries != nil && input.Target.Ref != "" && obs.Kind == "canary.access" && obs.ObjectDevice != 0 && obs.ObjectInode != 0 {
		lookup, cancel := context.WithTimeout(ctx, canary.LookupTimeout)
		p := s.canaries.Proof(lookup, input.Target.Ref, canary.Object{Device: obs.ObjectDevice, Inode: obs.ObjectInode}, obs.SourceTime)
		cancel()
		if p != nil {
			input.Object = &ruleeval.ObjectProof{Device: p.Device, Inode: p.Inode, TargetRef: input.Target.Ref, Source: obs.Source, Kind: "canary", AbsentFromTarget: true, At: p.At, ValidUntil: p.ValidUntil}
		}
	}
	s.publishEvaluation(ctx, s.rules.Event(input))
}
func (s *Service) reduceSnapshot(ctx context.Context, target BoundTarget, policy *spec.Spec, rep finding.Report) {
	if rep.Scan == nil {
		rep.Scan = &finding.Scan{Scope: "unknown", Reason: "snapshot unavailable"}
	}
	s.publishEvaluation(ctx, s.rules.Snapshot(ruleeval.SnapshotInput{Target: ruleTarget(target, policy), Report: rep}))
}
func (s *Service) publishEvaluation(ctx context.Context, result ruleeval.Result) {
	for _, f := range result.Findings {
		s.queueCollector("finding", f)
		level := slog.LevelWarn
		if f.Finding.Severity == finding.Critical {
			level = slog.LevelError
		}
		// The CLI uses a text handler; a slice of structs with pointer fields
		// otherwise prints addresses instead of the proof behind a finding.
		evidence, _ := json.Marshal(f.Evidence)
		slog.Log(ctx, level, "daemon rule finding", "finding_id", f.ID, "target_ref", f.TargetRef, "rule_id", f.Finding.Check, "severity", f.Finding.Severity.String(), "confidence", f.Confidence, "finding", f.Finding, "evidence_ids", f.EvidenceIDs, "evidence", string(evidence))
	}
	for _, candidate := range result.Candidates {
		if err := s.recordCandidate(candidate); err != nil {
			slog.ErrorContext(ctx, "incident candidate could not be persisted", "candidate_id", candidate.ID, "target_ref", candidate.TargetRef, "rule_id", candidate.RuleID, "error", err)
		}
	}
}
func (s *Service) recordCandidate(candidate ruleeval.Candidate) error {
	if candidate.RuleID != "canary.access" && candidate.RuleID != "boundary.host_namespace" {
		return fmt.Errorf("unsupported candidate rule")
	}
	if candidate.ID == "" || len(candidate.Evidence) == 0 || len(candidate.Evidence) > ruleeval.MaxContributors {
		return fmt.Errorf("candidate has no bounded evidence")
	}
	parts := strings.SplitN(candidate.TargetRef, "/", 4)
	if len(parts) != 4 {
		return fmt.Errorf("candidate has no immutable target reference")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	target, ok := s.targets[parts[1]+":"+parts[2]]
	if !ok || target.Key.String() != candidate.TargetRef || target.Phase != "monitoring" {
		return fmt.Errorf("candidate target is no longer verified and monitoring")
	}
	latch := candidate.TargetRef + "\x00" + candidate.RuleID
	if _, exists := s.candidateLatches[latch]; exists {
		return nil
	}
	if _, exists := s.incidents[candidate.ID]; exists {
		return nil
	} // no replay rearming after reset
	raw, err := json.Marshal(candidate)
	if err != nil {
		return err
	}
	if len(raw) > 768<<10 {
		return fmt.Errorf("candidate evidence exceeds journal budget")
	}
	// Own the journaled evidence independently of reducer/caller buffers.
	var owned ruleeval.Candidate
	if err := json.Unmarshal(raw, &owned); err != nil {
		return err
	}
	now := time.Now()
	incident := Incident{ID: candidate.ID, Target: target.Key, Action: "log", Phase: "candidate", RuleID: candidate.RuleID, EvidenceIDs: append([]string(nil), candidate.EvidenceIDs...), Candidate: &owned, IntentAt: now, UpdatedAt: now}
	// The reducer nominates only matched critical evidence. Host policy adds
	// the allowlist and a durable init anchor; all other candidates stay log-only.
	if s.journal != nil && s.journal.Err() == nil && s.autoRule(candidate.RuleID) && !s.hasActionLocked(target.Key) && !candidate.At.IsZero() && !candidate.At.After(now) && now.Sub(candidate.At) <= ruleeval.Window {
		if slot := s.polls[parts[1]+":"+parts[2]]; slot != nil && slot.durable.Init.PID == target.InitPID && slot.durable.Init.StartTicks != 0 {
			incident.Action, incident.Phase, incident.Init = s.Config.Interdict.Action, "pending", slot.durable.Init
		}
	}
	if err := s.saveIncidentLocked(incident); err != nil {
		return err
	}
	if incident.Phase == "pending" {
		s.wakeActions(target.Key.StoreID)
	}
	return nil
}

func (s *Service) refreshRuleCoverage(ctx context.Context) {
	s.refreshHostNamespaceReference(time.Now())
	statuses := s.sourceStatuses()
	type entry struct {
		target ruleeval.Target
		scan   bool
	}
	s.mu.Lock()
	hostReferenceReady := ruleeval.HostReferenceReady(s.hostNamespaces, s.hostReferenceAt, s.hostReferenceUntil, time.Now())
	var targets []entry
	for key, target := range s.targets {
		if target.Phase == "finalized" {
			continue
		}
		p := s.pollStatusLocked(target, time.Now())
		targets = append(targets, entry{ruleTarget(target, s.policies[key]), p != nil && p.Scan.Complete && p.Scan.IdentityVerified})
	}
	s.mu.Unlock()
	for _, e := range targets {
		ready := e.target.Monitoring && s.identities.Ready(e.target.Ref)
		eventReady := false
		for _, row := range source.CoverageFor(statuses, source.Target{Ref: e.target.Ref, StoreID: e.target.StoreID, AttributionReady: ready}) {
			if row.Objective == source.EventTime {
				eventReady = row.Met(source.Event)
			}
		}
		s.publishEvaluation(ctx, s.rules.Coverage(e.target, eventReady, ready, e.scan, hostReferenceReady))
	}
}

// Reference reads are bounded by the fixed proc namespace list. Replacement
// publishes a new immutable map; consumers can safely retain the old proof.
func (s *Service) refreshHostNamespaceReference(now time.Time) {
	namespaces, err := s.readHostNamespaces(1)
	ids := hostproc.NamespaceIDs(namespaces)
	if err != nil {
		ids = nil
	}
	s.mu.Lock()
	s.hostNamespaces = maps.Clone(ids)
	s.hostReferenceAt = now
	s.hostReferenceUntil = now.Add(ruleeval.HostNamespaceReferenceFreshFor)
	s.mu.Unlock()
}
