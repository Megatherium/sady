package service

import (
	"context"
	"os"
	"testing"
	"time"

	ruleeval "github.com/sloth/sady/internal/daemon/evaluate"
	"github.com/sloth/sady/internal/daemon/identity"
	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/finding"
	"github.com/sloth/sady/internal/hostproc"
	"github.com/sloth/sady/internal/spec"
)

func namespaceReport(at time.Time) finding.Report {
	return finding.Report{Time: at, Scan: &finding.Scan{Complete: true, IdentityVerified: true, Scope: "cgroup_and_live_descendants"}, Findings: []finding.Finding{{Check: "boundary.namespace_leak", Resource: "42:100/mnt", Severity: finding.Critical, Evidence: map[string]string{"host_pid": "42", "start_ticks": "100", "membership": "cgroup", "container": "mnt:[1]", "host_init": "mnt:[1]"}}}}
}
func TestCandidateJournalReplayResetAndNoAction(t *testing.T) {
	policy := spec.Default()
	s, inv, reopen := persistentFixture(t)
	target, _ := bindForPolling(t, s, inv)
	now := time.Now()
	s.reduceSnapshot(t.Context(), target, &policy, namespaceReport(now))
	status := s.status("mine", uint32(os.Getuid()))
	if len(status.Incidents) != 1 || status.Incidents[0].Phase != "candidate" || status.Incidents[0].Action != "log" || status.Incidents[0].Candidate != nil {
		t.Fatalf("candidate status: %+v", status.Incidents)
	}
	id := status.Incidents[0].ID
	status.Incidents[0].EvidenceIDs[0] = "changed"
	if s.incidents[id].EvidenceIDs[0] == "changed" {
		t.Fatal("status mutated durable evidence")
	}
	if err := s.RecordActionResult(id, "frozen", true); err == nil {
		t.Fatal("candidate accepted an action result without an intent")
	}
	if err := s.RecordIncidentIntent(target.Key, id, "freeze"); err == nil {
		t.Fatal("candidate silently became an action intent")
	}
	// Many verified samples update findings but latch only one durable candidate.
	for i := 1; i <= 10; i++ {
		s.reduceSnapshot(t.Context(), target, &policy, namespaceReport(now.Add(-time.Duration(i)*time.Millisecond)))
	}
	if len(s.incidents) != 1 {
		t.Fatal("candidate burst bypassed rule latch")
	}
	s.compactAtBytes = 1
	if err := s.CompactIfNeeded(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen()
	incident := s.incidents[id]
	if incident.Phase != "candidate" || incident.RuleID != "boundary.host_namespace" || incident.Candidate == nil || incident.Candidate.Evidence[0].Snapshot == nil || incident.Candidate.Evidence[0].Scan == nil {
		t.Fatalf("replay lost full candidate evidence: %+v", incident)
	}
	if len(s.candidateLatches) != 1 {
		t.Fatal("restart rearmed active candidate")
	}
	if _, _, err := s.resetIncidents(target.Key.String()); err != nil {
		t.Fatal(err)
	}
	if err := s.recordCandidate(*incident.Candidate); err != nil {
		t.Fatal(err)
	}
	if s.incidents[id].Phase != "reset" || len(s.candidateLatches) != 0 {
		t.Fatal("old evidence rearmed reset incident")
	}
	s.reduceSnapshot(t.Context(), target, &policy, namespaceReport(time.Now()))
	if len(s.incidents) != 2 || len(s.candidateLatches) != 1 {
		t.Fatal("fresh evidence did not create a new candidate after reset")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen()
	defer s.Close()
	if len(s.incidents) != 2 || s.incidents[id].Phase != "reset" || len(s.candidateLatches) != 1 {
		t.Fatal("reset/new candidate state lost on replay")
	}
}
func TestCandidatePersistFailureAndIncarnationGuard(t *testing.T) {
	policy := spec.Default()
	s, inv, _ := persistentFixture(t)
	target, _ := bindForPolling(t, s, inv)
	out := s.rules.Snapshot(ruleeval.SnapshotInput{Target: ruleTarget(target, &policy), Report: namespaceReport(time.Now())})
	if len(out.Candidates) != 1 {
		t.Fatal("missing test candidate")
	}
	candidate := out.Candidates[0]
	wrong := candidate
	wrong.TargetRef += "changed"
	if err := s.recordCandidate(wrong); err == nil {
		t.Fatal("stale incarnation accepted")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.recordCandidate(candidate); err == nil {
		t.Fatal("closed journal accepted candidate")
	}
	if len(s.incidents)+len(s.candidateLatches) != 0 {
		t.Fatal("failed persistence published a candidate")
	}
}
func TestObservedNamespaceUsesIndependentFacts(t *testing.T) {
	s, inv, adapters := sourceFixture(t, source.Capability{Objective: source.Namespaces, Mode: source.Event, NeedsAttribution: true})
	target, _ := bindForPolling(t, s, inv)
	reader := identityFixtureReader{pid: target.InitPID, ticks: 1000, cg: "0::" + target.CgroupPath}
	s.identities = identity.New(s.bootID, reader, nil)
	s.identities.SetRunning(true)
	s.hostNamespaces = map[string]uint64{"mnt": 1000, "pid": 1001, "net": 1002, "uts": 1004, "ipc": 1005, "cgroup": 1006}
	now := time.Now()
	s.identities.Reconcile(t.Context(), identity.Snapshot{StartedAt: now, CapturedAt: now, ValidUntil: now.Add(3 * time.Second), Complete: true, Processes: []hostproc.Process{{Identity: hostproc.Identity{PID: 1, StartTicks: 1}, Cgroup: "0::/"}, {Identity: hostproc.Identity{PID: target.InitPID, StartTicks: 1000}, Cgroup: reader.cg}}}, []identity.Root{{Ref: target.Key.String(), StoreID: "mine", BootID: s.bootID, Init: hostproc.Identity{PID: target.InitPID, StartTicks: 1000}, CgroupPath: target.CgroupPath}})
	state := s.sources.StatusFor(adapters[0].Name())
	obs := source.Observation{ID: "namespace-event", Source: state.Name, SourceRunID: state.RunID, Session: state.Session, Sequence: 1, PID: target.InitPID, PIDStartTicks: 1000, Kind: "process.namespace", Result: "observed", SeenAt: time.Now()}
	at := s.identities.Handle(t.Context(), obs)
	if at.Confidence != "matched" {
		t.Fatalf("identity fixture not ready: %+v", at)
	}
	s.reduceObservation(t.Context(), obs, at)
	if len(s.incidents) != 1 {
		t.Fatalf("independently measured host namespace did not nominate: %+v", s.rules.Status(target.Key.String()))
	}
	for _, incident := range s.incidents {
		if incident.Candidate.Evidence[0].Task.Namespaces["mnt"] != 1000 {
			t.Fatal("measured proof missing")
		}
	}
	// Coverage evaluation runs with no observation traffic and never acts.
	s.refreshRuleCoverage(context.Background())
	if s.rules.Status(target.Key.String()).Gaps == 0 {
		t.Fatal("missing idle scan/source coverage gaps")
	}
}
