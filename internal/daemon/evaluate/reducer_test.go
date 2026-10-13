package evaluate

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/identity"
	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/finding"
)

func fixture() (*Reducer, *time.Time, EventInput) {
	now := time.Unix(1000, 0)
	r := New(func() time.Time { return now })
	in := EventInput{
		Target:           Target{Ref: "boot/store/container/launch/time", StoreID: "store", Monitoring: true, IdentityReady: true},
		Attribution:      identity.Attribution{Confidence: "matched", TargetRef: "boot/store/container/launch/time"},
		Observation:      source.Observation{ID: "one", Source: "sensor", SourceRunID: "run", Session: 1, Sequence: 1, SeenAt: now, SourceTime: now, PID: 42, PIDStartTicks: 100, Kind: "operation", Result: "attempted", Payload: map[string]string{"syscall": "mount", "host_namespace": "true"}},
		Source:           source.Status{Name: "sensor", RunID: "run", Session: 1, Available: true, Active: true, Healthy: true, Scope: source.Scope{Host: true}},
		HostNamespaces:   map[string]uint64{"mnt": 1, "pid": 3, "ipc": 4, "uts": 5, "cgroup": 6, "net": 7},
		HostNamespacesAt: now, HostNamespacesValidUntil: now.Add(HostNamespaceReferenceFreshFor),
	}
	for _, objective := range []string{source.EventTime, source.Namespaces, source.Denials, source.Canary} {
		in.Source.Capabilities = append(in.Source.Capabilities, source.Capability{Objective: objective, Mode: source.Event, NeedsAttribution: true})
	}
	return r, &now, in
}
func next(in EventInput, n int, at time.Time) EventInput {
	in.Observation.ID = fmt.Sprint(n)
	in.Observation.Sequence = uint64(n)
	in.Observation.SeenAt = at
	in.Observation.SourceTime = at
	return in
}
func checkRule(t *testing.T, out Result, rule string, candidates int) {
	t.Helper()
	if len(out.Findings) != 1 || out.Findings[0].Finding.Check != rule || len(out.Candidates) != candidates {
		t.Fatalf("want %s/%d, got %+v", rule, candidates, out)
	}
}
func TestOperationsDoNotProveEscape(t *testing.T) {
	for _, op := range []string{"mount", "unshare", "setns"} {
		for _, result := range []string{"attempted", "denied", "succeeded"} {
			t.Run(op+"/"+result, func(t *testing.T) {
				r, now, in := fixture()
				in.Observation.Payload["syscall"], in.Observation.Result = op, result
				// A successful setns is still not proof of its destination.
				in.Task = &TaskProof{PID: 42, StartTicks: 100, Namespaces: map[string]uint64{"mnt": 2}, At: *now, ValidUntil: now.Add(time.Second)}
				rule := "event.operation"
				if result == "denied" {
					rule = "event.denial"
					if op == "setns" {
						rule = "event.denied_setns"
					}
				}
				out := r.Event(in)
				checkRule(t, out, rule, 0)
				if !strings.Contains(out.Findings[0].Finding.Detail, "result="+result) {
					t.Fatal("lost result semantics")
				}
			})
		}
	}
}
func TestNamespaceProofAndCoverageGates(t *testing.T) {
	for _, change := range []string{"confirmed", "allowed", "stale", "wrong_pid", "future", "raw_only", "unhealthy", "identity_lost", "wrong_session", "wrong_scope", "no_capability", "unknown"} {
		t.Run(change, func(t *testing.T) {
			r, now, in := fixture()
			in.Observation.Kind, in.Observation.Result = "process.namespace", "observed"
			in.Task = &TaskProof{PID: 42, StartTicks: 100, Namespaces: map[string]uint64{"mnt": 1}, At: *now, ValidUntil: now.Add(time.Second)}
			rule, count := "boundary.host_namespace", 1
			switch change {
			case "allowed":
				in.Target.AllowedNamespaces = map[string]bool{"mnt": true}
				count = 0
				rule = ""
			case "stale":
				in.Task.ValidUntil = *now
				rule, count = "coverage.namespace", 0
			case "wrong_pid":
				in.Task.PID++
				rule, count = "coverage.namespace", 0
			case "future":
				in.Task.At = now.Add(time.Second)
				rule, count = "coverage.namespace", 0
			case "raw_only":
				in.Task = nil
				rule, count = "coverage.namespace", 0
			case "unhealthy":
				in.Source.Healthy = false
				rule, count = "coverage.source", 0
			case "identity_lost":
				in.Target.IdentityReady = false
				rule, count = "coverage.source", 0
			case "wrong_session":
				in.Source.Session++
				rule, count = "coverage.source", 0
			case "wrong_scope":
				in.Source.Scope = source.Scope{Stores: []string{"other"}}
				rule, count = "coverage.source", 0
			case "no_capability":
				in.Source.Capabilities = nil
				rule, count = "coverage.source", 0
			case "unknown":
				in.Attribution.Confidence = "unknown"
				rule, count = "coverage.identity", 0
			}
			out := r.Event(in)
			if rule == "" {
				if len(out.Findings)+len(out.Candidates) != 0 {
					t.Fatalf("allowed namespace: %+v", out)
				}
				return
			}
			checkRule(t, out, rule, count)
			if count > 0 && (out.Candidates[0].Evidence[0].Task == nil || out.Candidates[0].Evidence[0].Source == nil) {
				t.Fatal("candidate lost independent proof or source generation")
			}
		})
	}
}
func TestCanaryAndResolvedHostObjects(t *testing.T) {
	for _, change := range []string{"confirmed", "denied", "attempted", "missing", "wrong_inode", "wrong_target", "wrong_source", "visible", "stale", "no_event_time", "no_timestamp", "proof_after_event"} {
		t.Run(change, func(t *testing.T) {
			r, now, in := fixture()
			in.Observation.Kind, in.Observation.Result, in.Observation.ObjectDevice, in.Observation.ObjectInode = "canary.access", "succeeded", 10, 20
			in.Object = &ObjectProof{Device: 10, Inode: 20, Source: "sensor", TargetRef: in.Target.Ref, Kind: "canary", AbsentFromTarget: true, At: *now, ValidUntil: now.Add(time.Second)}
			switch change {
			case "denied", "attempted":
				in.Observation.Result = change
			case "missing":
				in.Object = nil
			case "wrong_inode":
				in.Object.Inode++
			case "wrong_target":
				in.Object.TargetRef = "other"
			case "wrong_source":
				in.Object.Source = "other"
			case "visible":
				in.Object.AbsentFromTarget = false
			case "stale":
				in.Object.ValidUntil = *now
			case "no_event_time":
				in.Source.Capabilities = []source.Capability{{Objective: source.Canary, Mode: source.Event, NeedsAttribution: true}}
			case "no_timestamp":
				in.Observation.SourceTime = time.Time{}
			case "proof_after_event":
				in.Observation.SourceTime = now.Add(-time.Millisecond)
			}
			rule, count := "canary.unverified", 0
			if change == "confirmed" {
				rule, count = "canary.access", 1
			}
			checkRule(t, r.Event(in), rule, count)
		})
	}
	r, now, in := fixture()
	in.Observation.Result, in.Observation.ObjectDevice, in.Observation.ObjectInode = "succeeded", 10, 20
	in.Observation.Payload["syscall"] = "write"
	in.Object = &ObjectProof{Device: 10, Inode: 20, Source: "sensor", TargetRef: in.Target.Ref, Kind: "host_kernel", At: *now, ValidUntil: now.Add(time.Second)}
	checkRule(t, r.Event(in), "boundary.host_object", 0)
	in = next(in, 2, *now)
	in.Observation.Payload["syscall"] = "openat"
	if out := r.Event(in); len(out.Candidates)+len(out.Findings) != 0 {
		t.Fatalf("opening an object is not writing it: %+v", out)
	}
}
func TestOrderedDenialsDedupAndGap(t *testing.T) {
	for _, change := range []string{"burst", "reuse", "session", "loss", "scan_gap", "time_gap", "reverse"} {
		t.Run(change, func(t *testing.T) {
			r, now, in := fixture()
			in.Observation.Result = "denied"
			for i := 1; i <= 4; i++ {
				*now = now.Add(time.Millisecond)
				in = next(in, i, *now)
				if change == "reverse" {
					in.Observation.SourceTime = now.Add(-time.Duration(i) * time.Second)
				}
				if i == 4 {
					switch change {
					case "reuse":
						in.Observation.PIDStartTicks++
					case "session":
						in.Source.Session++
						in.Observation.Session++
					case "loss":
						r.Event(EventInput{Observation: source.Observation{Kind: "source.loss", Source: "sensor"}})
					case "scan_gap":
						r.Coverage(in.Target, true, true, false, true)
					case "time_gap":
						*now = now.Add(SequenceWindow + time.Second)
						in = next(in, i, *now)
					}
				}
				out := r.Event(in)
				if i == 4 {
					rule := "event.denial"
					if change == "burst" {
						rule = "event.denial_burst"
					}
					checkRule(t, out, rule, 0)
				}
				if duplicate := r.Event(in); len(duplicate.Findings)+len(duplicate.Candidates) != 0 {
					t.Fatal("duplicate contributed")
				}
			}
			if r.Status(in.Target.Ref).Duplicates != 4 {
				t.Fatal("duplicates not counted")
			}
		})
	}
}

func snapshot(in EventInput, now time.Time, check string) SnapshotInput {
	return SnapshotInput{Target: in.Target, Report: finding.Report{Time: now, Scan: &finding.Scan{Complete: true, IdentityVerified: true, Scope: "cgroup_and_live_descendants"}, Findings: []finding.Finding{{Check: check, Resource: "42:100/mnt", Severity: finding.Critical, Evidence: map[string]string{"host_pid": "42", "start_ticks": "100", "membership": "cgroup", "container": "mnt:[1]", "host_init": "mnt:[1]"}}}}}
}
func TestSnapshotEventJoinAndSnapshotGates(t *testing.T) {
	r, now, in := fixture()
	r.Snapshot(snapshot(in, *now, "boundary.mount_drift"))
	*now = now.Add(time.Millisecond)
	in = next(in, 2, *now)
	in.Observation.Kind = "process.namespace"
	in.Task = &TaskProof{PID: 42, StartTicks: 100, Namespaces: map[string]uint64{"mnt": 1}, At: *now, ValidUntil: now.Add(time.Second)}
	out := r.Event(in)
	checkRule(t, out, "boundary.host_namespace", 1)
	if len(out.Candidates[0].EvidenceIDs) != 2 || out.Candidates[0].Evidence[0].Snapshot == nil {
		t.Fatal("snapshot/event evidence not joined")
	}
	for _, change := range []string{"confirmed", "incomplete", "lineage", "stale", "allowed", "no_ticks"} {
		t.Run(change, func(t *testing.T) {
			r, now, in := fixture()
			snap := snapshot(in, *now, "boundary.namespace_leak")
			switch change {
			case "incomplete":
				snap.Report.Scan.Complete = false
			case "lineage":
				snap.Report.Findings[0].Evidence["membership"] = "lineage"
			case "stale":
				snap.Report.Time = now.Add(-Window - time.Second)
			case "allowed":
				snap.Target.AllowedNamespaces = map[string]bool{"mnt": true}
			case "no_ticks":
				delete(snap.Report.Findings[0].Evidence, "start_ticks")
			}
			out := r.Snapshot(snap)
			want := 0
			if change == "confirmed" {
				want = 1
			}
			if len(out.Candidates) != want {
				t.Fatalf("snapshot gate: %+v", out)
			}
		})
	}
}
func TestBoundsExpiryAndOwnership(t *testing.T) {
	r, now, in := fixture()
	for i := 1; i <= MaxRecords+1; i++ {
		r.Event(next(in, i, *now))
	}
	s := r.Status(in.Target.Ref)
	if s.Retained != MaxRecords || s.Dropped != 1 || s.Gaps != 1 {
		t.Fatalf("count bounds: %+v", s)
	}
	*now = now.Add(Window + time.Second)
	if r.Status(in.Target.Ref).Retained != 0 {
		t.Fatal("window did not expire")
	}
	in = next(in, 1000, *now)
	in.Observation.Payload["large"] = strings.Repeat("x", MaxRecordBytes)
	checkRule(t, r.Event(in), "coverage.evidence", 0)
	r, now, in = fixture()
	first := r.Event(in)
	in.Observation.Payload["syscall"] = "changed"
	first.Findings[0].EvidenceIDs[0] = "changed"
	if r.Status(in.Target.Ref).Recent[0].EvidenceIDs[0] == "changed" {
		t.Fatal("status aliases returned output")
	}
	if first.Findings[0].Evidence[0].Observation.Payload["syscall"] != "mount" {
		t.Fatal("output aliases input")
	}
	for i := 0; i < MaxTargets; i++ {
		target := in.Target
		target.Ref = fmt.Sprint(i)
		r.Coverage(target, true, true, true, true)
	}
	if r.Status("").Gaps == 0 {
		t.Fatal("target capacity silently discarded")
	}
}

func TestNativeDedupAndIngressIdentity(t *testing.T) {
	r, now, in := fixture()
	in.Observation.SourceEventID = "native"
	r.Event(in)
	in = next(in, 2, *now)
	if out := r.Event(in); len(out.Findings) != 0 {
		t.Fatal("native source record duplicated under new ingress ID")
	}
	in.Observation.SourceEventID = ""
	if out := r.Event(in); len(out.Findings) != 1 {
		t.Fatal("distinct ingress record was conflated")
	}
	// Another mechanism can use the same native ID independently.
	in = next(in, 3, *now)
	in.Observation.Source, in.Source.Name, in.Observation.SourceEventID = "other", "other", "native"
	if out := r.Event(in); len(out.Findings) != 1 {
		t.Fatal("native IDs conflated across mechanisms")
	}
}

func TestUnverifiedSnapshotCannotJoinConfirmedEntry(t *testing.T) {
	r, now, in := fixture()
	snap := snapshot(in, *now, "boundary.mount_drift")
	snap.Report.Scan.Complete = false
	r.Snapshot(snap)
	*now = now.Add(time.Millisecond)
	in = next(in, 2, *now)
	in.Observation.Kind = "process.namespace"
	in.Task = &TaskProof{PID: 42, StartTicks: 100, Namespaces: map[string]uint64{"mnt": 1}, At: *now, ValidUntil: now.Add(time.Second)}
	out := r.Event(in)
	checkRule(t, out, "boundary.host_namespace", 1)
	if len(out.Candidates[0].Evidence) != 1 {
		t.Fatal("unverified snapshot contributed to incident")
	}
}

func TestRoutineLifecycleIsNotACoverageFailure(t *testing.T) {
	r, now, in := fixture()
	in.Source.Capabilities = []source.Capability{{Objective: source.EventTime, Mode: source.Event, NeedsAttribution: true}}
	in.Observation.Kind, in.Observation.Result = "process.fork", "observed"
	for i := 1; i <= 1000; i++ {
		if out := r.Event(next(in, i, *now)); len(out.Findings)+len(out.Candidates) != 0 {
			t.Fatal("routine lifecycle invented a failure")
		}
	}
	if len(r.targets) != 1 || len(r.seen) != 0 {
		t.Fatal("irrelevant lifecycle consumed bounded rule history")
	}
	in.Source.Healthy = false
	checkRule(t, r.Event(in), "coverage.source", 0)
	// Capacity exhaustion must also surface on the event entry point.
	r, now, in = fixture()
	for i := 0; i < MaxTargets; i++ {
		target := in.Target
		target.Ref = fmt.Sprint(i)
		r.Coverage(target, true, true, true, true)
	}
	checkRule(t, r.Event(in), "coverage.capacity", 0)
}
