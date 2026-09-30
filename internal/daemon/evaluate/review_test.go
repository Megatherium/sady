package evaluate

import (
	"testing"
	"time"
)

func TestCoverageGapTransitionsAndLiveStatus(t *testing.T) {
	r, now, in := fixture()
	for i := 0; i < 60; i++ {
		out := r.Coverage(in.Target, false, true, true, true)
		want := 0
		if i == 0 {
			want = 1
		}
		if len(out.Findings) != want || len(out.Candidates) != 0 {
			t.Fatalf("steady gap tick %d: %+v", i, out)
		}
		status := r.Status(in.Target.Ref)
		if status.Findings != 1 || len(status.ActiveGaps) != 1 || status.ActiveGaps[0].RuleID != "coverage.source" || !status.ActiveGaps[0].LastObserved.Equal(*now) {
			t.Fatalf("live status: %+v", status)
		}
		*now = now.Add(5 * time.Second)
	}
	r.Coverage(in.Target, true, true, true, true)
	if len(r.Status(in.Target.Ref).ActiveGaps) != 0 {
		t.Fatal("verified recovery did not clear live gap")
	}
	checkRule(t, r.Coverage(in.Target, false, true, true, true), "coverage.source", 0)
	status := r.Status(in.Target.Ref)
	if status.Findings != 2 || !status.ActiveGaps[0].Since.Equal(*now) {
		t.Fatal("relapse did not start a new transition")
	}
	status.ActiveGaps[0].Detail = "changed"
	if r.Status(in.Target.Ref).ActiveGaps[0].Detail == "changed" {
		t.Fatal("caller mutated live gap state")
	}
}

func TestHostReferenceCompletenessExpiryAndRecovery(t *testing.T) {
	for _, change := range []string{"partial", "stale", "future", "missing_timestamp"} {
		t.Run(change, func(t *testing.T) {
			r, now, in := fixture()
			in.Observation.Kind, in.Observation.Result = "process.namespace", "observed"
			in.Task = &TaskProof{PID: 42, StartTicks: 100, Namespaces: map[string]uint64{"mnt": 1}, At: *now, ValidUntil: now.Add(time.Second)}
			switch change {
			case "partial":
				delete(in.HostNamespaces, "net")
			case "stale":
				in.HostNamespacesAt = now.Add(-HostNamespaceReferenceFreshFor)
				in.HostNamespacesValidUntil = *now
			case "future":
				in.HostNamespacesAt = now.Add(time.Second)
			case "missing_timestamp":
				in.HostNamespacesAt = time.Time{}
			}
			checkRule(t, r.Event(in), "coverage.host_namespace_reference", 0)
			in = next(in, 2, *now)
			if out := r.Event(in); len(out.Findings) != 0 {
				t.Fatal("steady reference gap logged twice")
			}
			in = next(in, 3, *now)
			in.HostNamespaces["net"] = 7
			in.HostNamespacesAt, in.HostNamespacesValidUntil = *now, now.Add(HostNamespaceReferenceFreshFor)
			checkRule(t, r.Event(in), "boundary.host_namespace", 1)
			if len(r.Status(in.Target.Ref).ActiveGaps) != 0 {
				t.Fatal("fresh complete proof did not clear reference gap")
			}
		})
	}
}

func TestUserNamespaceEqualityIsExcluded(t *testing.T) {
	r, now, in := fixture()
	in.Observation.Kind, in.Observation.Result = "process.namespace", "observed"
	in.HostNamespaces["user"] = 9
	in.Task = &TaskProof{PID: 42, StartTicks: 100, Namespaces: map[string]uint64{"mnt": 2, "pid": 13, "ipc": 14, "uts": 15, "cgroup": 16, "net": 17, "user": 9}, At: *now, ValidUntil: now.Add(time.Second)}
	if out := r.Event(in); len(out.Findings)+len(out.Candidates) != 0 {
		t.Fatalf("legal userns equality invented a boundary breach: %+v", out)
	}
	// Even a caller-supplied legacy/synthetic snapshot finding cannot nominate
	// the explicitly excluded namespace.
	snap := snapshot(in, *now, "boundary.namespace_leak")
	snap.Report.Findings[0].Resource = "42:100/user"
	snap.Report.Findings[0].Evidence["container"], snap.Report.Findings[0].Evidence["host_init"] = "user:[9]", "user:[9]"
	if out := r.Snapshot(snap); len(out.Candidates) != 0 {
		t.Fatal("snapshot bypassed documented exclusion")
	}
}
