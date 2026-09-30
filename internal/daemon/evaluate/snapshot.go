package evaluate

import (
	"strconv"
	"time"

	"github.com/sloth/sady/internal/finding"
)

func (r *Reducer) Snapshot(in SnapshotInput) Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.prune(now)
	s := r.state(in.Target.Ref, now)
	if s == nil {
		return r.capacity(now)
	}
	rep := in.Report
	verified := in.Target.Monitoring && rep.Scan != nil && rep.Scan.Complete && rep.Scan.IdentityVerified && rep.Scan.Scope == "cgroup_and_live_descendants" && !rep.Time.IsZero() && !rep.Time.After(now) && now.Sub(rep.Time) <= Window
	var out Result
	if !verified {
		r.clearEvents(s, "")
		out = r.gap(s, in.Target.Ref, "coverage.scan", "snapshot is incomplete, unverified, stale or absent; findings are not a clean pass", nil, now)
	} else {
		delete(s.gaps, "coverage.scan")
	}
	findings := rep.BySeverity(finding.Medium)
	for i, original := range findings {
		if i >= 64 {
			s.status.Dropped += uint64(len(findings) - i)
			v := r.gap(s, in.Target.Ref, "coverage.evidence", "snapshot reduction finding limit reached", nil, now)
			out.Findings = append(out.Findings, v.Findings...)
			break
		}
		if original.Severity < finding.Medium {
			continue
		}
		f := original
		id := "snapshot-" + stableID(in.Target.Ref, rep.Time.Format(time.RFC3339Nano), f.Key())
		e := Evidence{ID: id, EventAt: rep.Time, Snapshot: &f, Scan: rep.Scan}
		pid, _ := strconv.Atoi(f.Evidence["host_pid"])
		ticks, _ := strconv.ParseUint(f.Evidence["start_ticks"], 10, 64)
		rule := f.Check
		ns := SnapshotNamespace(f.Resource)
		criticalNamespace := ns == "mnt" || ns == "pid" || ns == "ipc" || ns == "uts" || ns == "cgroup"
		// user is deliberately excluded; inode equality alone is legal for
		// rootful defaults. See docs/daemon.md, "Host user-namespace decision".
		strong := verified && criticalNamespace && rule == "boundary.namespace_leak" && f.Severity == finding.Critical && f.Evidence["membership"] == "cgroup" && pid > 0 && ticks > 0 && f.Evidence["container"] != "" && f.Evidence["container"] == f.Evidence["host_init"] && !in.Target.AllowedNamespaces[ns]
		if strong {
			rule = "boundary.host_namespace"
		}
		evidence := r.contributors(s, e, pid, ticks, "snapshot", now, "snapshot.boundary.mount_drift")
		retainedRule := "snapshot." + f.Check
		if !verified {
			retainedRule = "snapshot.unverified"
		}
		if !r.retain(s, e, retainedRule, "snapshot", pid, ticks, now) {
			v := r.gap(s, in.Target.Ref, "coverage.evidence", "snapshot evidence window reached its count or byte limit", []Evidence{{ID: id, EventAt: rep.Time}}, now)
			out.Findings = append(out.Findings, v.Findings...)
			continue
		}
		confidence := "unknown"
		if verified {
			confidence = "matched"
		}
		v := r.makeFinding(s, in.Target.Ref, rule, f.Severity, f.Title, f.Detail, confidence, evidence, now)
		out.Findings = append(out.Findings, v)
		if strong {
			out.Candidates = append(out.Candidates, nominate(v, now))
		}
	}
	return out
}
