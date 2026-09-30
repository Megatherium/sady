package verify

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/finding"
	"github.com/sloth/sady/internal/hostproc"
	"github.com/sloth/sady/internal/spec"
)

const ScanTimeout = 3 * time.Second
const PostStartTrust = "post_start_observation"

// Baseline is owned by exactly one target incarnation. It certifies no
// pre-exec safety. Copies exposed to callers never share mutable mount data.
type Baseline struct {
	CapturedAt time.Time                      `json:"captured_at"`
	Trust      string                         `json:"trust"`
	Mounts     map[string]hostproc.MountEntry `json:"mounts"`
	UIDMap     string                         `json:"uid_map"`
}
type RecordState struct {
	ContainerID string            `json:"container_id"`
	StartedAt   time.Time         `json:"started_at"`
	Init        hostproc.Identity `json:"init"`
	Baseline    *Baseline         `json:"baseline,omitempty"`
}

// Record serializes observations for one immutable target. A daemon registry
// or one monitor run owns it; the reusable Verifier owns no target state.
type Record struct {
	mu          sync.Mutex
	state       RecordState
	lastSuccess time.Time
}

func NewRecord() *Record                      { return &Record{} }
func RestoreRecord(state RecordState) *Record { return &Record{state: cloneRecordState(state)} }
func (r *Record) State() RecordState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return cloneRecordState(r.state)
}
func cloneRecordState(s RecordState) RecordState {
	if s.Baseline != nil {
		b := *s.Baseline
		b.Mounts = make(map[string]hostproc.MountEntry, len(s.Baseline.Mounts))
		for k, e := range s.Baseline.Mounts {
			e.Options = append([]string(nil), e.Options...)
			e.SuperOptions = append([]string(nil), e.SuperOptions...)
			b.Mounts[k] = e
		}
		s.Baseline = &b
	}
	return s
}
func taskCheck(name string) bool {
	switch name {
	case CheckHostNamespaceLeak.Name(), CheckHostCredentials.Name(), CheckMountDrift.Name(), CheckUIDMapping.Name():
		return true
	}
	return false
}

func (r *Record) Verify(ctx context.Context, v *Verifier, s spec.Spec, st engine.State, now time.Time) finding.Report {
	r.mu.Lock()
	defer r.mu.Unlock()
	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, ScanTimeout)
	defer cancel()
	in := Input{Spec: s, State: st, Now: now}
	rep := finding.Report{Subject: st.Name, Time: now}
	if rep.Subject == "" {
		rep.Subject = s.Name
	}
	stats := &finding.Scan{Scope: "inactive", LastSuccess: r.lastSuccess}
	rep.Scan = stats
	defer func() { stats.Duration = time.Since(started) }()
	for _, c := range v.checks {
		if !taskCheck(c.Name()) {
			rep.Findings = append(rep.Findings, c.Run(ctx, in)...)
		}
	}
	if !st.Running || st.PID <= 0 {
		for _, c := range v.checks {
			if taskCheck(c.Name()) {
				rep.Findings = append(rep.Findings, c.Run(ctx, in)...)
			}
		}
		return rep
	}
	if r.state.ContainerID == "" {
		r.state.ContainerID = st.ID
		r.state.StartedAt = st.StartedAt
	}
	var scan TaskScan
	if r.state.ContainerID != st.ID || !r.state.StartedAt.Equal(st.StartedAt) {
		scan = TaskScan{Scope: "unknown", Reason: "target incarnation differs from this polling record"}
	} else if scanner, ok := v.Prober.(TaskScanner); ok {
		scan = scanner.Scan(ctx, st)
	} else if v.Prober != nil && ctx.Err() == nil {
		// Init-only replay/custom probers have no PID/start-time evidence and can
		// never claim all-task coverage.
		h := v.Prober.Observe(st.PID)
		scan = TaskScan{Scope: "init_only", Init: hostproc.Identity{PID: st.PID}, Tasks: []Task{{hostproc.Identity{PID: st.PID}, h}}, TaskCount: 1}
		if !h.Available || h.Reason != "" {
			scan.Unreadable = append(scan.Unreadable, TaskFailure{scan.Init, h.Reason})
		}
	} else {
		scan = TaskScan{Scope: "unknown", Reason: "no host task scanner"}
	}
	if scan.Init.PID > 0 && r.state.Init.PID > 0 && (r.state.Init.PID != scan.Init.PID || (r.state.Init.StartTicks != 0 && !r.state.Init.Same(scan.Init))) {
		scan.Tasks = nil
		scan.Reason = "init PID/start-time no longer matches captured target; possible PID reuse"
	}
	stats.TaskCount = scan.TaskCount
	stats.UnreadableTasks = len(scan.Unreadable)
	stats.CensusUnreadable = scan.CensusUnreadable
	stats.CensusStale = scan.CensusStale
	if c := scan.Census; c != nil {
		stats.CensusStartedAt = c.StartedAt
		stats.CensusCapturedAt = c.CapturedAt
		stats.CensusValidUntil = c.ValidUntil
		stats.CensusTimedOut = c.TimedOut
		stats.CensusReason = c.Reason
	}
	stats.Scope, stats.Reason = scan.Scope, scan.Reason
	stats.IdentityVerified = scan.Scope == "cgroup_and_live_descendants" && len(scan.Tasks) > 0 && scan.Init.StartTicks > 0
	stats.TimedOut = ctx.Err() == context.DeadlineExceeded || stats.CensusTimedOut
	if ctx.Err() != nil {
		stats.Reason = ctx.Err().Error()
	}
	if r.state.Init.PID == 0 && len(scan.Tasks) > 0 {
		r.state.Init = scan.Init
	}
	initCgroup := ""
	for _, task := range scan.Tasks {
		if task.Identity.PID == scan.Init.PID && r.state.Baseline == nil && len(task.Host.Mounts) > 0 && task.Host.Reason == "" {
			r.state.Baseline = &Baseline{CapturedAt: now, Trust: PostStartTrust, Mounts: hostproc.Targets(task.Host.Mounts), UIDMap: task.Host.UIDMap}
		}
		if task.Identity.PID == scan.Init.PID {
			initCgroup = task.Host.Cgroup
		}
	}
	if b := r.state.Baseline; b != nil {
		in.BaselineMounts = b.Mounts
		in.BaselineUIDMap = b.UIDMap
		stats.BaselineCapturedAt, stats.BaselineTrust = b.CapturedAt, b.Trust
	}
	var uidDrift *finding.Finding
	uidCount := 0
	uidSamples := []string{}
	for _, task := range scan.Tasks {
		ti := in
		ti.Host = task.Host
		ti.State.PID = task.Identity.PID
		for _, c := range v.checks {
			if taskCheck(c.Name()) {
				fs := c.Run(ctx, ti)
				for i := range fs {
					if c.Name() == CheckUIDMapping.Name() && fs[i].Severity == finding.High {
						uidCount++
						if len(uidSamples) < 8 {
							uidSamples = append(uidSamples, fmt.Sprintf("%d:%d", task.Identity.PID, task.Identity.StartTicks))
						}
						if uidDrift == nil {
							f := fs[i]
							uidDrift = &f
						}
						continue
					}
					if fs[i].Evidence == nil {
						fs[i].Evidence = map[string]string{}
					}
					fs[i].Evidence["host_pid"] = strconv.Itoa(task.Identity.PID)
					fs[i].Evidence["start_ticks"] = strconv.FormatUint(task.Identity.StartTicks, 10)
					fs[i].Evidence["membership"] = "lineage"
					if hostproc.InCgroup(task.Host.Cgroup, initCgroup) {
						fs[i].Evidence["membership"] = "cgroup"
					}
					fs[i].Resource = fmt.Sprintf("%d:%d/%s", task.Identity.PID, task.Identity.StartTicks, fs[i].Resource)
				}
				for _, f := range fs {
					if c.Name() != CheckUIDMapping.Name() || f.Severity != finding.High {
						rep.Findings = append(rep.Findings, f)
					}
				}
			}
		}
	}
	if uidDrift != nil {
		evidence := make(map[string]string, len(uidDrift.Evidence)+2)
		for key, value := range uidDrift.Evidence {
			evidence[key] = value
		}
		uidDrift.Evidence = evidence
		uidDrift.Resource = "uid_map"
		uidDrift.Title = fmt.Sprintf("%d attributable tasks have UID mappings differing from captured init mapping", uidCount)
		uidDrift.Evidence["task_count"] = strconv.Itoa(uidCount)
		uidDrift.Evidence["sample_tasks"] = strings.Join(uidSamples, ", ")
		rep.Findings = append(rep.Findings, *uidDrift)
	}
	for _, failure := range scan.Unreadable {
		rep.Findings = append(rep.Findings, finding.Finding{Time: now, Check: "runtime.task_scan", Category: finding.CategoryRuntime, Severity: finding.Info, Title: "cannot fully observe attributable task", Detail: failure.Reason, Resource: fmt.Sprintf("%d:%d", failure.Identity.PID, failure.Identity.StartTicks)})
	}
	stats.Complete = len(scan.Tasks) > 0 && len(scan.Unreadable) == 0 && scan.CensusUnreadable == 0 && stats.Reason == "" && ctx.Err() == nil
	if stats.Complete {
		r.lastSuccess = now
		stats.LastSuccess = now
	}
	if !stats.Complete {
		detail := stats.Reason
		if detail == "" {
			detail = "one or more task or census reads were incomplete"
		}
		rep.Findings = append(rep.Findings, finding.Finding{Time: now, Check: "runtime.task_scan", Category: finding.CategoryRuntime, Severity: finding.Info, Title: "task snapshot is incomplete", Detail: detail, Resource: "scan"})
	}
	if r.state.Baseline != nil {
		rep.Findings = append(rep.Findings, finding.Finding{Time: now, Check: "runtime.baseline", Category: finding.CategoryRuntime, Severity: finding.Info, Title: "mount and UID baseline is a post-start observation", Detail: "later drift is compared with this capture; containment before capture is unknown", Resource: "baseline", Evidence: map[string]string{"captured_at": r.state.Baseline.CapturedAt.Format(time.RFC3339Nano), "trust": r.state.Baseline.Trust}})
	}
	return rep
}
