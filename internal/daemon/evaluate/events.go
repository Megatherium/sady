package evaluate

import (
	"fmt"
	"strings"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/finding"
)

func sourceReady(in EventInput, objective string) bool {
	s, o := in.Source, in.Observation
	if !in.Target.IdentityReady || s.Name != o.Source || s.RunID != o.SourceRunID || s.Session != o.Session || !s.Available || !s.Active || !s.Healthy {
		return false
	}
	if !s.LastLoss.IsZero() && o.SeenAt.Before(s.LastLoss) {
		return false
	}
	if !s.Scope.Host {
		found := false
		for _, store := range s.Scope.Stores {
			found = found || store == in.Target.StoreID
		}
		if !found {
			return false
		}
	}
	for _, c := range s.Capabilities {
		if c.Mode == source.Event && c.Objective == objective && c.NeedsAttribution {
			return true
		}
	}
	return false
}
func sourceGeneration(s source.Status) string {
	return fmt.Sprintf("%s/%s/%d/%d", s.Name, s.RunID, s.Session, s.LossCount)
}
func IsLifecycle(kind string) bool {
	return kind == "process.fork" || kind == "process.exec" || kind == "process.exit"
}

// NeedsTaskProof keeps routine lifecycle throughput independent of namespace
// rule support. An adapter must measure and declare the namespace capability.
func NeedsTaskProof(obs source.Observation, s source.Status) bool {
	if obs.Kind == "process.namespace" || (obs.Kind == "operation" && obs.Payload["syscall"] == "setns" && obs.Result == "succeeded") {
		return true
	}
	if IsLifecycle(obs.Kind) && obs.Kind != "process.exit" {
		for _, c := range s.Capabilities {
			if c.Mode == source.Event && c.Objective == source.Namespaces {
				return true
			}
		}
	}
	return false
}
func namespaceMatch(in EventInput, now time.Time) string {
	p, o := in.Task, in.Observation
	if p == nil || p.PID != o.PID || p.StartTicks != o.PIDStartTicks || p.At.IsZero() || now.Before(p.At) || !now.Before(p.ValidUntil) {
		return ""
	}
	// user is deliberately excluded: rootful engine defaults may share the
	// initial user namespace, and policy does not require a private userns.
	// See docs/daemon.md, "Host user-namespace decision".
	for _, name := range comparedNamespaces {
		if !in.Target.AllowedNamespaces[name] && in.HostNamespaces[name] != 0 && p.Namespaces[name] == in.HostNamespaces[name] {
			return name
		}
	}
	return ""
}

var comparedNamespaces = []string{"mnt", "pid", "ipc", "uts", "cgroup", "net"}

// HostReferenceReady requires every compared namespace, even when some are
// policy-allowed. A partial read must not silently reduce the rule's scope.
func HostReferenceReady(namespaces map[string]uint64, at, until, now time.Time) bool {
	if at.IsZero() || now.Before(at) || !now.Before(until) || now.Sub(at) >= HostNamespaceReferenceFreshFor {
		return false
	}
	for _, name := range comparedNamespaces {
		if namespaces[name] == 0 {
			return false
		}
	}
	return true
}
func objectMatch(in EventInput, now time.Time) bool {
	p, o := in.Object, in.Observation
	return p != nil && p.TargetRef == in.Target.Ref && p.Source == o.Source && p.Device != 0 && p.Inode != 0 && p.Device == o.ObjectDevice && p.Inode == o.ObjectInode && !p.At.IsZero() && !now.Before(p.At) && now.Before(p.ValidUntil)
}
func nominate(f Finding, now time.Time) Candidate {
	return Candidate{ID: "candidate-" + f.ID, TargetRef: f.TargetRef, RuleID: f.Finding.Check, FindingID: f.ID, EvidenceIDs: append([]string(nil), f.EvidenceIDs...), Evidence: f.Evidence, At: now}
}

func (r *Reducer) Event(in EventInput) Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.prune(now)
	o := in.Observation
	if o.Kind == "network.egress" {
		return r.networkEvent(in, now)
	}
	// No speculative rules or retained history for ordinary fork telemetry.
	if IsLifecycle(o.Kind) && in.Target.Monitoring && in.Target.IdentityReady && in.Attribution.Confidence == "matched" && in.Attribution.TargetRef == in.Target.Ref && sourceReady(in, source.EventTime) && !NeedsTaskProof(o, in.Source) {
		return Result{}
	}
	ref := in.Target.Ref
	if in.Attribution.Confidence != "matched" || in.Attribution.TargetRef != ref || !in.Target.Monitoring {
		ref = ""
	}
	s := r.state(ref, now)
	if s == nil {
		return r.capacity(now)
	}
	at := o.SourceTime
	if at.IsZero() {
		at = o.SeenAt
	}
	e := Evidence{ID: o.ID, EventAt: at, Observation: &o, Source: &in.Source}
	if o.Kind == "source.loss" {
		for _, state := range r.targets {
			r.clearEvents(state, o.Source)
		}
		return r.gap(s, ref, "coverage.source", "source reports observation loss", []Evidence{e}, now)
	}
	if ref == "" {
		return r.gap(s, "", "coverage.identity", "observation identity is unknown or ambiguous; no target or escape is inferred", []Evidence{e}, now)
	}
	if duplicate, full := r.duplicate(s, o, now); duplicate {
		return Result{}
	} else if full {
		return r.gap(s, ref, "coverage.evidence", "source deduplication capacity reached", []Evidence{e}, now)
	}
	objective := source.EventTime
	if o.Kind == "denial" {
		objective = source.Denials
	}
	if o.Kind == "canary.access" {
		objective = source.Canary
	}
	if o.Kind == "process.namespace" {
		objective = source.Namespaces
	}
	if !sourceReady(in, objective) {
		r.clearEvents(s, o.Source)
		return r.gap(s, ref, "coverage.source", "the emitting source lacks current health, scope, session or required fields", []Evidence{e}, now)
	}
	delete(s.gaps, "coverage.source")
	delete(s.gaps, "coverage.identity")
	if o.ID == "" || o.PID <= 0 || o.PIDStartTicks == 0 || o.SeenAt.IsZero() || now.Before(o.SeenAt) || now.Sub(o.SeenAt) > Window || at.IsZero() || at.After(o.SeenAt.Add(time.Second)) || o.SeenAt.Sub(at) > Window {
		return r.gap(s, ref, "coverage.event_time", "missing process/provenance fields or event timestamp outside receive window", []Evidence{e}, now)
	}
	delete(s.gaps, "coverage.event_time")
	switch o.Result {
	case "attempted", "denied", "succeeded", "observed":
	default:
		return r.gap(s, ref, "coverage.event_fields", "operation result is missing or invalid", []Evidence{e}, now)
	}
	delete(s.gaps, "coverage.event_fields")
	rule, title, severity := "", "", finding.Medium
	strong := false
	if NeedsTaskProof(o, in.Source) {
		if !HostReferenceReady(in.HostNamespaces, in.HostNamespacesAt, in.HostNamespacesValidUntil, now) {
			return r.gap(s, ref, "coverage.host_namespace_reference", "host namespace reference is incomplete, stale or unavailable", []Evidence{e}, now)
		}
		delete(s.gaps, "coverage.host_namespace_reference")
		if in.Task == nil || in.Task.PID != o.PID || in.Task.StartTicks != o.PIDStartTicks || in.Task.At.IsZero() || now.Before(in.Task.At) || !now.Before(in.Task.ValidUntil) || len(in.Task.Namespaces) == 0 {
			return r.gap(s, ref, "coverage.namespace", "independent current task/host namespace evidence is unavailable", []Evidence{e}, now)
		}
		delete(s.gaps, "coverage.namespace")
		if ns := namespaceMatch(in, now); ns != "" {
			rule, title, severity = "boundary.host_namespace", "verified task is in unapproved host "+ns+" namespace", finding.Critical
			if ns == "net" {
				severity = finding.High
			}
			e.Task, e.HostNamespaces = in.Task, in.HostNamespaces
			e.HostNamespacesAt, e.HostNamespacesValidUntil = in.HostNamespacesAt, in.HostNamespacesValidUntil
			strong = severity == finding.Critical && sourceReady(in, source.Namespaces)
		}
	}
	if o.Kind == "canary.access" {
		if (o.Result == "succeeded" || o.Result == "observed") && objectMatch(in, now) && in.Object.Kind == "canary" && in.Object.AbsentFromTarget && sourceReady(in, source.EventTime) && !o.SourceTime.IsZero() && !o.SourceTime.Before(in.Object.At) && o.SourceTime.Before(in.Object.ValidUntil) {
			rule, title, severity, strong = "canary.access", "verified access to a host-only canary", finding.Critical, true
			e.Object = in.Object
		} else {
			rule, title, severity = "canary.unverified", "canary attempt lacks successful access and independent host-only object proof", finding.High
		}
	}
	operation := o.Payload["syscall"]
	if operation == "" {
		operation = o.Payload["operation"]
	}
	if rule == "" && o.Kind == "operation" && objectMatch(in, now) && o.Result == "succeeded" && (operation == "write" || operation == "pwrite64") {
		switch in.Object.Kind {
		case "host_kernel", "host_device", "host_socket":
			rule, title, severity = "boundary.host_object", "successful operation on an independently resolved protected host object", finding.Critical
			e.Object = in.Object
		}
	}
	if rule == "" && (o.Kind == "denial" || o.Result == "denied") {
		rule, title, severity = "event.denial", "reported operation was denied; denial is not escape proof", finding.High
		if operation == "setns" {
			rule = "event.denied_setns"
		}
	}
	if rule == "" && o.Kind == "operation" {
		switch operation {
		case "mount", "unshare", "setns", "pivot_root", "mknod", "bpf", "perf_event_open", "init_module", "finit_module", "kexec_load", "ptrace", "process_vm_writev":
			rule, title = "event.operation", "reported "+operation+" "+o.Result+"; host effect is unverified"
		}
	}
	if rule == "" {
		return Result{}
	}
	generation := sourceGeneration(in.Source)
	priorRules := []string{"event.denied_setns", "event.denial"}
	if strong {
		priorRules = append(priorRules, "snapshot.boundary.mount_drift")
	}
	evidence := r.contributors(s, e, o.PID, o.PIDStartTicks, generation, now, priorRules...)
	if !r.retain(s, e, rule, generation, o.PID, o.PIDStartTicks, now) {
		return r.gap(s, ref, "coverage.evidence", "event evidence window reached its count or byte limit", []Evidence{{ID: e.ID, EventAt: e.EventAt}}, now)
	}
	delete(s.gaps, "coverage.evidence")
	if (rule == "event.denial" || rule == "event.denied_setns") && len(evidence) >= MaxContributors {
		rule, title, severity = "event.denial_burst", "ordered denial burst; blocked attempts do not prove escape", finding.High
	}
	// Ordinary operations never acquire action eligibility through correlation.
	f := r.makeFinding(s, ref, rule, severity, title, "result="+o.Result+"; raw paths and payload claims are not resolved-object proof", "matched", evidence, now)
	result := Result{Findings: []Finding{f}}
	if strong {
		result.Candidates = []Candidate{nominate(f, now)}
	}
	return result
}

// Coverage is called independently of event traffic, including when a source
// becomes quiet or a scan expires. It never nominates an incident.
func (r *Reducer) Coverage(target Target, eventReady, identityReady, scanReady, hostReferenceReady bool) Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.prune(now)
	s := r.state(target.Ref, now)
	if s == nil {
		return r.capacity(now)
	}
	if !eventReady || !identityReady || !scanReady {
		r.clearEvents(s, "")
	}
	var out Result
	for _, gap := range []struct {
		ready        bool
		rule, detail string
	}{{eventReady, "coverage.source", "no current event source covers this target"}, {identityReady, "coverage.identity", "independent target identity is unavailable"}, {scanReady, "coverage.scan", "target snapshot is incomplete, stale or unavailable"}, {hostReferenceReady, "coverage.host_namespace_reference", "host namespace reference is incomplete, stale or unavailable"}} {
		if !gap.ready {
			v := r.gap(s, target.Ref, gap.rule, gap.detail, nil, now)
			out.Findings = append(out.Findings, v.Findings...)
		} else {
			delete(s.gaps, gap.rule)
		}
	}
	return out
}

func SnapshotNamespace(resource string) string {
	if i := strings.LastIndexByte(resource, '/'); i >= 0 {
		return resource[i+1:]
	}
	return resource
}
