// Package identity attributes raw host observations using independently read
// task identities. It reports uncertainty and host alerts; it never acts.
package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/hostproc"
)

const FreshFor = 10 * time.Second
const HistoryFor = 30 * time.Second
const MaxNodes = 32768
const MaxPending = 128
const MaxPendingBytes = 1 << 20
const MaxTargets = 256
const MaxCandidates = 8

// FactFreshFor bounds reuse of membership and namespace reads. Every cache
// hit still rechecks PID/start time; lifecycle changes bypass this cache.
const FactFreshFor = 100 * time.Millisecond

// ErrPIDReused identifies a proc identity that no longer matches the requested
// incarnation, including wrapped errors from a reader.
var ErrPIDReused = errors.New("process incarnation changed")

type Reader interface {
	Identity(int) (hostproc.Identity, error)
	Cgroup(int) (string, error)
	Namespaces(int) (map[string]string, error)
	CgroupObjectID(string) (uint64, error)
}
type Root struct {
	Ref        string
	StoreID    string
	BootID     string
	Init       hostproc.Identity
	CgroupPath string
}
type Snapshot struct {
	StartedAt, CapturedAt, ValidUntil time.Time
	Processes                         []hostproc.Process
	Reason                            string
	Complete                          bool
}
type Attribution struct {
	Confidence      string    `json:"confidence"`
	TargetRef       string    `json:"target_ref,omitempty"`
	StoreID         string    `json:"store_id,omitempty"`
	Candidates      []string  `json:"candidates,omitempty"`
	CandidateCount  int       `json:"candidate_count"`
	Evidence        []string  `json:"evidence"`
	Migrated        bool      `json:"migrated"`
	FactsAt         time.Time `json:"facts_at,omitempty"`
	FactsValidUntil time.Time `json:"facts_valid_until,omitempty"`
}
type Alert struct {
	ID          string      `json:"id"`
	Source      string      `json:"source"`
	Kind        string      `json:"kind"`
	PID         int         `json:"pid"`
	StartTicks  uint64      `json:"start_ticks"`
	At          time.Time   `json:"at"`
	Attribution Attribution `json:"attribution"`
}
type Health struct {
	Running         bool      `json:"running"`
	Ready           bool      `json:"ready"`
	Reason          string    `json:"reason,omitempty"`
	LastReconcile   time.Time `json:"last_reconcile,omitempty"`
	Nodes           int       `json:"nodes"`
	Pending         int       `json:"pending"`
	Matched         uint64    `json:"matched"`
	Ambiguous       uint64    `json:"ambiguous"`
	Unknown         uint64    `json:"unknown"`
	Migrations      uint64    `json:"migrations"`
	PendingDropped  uint64    `json:"pending_dropped"`
	FactCacheHits   uint64    `json:"fact_cache_hits"`
	FactCacheMisses uint64    `json:"fact_cache_misses"`
}
type TargetHealth struct {
	Ready                  bool   `json:"ready"`
	Reason                 string `json:"reason,omitempty"`
	PotentiallyUncontained int    `json:"potentially_uncontained"`
}
type key struct {
	pid   int
	ticks uint64
}

func taskKey(i hostproc.Identity) key { return key{i.PID, i.StartTicks} }

type fact struct {
	id        hostproc.Identity
	cg        string
	cgID      uint64
	ns        map[string]uint64
	checkedAt time.Time
}
type node struct {
	fact
	targets              map[string]string
	first, last, retired time.Time
	ambiguous            bool
	migrated             bool
	reason               string
	parent               key
	execs                uint64
	reused               bool
	candidateCount       int
}
type rootFact struct {
	Root
	fact   fact
	reason string
}
type pending struct {
	obs     source.Observation
	expires time.Time
	bytes   int
}
type Tracker struct {
	mu                    sync.Mutex
	reader                Reader
	boot                  string
	clock                 func() time.Time
	running               bool
	roots                 map[string]rootFact
	nodes                 map[key]node
	pidNodes              map[int]key
	rootPaths             map[string][]rootFact
	v1Roots               []rootFact
	pending               map[string]pending
	pendingBytes          int
	alerts                [MaxPending]Alert
	alertIndex            map[string]int
	alertNext, alertCount int
	nextPrune             time.Time
	health                Health
	validUntil            time.Time
	lastStart             time.Time
	lossAt                time.Time
	foundation            bool
}

func New(boot string, r Reader, clock func() time.Time) *Tracker {
	if r == nil {
		r = hostproc.Reader{}
	}
	if clock == nil {
		clock = time.Now
	}
	return &Tracker{reader: r, boot: boot, clock: clock, roots: map[string]rootFact{}, nodes: map[key]node{}, pidNodes: map[int]key{}, rootPaths: map[string][]rootFact{}, pending: map[string]pending{}, alertIndex: map[string]int{}}
}
func (t *Tracker) SetRunning(running bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.running = running
	if !running {
		t.foundation = false
	}
}
func unknown(reason string) Attribution {
	return Attribution{Confidence: "unknown", Evidence: []string{reason}}
}
func (t *Tracker) read(ctx context.Context, id hostproc.Identity) (fact, error) {
	if ctx.Err() != nil {
		return fact{}, ctx.Err()
	}
	before, err := t.reader.Identity(id.PID)
	if err != nil {
		return fact{}, err
	}
	if !before.Same(id) {
		return fact{}, fmt.Errorf("expected PID %d/start %d, observed start %d: %w", id.PID, id.StartTicks, before.StartTicks, ErrPIDReused)
	}
	cg, err := t.reader.Cgroup(id.PID)
	if err != nil {
		return fact{}, err
	}
	ns, err := t.reader.Namespaces(id.PID)
	if err != nil {
		return fact{}, err
	}
	cgID, _ := t.reader.CgroupObjectID(cg)
	after, err := t.reader.Identity(id.PID)
	if err != nil {
		return fact{}, fmt.Errorf("recheck task identity: %w", err)
	}
	if !after.Same(before) {
		return fact{}, fmt.Errorf("task changed during proc reads: %w", ErrPIDReused)
	}
	if before.PPID != after.PPID {
		return fact{}, fmt.Errorf("identity changed during proc reads")
	}
	finalCG, err := t.reader.Cgroup(id.PID)
	if err != nil || finalCG != cg {
		return fact{}, fmt.Errorf("cgroup changed during proc reads")
	}
	if ctx.Err() != nil {
		return fact{}, ctx.Err()
	}
	ids := hostproc.NamespaceIDs(ns)
	if len(ids) != 7 {
		return fact{}, fmt.Errorf("namespace identities incomplete")
	}
	return fact{before, cg, cgID, ids, t.clock()}, nil
}

// readCached borrows immutable facts without refreshing their original expiry.
// Raw contradictions force a full read, as do exec/exit/boundary changes.
func (t *Tracker) readCached(ctx context.Context, id hostproc.Identity, obs source.Observation, force bool) (fact, error) {
	now := t.clock()
	t.mu.Lock()
	n, ok := t.nodes[taskKey(id)]
	usable := !force && ok && t.freshLocked(now) && n.retired.IsZero() && !n.reused && t.pidNodes[id.PID] == taskKey(id) && !now.Before(n.checkedAt) && now.Before(n.checkedAt.Add(FactFreshFor))
	if obs.CgroupID != 0 && obs.CgroupID != n.cgID {
		usable = false
	}
	for name, value := range obs.NamespaceIDs {
		if value == 0 || n.ns[name] != value {
			usable = false
		}
	}
	t.mu.Unlock()
	if usable && ctx.Err() == nil {
		current, err := t.reader.Identity(id.PID)
		if err != nil {
			return fact{}, err
		}
		if !current.Same(id) {
			return fact{}, fmt.Errorf("cached task incarnation differs: %w", ErrPIDReused)
		}
		checked := t.clock()
		if current.PPID == n.id.PPID && ctx.Err() == nil && !checked.Before(n.checkedAt) && checked.Before(n.checkedAt.Add(FactFreshFor)) {
			t.mu.Lock()
			t.health.FactCacheHits++
			t.mu.Unlock()
			return n.fact, nil
		}
	}
	t.mu.Lock()
	t.health.FactCacheMisses++
	t.mu.Unlock()
	return t.read(ctx, id)
}
func v2(raw string) bool { return strings.HasPrefix(raw, "0::") && !strings.Contains(raw, "\n") }

// Reconcile recovers dropped lifecycle events using a bounded shared census.
// Only current independently re-read facts become graph nodes. Membership from
// another boot, a reused root, or conflicting v1 hierarchies is not a match.
func (t *Tracker) Reconcile(ctx context.Context, s Snapshot, roots []Root) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	now := t.clock()
	fresh := !s.CapturedAt.IsZero() && !now.Before(s.CapturedAt) && now.Before(s.ValidUntil)
	hints := make(map[int]hostproc.Process, len(s.Processes))
	unified := false
	for _, p := range s.Processes {
		hints[p.Identity.PID] = p
		if v2(p.Cgroup) {
			unified = true
		}
	}
	observedRoots := map[string]rootFact{}
	reason := s.Reason
	if !fresh {
		reason = "proc census stale or missing"
	}
	if t.boot == "" {
		reason = "host boot identity unavailable"
	}
	if len(roots) > MaxTargets {
		reason = "identity target limit reached"
		roots = roots[:MaxTargets]
	}
	for _, root := range roots {
		rf := rootFact{Root: root}
		hint, ok := hints[root.Init.PID]
		switch {
		case root.BootID != t.boot:
			rf.reason = "target belongs to another boot"
		case root.Init.StartTicks == 0:
			rf.reason = "waiting for durable host init identity"
		case !ok || !hint.Identity.Same(root.Init):
			rf.reason = "init PID reused or absent from census"
		default:
			var err error
			rf.fact, err = t.read(ctx, root.Init)
			if err != nil {
				rf.reason = err.Error()
			} else if rf.fact.cg == "0::/" {
				rf.reason = "host root cgroup cannot isolate target membership"
			} else if !hostproc.HasCgroupPath(rf.fact.cg, root.CgroupPath) {
				rf.reason = "init cgroup path disagrees with bound target"
			} else if !v2(rf.fact.cg) {
				rf.reason = "cgroup v1 cross-hierarchy attribution is ambiguous"
			}
		}
		observedRoots[root.Ref] = rf
	}
	for ref, root := range observedRoots {
		if root.reason != "" {
			continue
		}
		for otherRef, other := range observedRoots {
			if ref != otherRef && other.fact.id.PID != 0 && v2(other.fact.cg) && (hostproc.InCgroup(root.fact.cg, other.fact.cg) || hostproc.InCgroup(other.fact.cg, root.fact.cg)) {
				root.reason = "target cgroup overlaps another target"
				break
			}
		}
		observedRoots[ref] = root
	}
	// Previously attributed tasks remain candidates after leaving a cgroup.
	t.mu.Lock()
	tracked := map[key]bool{}
	for id, n := range t.nodes {
		if len(n.targets) > 0 && n.retired.IsZero() {
			tracked[id] = true
		}
	}
	t.mu.Unlock()
	observed := map[key]fact{}
	paths, legacy := indexRoots(observedRoots)
	incomplete := false
	for _, hint := range s.Processes {
		if ctx.Err() != nil {
			break
		}
		selected := tracked[taskKey(hint.Identity)]
		if len(rootMembers(hint.Cgroup, paths, legacy)) > 0 {
			selected = true
		}
		if !selected {
			continue
		}
		if len(observed) >= MaxNodes {
			reason = "identity node limit reached"
			incomplete = true
			break
		}
		f, err := t.read(ctx, hint.Identity)
		if err != nil {
			incomplete = true
			if reason == "" {
				reason = "attributable task proc read incomplete: " + err.Error()
			}
			continue
		}
		observed[taskKey(f.id)] = f
	}
	if ctx.Err() != nil {
		reason = "identity reconciliation: " + ctx.Err().Error()
		incomplete = true
	}
	if !t.clock().Before(s.ValidUntil) {
		reason = "proc census expired during identity reconciliation"
		fresh = false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.roots = observedRoots
	t.rootPaths = paths
	t.v1Roots = legacy
	t.lastStart = s.StartedAt
	t.validUntil = s.CapturedAt.Add(FreshFor)
	t.foundation = fresh && s.Complete && !incomplete && reason == "" && unified && t.boot != "" && !s.StartedAt.Before(t.lossAt)
	t.health.Reason = reason
	if !unified && reason == "" {
		t.health.Reason = "cgroup v1 or unknown hierarchy; event attribution unavailable"
	}
	t.health.LastReconcile = now
	if fresh {
		for _, f := range observed {
			t.updateLocked(f, now)
		}
		if s.Complete {
			currentPIDs := make(map[int]key, len(hints))
			for pid, hint := range hints {
				current := t.nodes[t.pidNodes[pid]]
				if !current.last.After(s.StartedAt) {
					currentPIDs[pid] = taskKey(hint.Identity)
				} else {
					currentPIDs[pid] = t.pidNodes[pid]
				}
			}
			for id, n := range t.nodes {
				if n.last.After(s.StartedAt) && n.retired.IsZero() {
					currentPIDs[id.pid] = id
				}
			}
			t.pidNodes = currentPIDs
			for id, n := range t.nodes {
				if n.retired.IsZero() {
					if _, ok := hints[id.pid]; !ok || !hints[id.pid].Identity.Same(n.id) {
						if n.last.After(s.StartedAt) {
							continue
						}
						n.retired = now
						if hint, ok := hints[id.pid]; ok && !hint.Identity.Same(n.id) {
							n.reused = true
						}
						t.nodes[id] = n
					}
				}
			}
		}
	}
	t.pruneLocked(now)
	// Retry retained unknown observations after a proc scan repairs missed forks.
	for id, p := range t.pending {
		if !now.Before(p.expires) {
			delete(t.pending, id)
			t.pendingBytes -= p.bytes
			t.health.PendingDropped++
			continue
		}
		a := t.resolveNodeLocked(p.obs, now)
		if a.Confidence != "unknown" {
			t.recordLocked(p.obs, a)
			delete(t.pending, id)
			t.pendingBytes -= p.bytes
		}
	}
}
func (t *Tracker) updateLocked(f fact, now time.Time) node {
	id := taskKey(f.id)
	previous := t.nodes[id]
	if f.checkedAt.After(now) {
		now = f.checkedAt
	}
	if previous.last.After(now) || previous.checkedAt.After(f.checkedAt) || previous.retired.After(f.checkedAt) {
		return previous
	}
	n := previous
	n.fact = f
	n.retired = time.Time{}
	n.last = now
	if n.first.IsZero() {
		n.first = now
	}
	members := map[string]string{}
	v1 := false
	for _, root := range rootMembers(f.cg, t.rootPaths, t.v1Roots) {
		members[root.Ref] = root.StoreID
		if !v2(root.fact.cg) {
			v1 = true
		}
	}
	n.ambiguous = v1 || len(members) > 1
	n.reason = ""
	n.migrated = false
	if len(members) == 0 && len(previous.targets) > 0 {
		members = maps.Clone(previous.targets)
		n.ambiguous = true
		n.migrated = previous.migrated || f.cg != previous.cg
		n.reason = "target root or current membership cannot be validated"
		if n.migrated {
			n.reason = "verified task left its target cgroup; containment uncertain"
		}
	} else if len(members) > 0 && len(previous.targets) > 0 {
		for ref, store := range previous.targets {
			if _, ok := members[ref]; !ok {
				members[ref] = store
				n.ambiguous = true
				n.migrated = true
				n.reason = "task migrated between target cgroups"
			}
		}
	}
	n.targets = members
	n.candidateCount = len(members)
	if len(members) > MaxCandidates {
		refs := make([]string, 0, len(members))
		for ref := range members {
			refs = append(refs, ref)
		}
		sort.Strings(refs)
		for _, ref := range refs[MaxCandidates:] {
			delete(members, ref)
		}
		n.ambiguous = true
		n.reason = "target candidate limit exceeded; assignment is ambiguous"
	}
	// Record a parent edge only when its exact current identity was observed;
	// this edge is contextual evidence and never sole matching authority.
	n.parent = key{}
	parentID := t.pidNodes[f.id.PPID]
	if parent, ok := t.nodes[parentID]; ok && parent.retired.IsZero() && parent.id.StartTicks <= f.id.StartTicks && now.Sub(parent.last) <= FreshFor {
		n.parent = parentID
	}
	if n.migrated && !previous.migrated {
		t.health.Migrations++
	}
	if priorID, ok := t.pidNodes[f.id.PID]; ok && priorID != id {
		if prior, exists := t.nodes[priorID]; exists {
			prior.retired = now
			prior.reused = true
			t.nodes[priorID] = prior
		}
	}
	if _, exists := t.nodes[id]; exists || len(t.nodes) < MaxNodes {
		t.nodes[id] = n
		t.pidNodes[f.id.PID] = id
	} else {
		t.foundation = false
		t.health.Reason = "identity node limit reached"
	}
	return n
}
func (t *Tracker) freshLocked(now time.Time) bool {
	return t.running && t.foundation && now.Before(t.validUntil)
}
func (t *Tracker) resolveNodeLocked(obs source.Observation, now time.Time) Attribution {
	if obs.PID <= 0 || obs.PIDStartTicks == 0 {
		return unknown("PID plus start-time evidence is required; UID, auid, cgroup path and namespaces alone are insufficient")
	}
	if !t.running || !now.Before(t.validUntil) {
		return unknown("identity graph is inactive or stale")
	}
	n, ok := t.nodes[key{obs.PID, obs.PIDStartTicks}]
	if !ok {
		return unknown("task identity has no independently verified graph record")
	}
	current, exists := t.pidNodes[obs.PID]
	if (n.reused || (exists && current.ticks != obs.PIDStartTicks)) && (obs.SourceTime.IsZero() || n.retired.IsZero() || obs.SourceTime.After(n.retired)) {
		return unknown("PID reused; independently bounded historical event time is required")
	}
	if now.Sub(n.last) > HistoryFor {
		return unknown("task identity history expired")
	}
	if !obs.SourceTime.IsZero() && (obs.SourceTime.Before(n.first.Add(-time.Second)) || obs.SourceTime.After(now.Add(time.Second))) {
		return unknown("event timestamp is outside verified identity history")
	}
	if obs.CgroupID != 0 && (n.cgID == 0 || obs.CgroupID != n.cgID) {
		return Attribution{Confidence: "ambiguous", Evidence: []string{"event cgroup ID disagrees with measured host cgroup object"}}
	}
	for name, id := range obs.NamespaceIDs {
		if id == 0 || n.ns[name] != id {
			return Attribution{Confidence: "ambiguous", Evidence: []string{"event namespace identity differs from verified proc snapshot"}}
		}
	}
	if len(n.targets) == 0 {
		return unknown("host task has no verified target membership")
	}
	if obs.Kind == "process.fork" {
		parent, ok := t.nodes[key{obs.ParentPID, obs.ParentStartTicks}]
		if !ok || obs.ParentStartTicks == 0 || obs.ParentPID != n.id.PPID || parent.ambiguous || !parent.retired.IsZero() || (!obs.SeenAt.IsZero() && !obs.SeenAt.Before(parent.checkedAt.Add(FactFreshFor))) {
			return unknown("fork parent identity or target relationship cannot be corroborated")
		}
	}
	refs := make([]string, 0, len(n.targets))
	for ref := range n.targets {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	a := Attribution{Confidence: "matched", Candidates: refs, CandidateCount: n.candidateCount, Migrated: n.migrated, FactsAt: n.checkedAt, FactsValidUntil: n.checkedAt.Add(FactFreshFor), Evidence: []string{"host PID/start-time verified", "host cgroup membership measured"}}
	if n.ambiguous || len(refs) != 1 {
		a.Confidence = "ambiguous"
		a.Evidence = append(a.Evidence, "shared membership or cgroup v1 cross-hierarchy ambiguity", n.reason)
		return a
	}
	a.TargetRef = refs[0]
	a.StoreID = n.targets[refs[0]]
	if obs.Kind == "process.fork" && t.nodes[key{obs.ParentPID, obs.ParentStartTicks}].targets[a.TargetRef] == "" {
		return unknown("fork parent identity or target relationship cannot be corroborated")
	}
	if !n.retired.IsZero() {
		a.Evidence = append(a.Evidence, "recently exited task retained with exact start-time identity")
	}
	return a
}

// Handle consumes lifecycle/operation evidence. Fork and exec claims are
// corroborated with proc facts; missing parents and fast exits stay host alerts.
func (t *Tracker) Handle(ctx context.Context, obs source.Observation) Attribution {
	now := t.clock()
	if obs.Kind == "source.loss" {
		t.mu.Lock()
		t.lossAt = now
		t.foundation = false
		t.health.Reason = "source loss requires fresh process reconciliation"
		a := unknown(t.health.Reason)
		t.recordLocked(obs, a)
		t.mu.Unlock()
		return a
	}
	var f fact
	var readErr error
	var parentFact fact
	var parentErr error
	if obs.PID > 0 && obs.PIDStartTicks > 0 {
		// Fork children are newly measured; parent facts amortize across the
		// burst. Operation facts may be reused only within FactFreshFor.
		// A complete exec/exit snapshot can corroborate the same bounded
		// membership cache as an operation. Incarnation is checked on every
		// hit, any raw contradiction forces a full read, and no event extends
		// the original independent facts' expiry. Sparse lifecycle events
		// still force a new measurement.
		complete := obs.CgroupID != 0
		for _, name := range []string{"mnt", "pid", "net", "user", "uts", "ipc", "cgroup"} {
			complete = complete && obs.NamespaceIDs[name] != 0
		}
		reuse := obs.Kind == "operation" || ((obs.Kind == "process.exec" || obs.Kind == "process.exit") && complete)
		force := !reuse || obs.CgroupID == 0
		f, readErr = t.readCached(ctx, hostproc.Identity{PID: obs.PID, StartTicks: obs.PIDStartTicks}, obs, force)
	}
	if obs.Kind == "process.fork" && obs.ParentPID > 0 && obs.ParentStartTicks > 0 {
		parentFact, parentErr = t.readCached(ctx, hostproc.Identity{PID: obs.ParentPID, StartTicks: obs.ParentStartTicks}, source.Observation{}, false)
	}
	for attempt := 0; ; attempt++ {
		t.mu.Lock()
		now = t.clock()
		childExpired := readErr == nil && f.id.PID != 0 && !now.Before(f.checkedAt.Add(FactFreshFor))
		parentExpired := parentErr == nil && parentFact.id.PID != 0 && !now.Before(parentFact.checkedAt.Add(FactFreshFor))
		if attempt == 0 && (childExpired || parentExpired) {
			// A cache hit can cross its expiry while waiting for the graph
			// lock. Refresh once outside the lock instead of losing this event
			// merely because it arrived at the cache boundary.
			t.mu.Unlock()
			if childExpired {
				f, readErr = t.read(ctx, hostproc.Identity{PID: obs.PID, StartTicks: obs.PIDStartTicks})
			}
			if parentExpired {
				parentFact, parentErr = t.read(ctx, hostproc.Identity{PID: obs.ParentPID, StartTicks: obs.ParentStartTicks})
			}
			continue
		}
		if childExpired {
			readErr = errors.New("host facts expired before attribution")
		}
		if parentExpired {
			parentErr = errors.New("parent host facts expired before attribution")
		}
		break
	}
	defer t.mu.Unlock()
	t.pruneLocked(now)
	if readErr == nil && f.id.PID != 0 {
		if parentErr == nil && parentFact.id.PID != 0 {
			t.updateLocked(parentFact, now)
		}
		t.updateLocked(f, now)
	}
	a := t.resolveNodeLocked(obs, now)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		a = unknown("live proc corroboration failed: " + readErr.Error())
		if errors.Is(readErr, ErrPIDReused) {
			id := key{obs.PID, obs.PIDStartTicks}
			if n, ok := t.nodes[id]; ok {
				n.reused = true
				t.nodes[id] = n
			}
		}
	}
	if obs.Kind == "process.fork" && a.Confidence == "matched" {
		n := t.nodes[key{obs.PID, obs.PIDStartTicks}]
		parent, ok := t.nodes[key{obs.ParentPID, obs.ParentStartTicks}]
		if parentFact.id.PID == 0 || parentErr != nil || obs.ParentPID == 0 || obs.ParentStartTicks == 0 || !ok || parent.ambiguous || !parent.retired.IsZero() || n.id.PPID != obs.ParentPID || parent.targets[a.TargetRef] == "" {
			a = unknown("fork parent identity or target relationship cannot be corroborated")
		}
	}
	id := key{obs.PID, obs.PIDStartTicks}
	if n, ok := t.nodes[id]; ok {
		if obs.Kind == "process.exit" && a.Confidence == "matched" && errors.Is(readErr, os.ErrNotExist) {
			n.retired = now
			t.nodes[id] = n
		}
		if obs.Kind == "process.exec" && a.Confidence == "matched" {
			n.execs++
			t.nodes[id] = n
		}
	}
	t.recordLocked(obs, a)
	if a.Confidence == "unknown" && obs.ID != "" {
		t.retainLocked(obs, now)
	}
	return a
}
func (t *Tracker) retainLocked(obs source.Observation, now time.Time) {
	if _, ok := t.pending[obs.ID]; ok {
		return
	}
	if len(t.pending) >= MaxPending {
		t.health.PendingDropped++
		return
	}
	encoded, err := json.Marshal(obs)
	if err != nil {
		t.health.PendingDropped++
		return
	}
	bytes := len(encoded)
	if len(t.pending) >= MaxPending || t.pendingBytes+bytes > MaxPendingBytes {
		t.health.PendingDropped++
		return
	}
	obs.Payload = maps.Clone(obs.Payload)
	obs.NamespaceIDs = maps.Clone(obs.NamespaceIDs)
	t.pending[obs.ID] = pending{obs, now.Add(HistoryFor), bytes}
	t.pendingBytes += bytes
}
func (t *Tracker) recordLocked(obs source.Observation, a Attribution) {
	switch a.Confidence {
	case "matched":
		t.health.Matched++
	case "ambiguous":
		t.health.Ambiguous++
	default:
		t.health.Unknown++
	}
	alert := Alert{ID: obs.ID, Source: obs.Source, Kind: obs.Kind, PID: obs.PID, StartTicks: obs.PIDStartTicks, At: t.clock(), Attribution: a}
	if i, ok := t.alertIndex[obs.ID]; ok && obs.ID != "" {
		t.alerts[i] = alert
		return
	}
	i := t.alertNext
	delete(t.alertIndex, t.alerts[i].ID)
	t.alerts[i] = alert
	if obs.ID != "" {
		t.alertIndex[obs.ID] = i
	}
	t.alertNext = (i + 1) % MaxPending
	if t.alertCount < MaxPending {
		t.alertCount++
	}
}
func (t *Tracker) pruneLocked(now time.Time) {
	// Expiry checks at use sites remain exact. Full graph maintenance is
	// amortized once per second rather than once per observation/status call.
	if now.Before(t.nextPrune) {
		return
	}
	t.nextPrune = now.Add(time.Second)
	for id, n := range t.nodes {
		if now.Sub(n.last) > HistoryFor {
			delete(t.nodes, id)
			if t.pidNodes[id.pid] == id {
				delete(t.pidNodes, id.pid)
			}
		}
	}
	for id, p := range t.pending {
		if !now.Before(p.expires) {
			delete(t.pending, id)
			t.pendingBytes -= p.bytes
			t.health.PendingDropped++
		}
	}
}
func (t *Tracker) Status() Health {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(t.clock())
	h := t.health
	h.Running = t.running
	h.Ready = t.freshLocked(t.clock())
	h.Nodes = len(t.nodes)
	h.Pending = len(t.pending)
	if !h.Ready && h.Reason == "" {
		h.Reason = "awaiting fresh, complete host identity reconciliation"
	}
	return h
}
func (t *Tracker) Ready(ref string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	root, ok := t.roots[ref]
	return ok && root.reason == "" && t.freshLocked(t.clock())
}

// NamespaceFacts returns detached independent facts, never source payload.
// Callers check ValidUntil again when evaluating the rule.
func (t *Tracker) NamespaceFacts(ref string, pid int, ticks uint64) (map[string]uint64, time.Time, time.Time, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	n, ok := t.nodes[key{pid, ticks}]
	root, rootOK := t.roots[ref]
	now := t.clock()
	valid := n.checkedAt.Add(FactFreshFor)
	if !ok || !rootOK || root.reason != "" || t.pidNodes[pid] != (key{pid, ticks}) || !t.freshLocked(now) || !now.Before(valid) || now.Before(n.checkedAt) || n.ambiguous || n.reused || !n.retired.IsZero() || n.targets[ref] == "" {
		return nil, time.Time{}, time.Time{}, false
	}
	return maps.Clone(n.ns), n.checkedAt, valid, true
}
func (t *Tracker) StoreReady(store string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.freshLocked(t.clock()) {
		return false
	}
	for _, root := range t.roots {
		if (store == "" || root.StoreID == store) && root.reason != "" {
			return false
		}
	}
	return true
}
func (t *Tracker) TargetStatus(ref string) TargetHealth {
	t.mu.Lock()
	defer t.mu.Unlock()
	root, ok := t.roots[ref]
	h := TargetHealth{Ready: ok && root.reason == "" && t.freshLocked(t.clock())}
	if !ok {
		h.Reason = "target init identity has not been independently reconciled"
	} else {
		h.Reason = root.reason
	}
	if !h.Ready && h.Reason == "" {
		h.Reason = "process graph is incomplete, stale or has a loss gap"
	}
	for _, n := range t.nodes {
		if n.migrated && n.targets[ref] != "" {
			h.PotentiallyUncontained++
		}
	}
	return h
}
func (t *Tracker) Alerts() []Alert {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]Alert, t.alertCount)
	start := (t.alertNext - t.alertCount + MaxPending) % MaxPending
	for i := range out {
		out[i] = t.alerts[(start+i)%MaxPending]
	}
	for i := range out {
		out[i].Attribution.Candidates = append([]string(nil), out[i].Attribution.Candidates...)
		out[i].Attribution.Evidence = append([]string(nil), out[i].Attribution.Evidence...)
	}
	return out
}

func indexRoots(roots map[string]rootFact) (map[string][]rootFact, []rootFact) {
	paths := map[string][]rootFact{}
	var legacy []rootFact
	for _, root := range roots {
		if root.fact.id.PID == 0 {
			continue
		}
		if (root.reason == "" || root.reason == "target cgroup overlaps another target") && v2(root.fact.cg) {
			path := strings.TrimPrefix(root.fact.cg, "0::")
			if path != "/" {
				paths[path] = append(paths[path], root)
			}
		} else if root.reason == "cgroup v1 cross-hierarchy attribution is ambiguous" {
			legacy = append(legacy, root)
		}
	}
	return paths, legacy
}
func rootMembers(cg string, paths map[string][]rootFact, legacy []rootFact) []rootFact {
	var members []rootFact
	if v2(cg) {
		path := strings.TrimPrefix(cg, "0::")
		for hops := 0; path != "" && path != "/" && hops < 4096; hops++ {
			members = append(members, paths[path]...)
			index := strings.LastIndexByte(path, '/')
			if index <= 0 {
				break
			}
			path = path[:index]
		}
	}
	for _, root := range legacy {
		// A match in only one v1 hierarchy is a candidate for an ambiguous
		// host alert, never sufficient authority to assign a target.
		for _, hierarchy := range strings.Split(root.fact.cg, "\n") {
			if hostproc.InCgroup(cg, hierarchy) {
				members = append(members, root)
				break
			}
		}
	}
	return members
}
