package evaluate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/finding"
)

type record struct {
	evidence         Evidence
	rule, generation string
	pid              int
	ticks            uint64
	until            time.Time
	bytes            int
}
type targetState struct {
	status  Status
	records []record
	bytes   int
	last    time.Time
	gaps    map[string]Gap
}
type seenItem struct {
	key   [32]byte
	until time.Time
}
type Reducer struct {
	mu              sync.Mutex
	clock           func() time.Time
	last, nextPrune time.Time
	targets         map[string]*targetState
	seen            map[[32]byte]time.Time
	seenOrder       []seenItem
	seenHead        int
	bytes           int
}

func New(clock func() time.Time) *Reducer {
	if clock == nil {
		clock = time.Now
	}
	return &Reducer{clock: clock, targets: map[string]*targetState{"": {gaps: map[string]Gap{}}}, seen: map[[32]byte]time.Time{}}
}
func stableID(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:16])
}
func (r *Reducer) now() time.Time {
	now := r.clock()
	// Receive-time windows never move backwards even if an injected clock
	// lacks monotonic readings. Event ordering uses the separate EventAt.
	if now.Before(r.last) {
		now = r.last
	}
	r.last = now
	return now
}
func (r *Reducer) state(ref string, now time.Time) *targetState {
	s := r.targets[ref]
	if s == nil {
		if len(r.targets) >= MaxTargets+1 {
			return nil
		} // includes host alerts
		s = &targetState{gaps: map[string]Gap{}}
		r.targets[ref] = s
	}
	s.last, s.status.LastEvaluation = now, now
	if ref != "" && len(r.targets) < MaxTargets+1 {
		delete(r.targets[""].gaps, "coverage.capacity")
	}
	return s
}
func (r *Reducer) prune(now time.Time) {
	for r.seenHead < len(r.seenOrder) && !now.Before(r.seenOrder[r.seenHead].until) {
		delete(r.seen, r.seenOrder[r.seenHead].key)
		r.seenHead++
	}
	if r.seenHead > MaxDedup/2 {
		r.seenOrder = append([]seenItem(nil), r.seenOrder[r.seenHead:]...)
		r.seenHead = 0
	}
	if now.Before(r.nextPrune) {
		return
	}
	r.nextPrune = now.Add(time.Second)
	for ref, s := range r.targets {
		for len(s.records) > 0 && !now.Before(s.records[0].until) {
			n := s.records[0].bytes
			s.records = s.records[1:]
			s.bytes -= n
			r.bytes -= n
		}
		if ref != "" && now.Sub(s.last) > Window {
			r.bytes -= s.bytes
			delete(r.targets, ref)
		}
	}
}
func (r *Reducer) capacity(now time.Time) Result {
	return r.gap(r.state("", now), "", "coverage.capacity", "target evaluation capacity reached", nil, now)
}
func (r *Reducer) clearEvents(s *targetState, sourceName string) {
	kept := s.records[:0]
	for _, p := range s.records {
		if p.evidence.Observation != nil && (sourceName == "" || p.evidence.Observation.Source == sourceName) {
			s.bytes -= p.bytes
			r.bytes -= p.bytes
		} else {
			kept = append(kept, p)
		}
	}
	clear(s.records[len(kept):])
	s.records = kept
}
func (r *Reducer) duplicate(s *targetState, obs source.Observation, now time.Time) (bool, bool) {
	key := obs.ID
	if obs.SourceEventID != "" {
		key = obs.Source + "\x00native\x00" + obs.SourceEventID
	}
	if key == "" {
		return false, false
	}
	digest := sha256.Sum256([]byte(key))
	if until, ok := r.seen[digest]; ok && now.Before(until) {
		s.status.Duplicates++
		return true, false
	}
	if len(r.seen) >= MaxDedup {
		return false, true
	}
	until := now.Add(Window)
	r.seen[digest] = until
	r.seenOrder = append(r.seenOrder, seenItem{digest, until})
	return false, false
}
func (r *Reducer) gap(s *targetState, ref, rule, detail string, evidence []Evidence, now time.Time) Result {
	s.status.Gaps++
	// Count observations, but emit once on entry. Live state survives quiet
	// periods independently of the bounded finding history.
	previous, active := s.gaps[rule]
	if !active {
		previous = Gap{RuleID: rule, Since: now}
	}
	previous.Detail, previous.LastObserved = detail, now
	s.gaps[rule] = previous
	if active {
		return Result{}
	}
	f := r.makeFinding(s, ref, rule, finding.High, "coverage is degraded", detail, "unknown", evidence, now)
	return Result{Findings: []Finding{f}}
}
func (r *Reducer) makeFinding(s *targetState, ref, rule string, severity finding.Severity, title, detail, confidence string, evidence []Evidence, now time.Time) Finding {
	owned := make([]Evidence, len(evidence))
	for i := range evidence {
		owned[i] = cloneEvidence(evidence[i])
	}
	evidence = owned
	ids := make([]string, 0, len(evidence))
	for _, e := range evidence {
		ids = append(ids, e.ID)
	}
	f := Finding{ID: stableID(append([]string{ref, rule}, ids...)...), TargetRef: ref, Confidence: confidence, Finding: finding.Finding{Time: now, Check: rule, Category: finding.CategoryBoundary, Severity: severity, Title: title, Detail: detail}, EvidenceIDs: ids, Evidence: evidence}
	s.status.Findings++
	summary := f
	summary.Evidence = nil
	summary.EvidenceIDs = append([]string(nil), ids...)
	if len(s.status.Recent) >= 16 {
		s.status.Recent = s.status.Recent[1:]
	}
	s.status.Recent = append(s.status.Recent, summary)
	return f
}
func cloneEvidence(e Evidence) Evidence {
	if e.Observation != nil {
		o := *e.Observation
		o.Payload = maps.Clone(o.Payload)
		o.NamespaceIDs = maps.Clone(o.NamespaceIDs)
		e.Observation = &o
	}
	if e.Snapshot != nil {
		f := *e.Snapshot
		f.Evidence = maps.Clone(f.Evidence)
		e.Snapshot = &f
	}
	if e.Scan != nil {
		scan := *e.Scan
		e.Scan = &scan
	}
	if e.Task != nil {
		task := *e.Task
		task.Namespaces = maps.Clone(task.Namespaces)
		e.Task = &task
	}
	if e.Object != nil {
		object := *e.Object
		e.Object = &object
	}
	if e.Network != nil {
		network := *e.Network
		e.Network = &network
	}
	e.HostNamespaces = maps.Clone(e.HostNamespaces)
	if e.Source != nil {
		src := *e.Source
		src.Scope.Stores = append([]string(nil), src.Scope.Stores...)
		src.Capabilities = append([]source.Capability(nil), src.Capabilities...)
		e.Source = &src
	}
	return e
}
func (r *Reducer) retain(s *targetState, e Evidence, rule, generation string, pid int, ticks uint64, now time.Time) bool {
	raw, err := json.Marshal(e)
	if err != nil || len(raw) > MaxRecordBytes || s.bytes+len(raw) > MaxTargetBytes || r.bytes+len(raw) > MaxTotalBytes || len(s.records) >= MaxRecords {
		s.status.Dropped++
		return false
	}
	e = cloneEvidence(e)
	s.records = append(s.records, record{e, rule, generation, pid, ticks, now.Add(Window), len(raw)})
	s.bytes += len(raw)
	r.bytes += len(raw)
	return true
}
func (r *Reducer) contributors(s *targetState, current Evidence, pid int, ticks uint64, generation string, now time.Time, rules ...string) []Evidence {
	var out []Evidence
	for i := len(s.records) - 1; i >= 0 && len(out) < MaxContributors-1; i-- {
		p := s.records[i]
		if p.pid != pid || p.ticks != ticks || !now.Before(p.until) || (p.generation != "snapshot" && p.generation != generation) {
			continue
		}
		if p.evidence.EventAt.After(current.EventAt) || current.EventAt.Sub(p.evidence.EventAt) > SequenceWindow {
			continue
		}
		if p.evidence.EventAt.Equal(current.EventAt) && p.evidence.Observation != nil && current.Observation != nil {
			a, b := p.evidence.Observation, current.Observation
			if a.Source != b.Source || a.SourceRunID != b.SourceRunID || a.Session != b.Session || a.Sequence >= b.Sequence {
				continue
			}
		}
		for _, rule := range rules {
			if p.rule == rule {
				out = append(out, cloneEvidence(p.evidence))
				break
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].EventAt.Equal(out[j].EventAt) {
			return out[i].EventAt.Before(out[j].EventAt)
		}
		a, b := out[i].Observation, out[j].Observation
		return a != nil && b != nil && a.Sequence < b.Sequence
	})
	return append(out, cloneEvidence(current))
}
func (r *Reducer) Status(ref string) Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prune(r.now())
	s := r.targets[ref]
	if s == nil {
		return Status{}
	}
	status := s.status
	status.Retained = len(s.records)
	status.Recent = append([]Finding(nil), status.Recent...)
	status.ActiveGaps = make([]Gap, 0, len(s.gaps))
	for _, gap := range s.gaps {
		status.ActiveGaps = append(status.ActiveGaps, gap)
	}
	sort.Slice(status.ActiveGaps, func(i, j int) bool { return status.ActiveGaps[i].RuleID < status.ActiveGaps[j].RuleID })
	for i := range status.Recent {
		status.Recent[i].EvidenceIDs = append([]string(nil), status.Recent[i].EvidenceIDs...)
	}
	return status
}
func (r *Reducer) Forget(ref string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := r.targets[ref]; s != nil {
		r.bytes -= s.bytes
		delete(r.targets, ref)
	}
}
