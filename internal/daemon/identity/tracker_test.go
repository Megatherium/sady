package identity

import (
	"fmt"
	"maps"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/hostproc"
)

type taskFixture struct {
	id   hostproc.Identity
	cg   string
	ns   map[string]string
	cgID uint64
}
type fakeReader struct {
	mu    sync.Mutex
	tasks map[int]taskFixture
}

func (r *fakeReader) Identity(pid int) (hostproc.Identity, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.tasks[pid]
	if !ok {
		return hostproc.Identity{}, os.ErrNotExist
	}
	return f.id, nil
}
func (r *fakeReader) Cgroup(pid int) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.tasks[pid]
	if !ok {
		return "", os.ErrNotExist
	}
	return f.cg, nil
}
func (r *fakeReader) Namespaces(pid int) (map[string]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.tasks[pid]
	if !ok {
		return nil, os.ErrNotExist
	}
	return maps.Clone(f.ns), nil
}
func (r *fakeReader) CgroupObjectID(cg string) (uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, f := range r.tasks {
		if f.cg == cg {
			return f.cgID, nil
		}
	}
	return 0, os.ErrNotExist
}
func (r *fakeReader) set(pid, ppid int, ticks uint64, cg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ns := map[string]string{}
	for index, name := range []string{"mnt", "pid", "net", "user", "uts", "ipc", "cgroup"} {
		ns[name] = fmt.Sprintf("%s:[%d]", name, 1000+index)
	}
	r.tasks[pid] = taskFixture{hostproc.Identity{PID: pid, PPID: ppid, StartTicks: ticks}, cg, ns, uint64(pid + 10000)}
}
func (r *fakeReader) remove(pid int) { r.mu.Lock(); defer r.mu.Unlock(); delete(r.tasks, pid) }
func (r *fakeReader) snapshot(now time.Time) Snapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := Snapshot{StartedAt: now, CapturedAt: now, ValidUntil: now.Add(3 * time.Second), Complete: true}
	for _, f := range r.tasks {
		s.Processes = append(s.Processes, hostproc.Process{Identity: f.id, Cgroup: f.cg})
	}
	return s
}
func trackerFixture(t *testing.T) (*Tracker, *fakeReader, *time.Time, Root) {
	t.Helper()
	now := time.Unix(100000, 0)
	r := &fakeReader{tasks: map[int]taskFixture{}}
	r.set(1, 0, 1, "0::/")
	r.set(100, 1, 1000, "0::/agent")
	root := Root{Ref: "target-a", StoreID: "mine", BootID: "boot", Init: hostproc.Identity{PID: 100, StartTicks: 1000}, CgroupPath: "/agent"}
	tracker := New("boot", r, func() time.Time { return now })
	tracker.SetRunning(true)
	tracker.Reconcile(t.Context(), r.snapshot(now), []Root{root})
	return tracker, r, &now, root
}
func observation(pid int, ticks uint64) source.Observation {
	return source.Observation{ID: fmt.Sprintf("obs-%d-%d", pid, ticks), Kind: "operation", PID: pid, PIDStartTicks: ticks, Result: "observed"}
}

func TestDroppedForkIsRecoveredAndUIDClaimsCannotAssignTarget(t *testing.T) {
	tr, r, now, root := trackerFixture(t)
	r.set(101, 100, 1001, "0::/agent/sub")
	// No fork event is delivered; the proc census independently discovers it.
	tr.Reconcile(t.Context(), r.snapshot(*now), []Root{root})
	obs := observation(101, 1001)
	obs.Payload = map[string]string{"target": "forged", "uid": "1000", "auid": "1000"}
	if a := tr.Handle(t.Context(), obs); a.Confidence != "matched" || a.TargetRef != root.Ref {
		t.Fatalf("child: %+v", a)
	}
	obs = observation(0, 0)
	obs.Payload = map[string]string{"target": root.Ref, "uid": "1000", "auid": "1000", "cgroup_path": "/agent"}
	obs.CgroupID = 10100
	if a := tr.Handle(t.Context(), obs); a.Confidence != "unknown" || a.TargetRef != "" {
		t.Fatal("UID/cgroup claim assigned a target")
	}
	if len(tr.Alerts()) != 2 || tr.Status().Pending != 1 {
		t.Fatal("unknown host alert was discarded")
	}
}
func TestMigrationDoesNotTreatAncestryAsAuthority(t *testing.T) {
	tr, r, now, root := trackerFixture(t)
	r.set(101, 100, 1001, "0::/agent")
	tr.Reconcile(t.Context(), r.snapshot(*now), []Root{root})
	r.set(101, 100, 1001, "0::/outside")
	a := tr.Handle(t.Context(), observation(101, 1001))
	if a.Confidence != "ambiguous" || !a.Migrated || a.TargetRef != "" || tr.TargetStatus(root.Ref).PotentiallyUncontained != 1 {
		t.Fatalf("migration: %+v", a)
	}
	// Merely being a live child outside the cgroup never suffices for a match.
	r.set(102, 100, 1002, "0::/outside")
	if a := tr.Handle(t.Context(), observation(102, 1002)); a.Confidence != "unknown" {
		t.Fatalf("ancestry authorized event: %+v", a)
	}
}
func TestForkExecExitAndRapidExitHistory(t *testing.T) {
	tr, r, now, _ := trackerFixture(t)
	r.set(101, 100, 1001, "0::/agent")
	obs := observation(101, 1001)
	obs.Kind = "process.fork"
	obs.ParentPID = 100
	obs.ParentStartTicks = 1000
	if a := tr.Handle(t.Context(), obs); a.Confidence != "matched" {
		t.Fatalf("fork: %+v", a)
	}
	obs.ID = "exec"
	obs.Kind = "process.exec"
	if a := tr.Handle(t.Context(), obs); a.Confidence != "matched" {
		t.Fatalf("exec: %+v", a)
	}
	if tr.nodes[key{101, 1001}].execs != 1 || tr.nodes[key{101, 1001}].parent != (key{100, 1000}) {
		t.Fatal("graph updates missing")
	}
	r.remove(101)
	obs.ID = "exit"
	obs.Kind = "process.exit"
	if a := tr.Handle(t.Context(), obs); a.Confidence != "matched" {
		t.Fatalf("rapid exit: %+v", a)
	}
	obs.ID = "late-event"
	obs.Kind = "operation"
	obs.SourceTime = *now
	if a := tr.Handle(t.Context(), obs); a.Confidence != "matched" {
		t.Fatalf("known exited identity: %+v", a)
	}
	obs = observation(102, 1002)
	if a := tr.Handle(t.Context(), obs); a.Confidence != "unknown" {
		t.Fatal("unobserved rapid exit was invented")
	}
}
func TestPIDReuseStalePathsAndRestartDoNotRearm(t *testing.T) {
	tr, r, now, root := trackerFixture(t)
	r.set(101, 100, 1001, "0::/agent")
	tr.Reconcile(t.Context(), r.snapshot(*now), []Root{root})
	r.set(101, 1, 9000, "0::/other")
	if a := tr.Handle(t.Context(), observation(101, 1001)); a.Confidence != "unknown" {
		t.Fatal("reused PID matched old task")
	}
	// A delayed unknown cannot be silently promoted by reconciliation.
	tr.Reconcile(t.Context(), r.snapshot(*now), []Root{root})
	for _, alert := range tr.Alerts() {
		if alert.PID == 101 && alert.StartTicks == 1001 && alert.Attribution.Confidence == "matched" {
			t.Fatal("reused PID retry matched")
		}
	}
	r.set(100, 1, 1000, "0::/different")
	tr.Reconcile(t.Context(), r.snapshot(*now), []Root{root})
	if tr.Ready(root.Ref) {
		t.Fatal("stale cgroup path armed attribution")
	}
	restart := New("boot", r, func() time.Time { return *now })
	restart.SetRunning(true)
	if restart.StoreReady("mine") {
		t.Fatal("restart inherited healthy graph")
	}
	r.set(100, 1, 9000, "0::/agent")
	restart.Reconcile(t.Context(), r.snapshot(*now), []Root{root})
	if restart.Ready(root.Ref) {
		t.Fatal("daemon restart accepted reused init PID")
	}
	restart = New("next-boot", r, func() time.Time { return *now })
	restart.SetRunning(true)
	restart.Reconcile(t.Context(), r.snapshot(*now), []Root{root})
	if restart.Ready(root.Ref) {
		t.Fatal("cross-boot root accepted")
	}
}
func TestV1AndSharedCgroupsAreAmbiguous(t *testing.T) {
	tr, r, now, root := trackerFixture(t)
	r.set(100, 1, 1000, "1:cpu:/agent\n2:memory:/agent")
	r.set(101, 100, 1001, "1:cpu:/agent\n2:memory:/agent")
	tr.Reconcile(t.Context(), r.snapshot(*now), []Root{root})
	if tr.StoreReady("mine") || tr.Ready(root.Ref) {
		t.Fatal("v1 hierarchy advertised full attribution")
	}
	if a := tr.Handle(t.Context(), observation(101, 1001)); a.Confidence != "ambiguous" {
		t.Fatalf("v1: %+v", a)
	}
	r.set(102, 100, 1002, "1:cpu:/agent\n2:memory:/outside")
	if a := tr.Handle(t.Context(), observation(102, 1002)); a.Confidence != "ambiguous" || len(a.Candidates) != 1 {
		t.Fatalf("v1 split membership: %+v", a)
	}
	// Two current targets deliberately share a cgroup; namespace/UID evidence
	// would be shared too, so assignment cannot choose between them.
	r.set(100, 1, 1000, "0::/agent")
	r.set(101, 100, 1001, "0::/agent")
	r.set(200, 1, 2000, "0::/agent")
	other := root
	other.Ref = "target-b"
	other.Init = hostproc.Identity{PID: 200, StartTicks: 2000}
	tr.Reconcile(t.Context(), r.snapshot(*now), []Root{root, other})
	if tr.Ready(root.Ref) || tr.Ready(other.Ref) || tr.StoreReady("mine") {
		t.Fatal("overlapping targets advertised unambiguous coverage")
	}
	if a := tr.Handle(t.Context(), observation(101, 1001)); a.Confidence != "ambiguous" || len(a.Candidates) != 2 {
		t.Fatalf("shared cgroup: %+v", a)
	}
}

func TestForkRetryRequiresParentTargetMembership(t *testing.T) {
	tr, r, now, root := trackerFixture(t)
	r.set(200, 1, 2000, "0::/other")
	other := root
	other.Ref = "target-b"
	other.Init = hostproc.Identity{PID: 200, StartTicks: 2000}
	other.CgroupPath = "/other"
	tr.Reconcile(t.Context(), r.snapshot(*now), []Root{root, other})
	r.set(101, 200, 2001, "0::/agent")
	obs := observation(101, 2001)
	obs.Kind = "process.fork"
	obs.ParentPID = 200
	obs.ParentStartTicks = 2000
	obs.SeenAt = *now
	if a := tr.Handle(t.Context(), obs); a.Confidence != "unknown" {
		t.Fatalf("cross-target fork: %+v", a)
	}
	tr.Reconcile(t.Context(), r.snapshot(*now), []Root{root, other})
	if alerts := tr.Alerts(); len(alerts) != 1 || alerts[0].Attribution.Confidence != "unknown" {
		t.Fatal("retry lost the parent target relationship check")
	}
}

func TestHostRootCgroupCannotAdvertiseTargetCoverage(t *testing.T) {
	tr, r, now, root := trackerFixture(t)
	r.set(100, 1, 1000, "0::/")
	root.CgroupPath = "/"
	tr.Reconcile(t.Context(), r.snapshot(*now), []Root{root})
	if tr.Ready(root.Ref) || tr.StoreReady(root.StoreID) {
		t.Fatal("host root cgroup advertised target isolation")
	}
}
func TestLossIncompleteCensusAndHistoryBounds(t *testing.T) {
	tr, r, now, root := trackerFixture(t)
	if !tr.Ready(root.Ref) {
		t.Fatal("initial root not ready")
	}
	*now = now.Add(time.Second)
	tr.Handle(t.Context(), source.Observation{ID: "loss", Kind: "source.loss"})
	if tr.Status().Ready {
		t.Fatal("loss left graph armed")
	}
	old := r.snapshot(now.Add(-time.Second))
	tr.Reconcile(t.Context(), old, []Root{root})
	if tr.Status().Ready {
		t.Fatal("pre-loss census erased gap")
	}
	tr.Reconcile(t.Context(), r.snapshot(*now), []Root{root})
	if !tr.Ready(root.Ref) {
		t.Fatal("fresh reconciliation did not repair gap")
	}
	incomplete := r.snapshot(*now)
	incomplete.Complete = false
	incomplete.Reason = "census task limit reached"
	tr.Reconcile(t.Context(), incomplete, []Root{root})
	if tr.Status().Ready || tr.Status().Reason != incomplete.Reason {
		t.Fatal("incomplete census hidden")
	}
	for i := 0; i < MaxPending+10; i++ {
		tr.Handle(t.Context(), source.Observation{ID: fmt.Sprintf("unknown-%d", i), Kind: "operation"})
	}
	if tr.Status().Pending > MaxPending || tr.Status().PendingDropped < 10 {
		t.Fatal("pending retention is unbounded")
	}
	*now = now.Add(HistoryFor + time.Second)
	if tr.Status().Pending != 0 || tr.Status().Nodes != 0 {
		t.Fatal("expired identity records retained")
	}
}
func TestUnknownEventCanBeRevisitedAfterCensus(t *testing.T) {
	tr, r, now, root := trackerFixture(t)
	obs := observation(101, 1001)
	if a := tr.Handle(t.Context(), obs); a.Confidence != "unknown" {
		t.Fatal("unknown task attributed")
	}
	r.set(101, 100, 1001, "0::/agent")
	tr.Reconcile(t.Context(), r.snapshot(*now), []Root{root})
	alerts := tr.Alerts()
	if len(alerts) != 1 || alerts[0].Attribution.Confidence != "matched" || tr.Status().Pending != 0 {
		t.Fatal("late census did not revisit host alert")
	}
}

func TestPendingByteBudgetAndNodeCapacityDegradeSafely(t *testing.T) {
	tr, r, now, _ := trackerFixture(t)
	obs := observation(0, 0)
	obs.Payload = map[string]string{"raw": strings.Repeat("x", MaxPendingBytes)}
	tr.Handle(t.Context(), obs)
	if h := tr.Status(); h.Pending != 0 || h.PendingDropped != 1 {
		t.Fatalf("oversize unknown evidence retained: %+v", h)
	}
	for pid := 1000; len(tr.nodes) < MaxNodes; pid++ {
		tr.nodes[key{pid, uint64(pid)}] = node{last: *now}
	}
	r.set(101, 100, 1001, "0::/agent")
	if a := tr.Handle(t.Context(), observation(101, 1001)); a.Confidence != "unknown" {
		t.Fatal("dropped graph node yielded a match")
	}
	if h := tr.Status(); h.Ready || h.Nodes > MaxNodes || h.Reason != "identity node limit reached" {
		t.Fatalf("node capacity failure hidden: %+v", h)
	}
}
