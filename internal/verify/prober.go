package verify

import (
	"context"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/hostproc"
)

// Prober is the init-only compatibility boundary for recorded inspect tests.
// Live ProcProber also implements TaskScanner, which supplies bounded scans.
type Prober interface{ Observe(pid int) Host }
type ProcReader interface {
	Identity(int) (hostproc.Identity, error)
	Cgroup(int) (string, error)
	Namespaces(int) (map[string]string, error)
	Credentials(int) (hostproc.Credentials, error)
	Mounts(int) ([]hostproc.MountEntry, error)
	UIDMap(int) (string, error)
	TaskPIDs(context.Context) ([]int, error)
}
type ProcProber struct {
	Reader ProcReader
	census *ProcCensus
}

func (p ProcProber) reader() ProcReader {
	if p.Reader != nil {
		return p.Reader
	}
	return hostproc.Reader{}
}

type StaticProber struct{ H Host }

func (s StaticProber) Observe(int) Host { return s.H }

func (p ProcProber) hostReference() (map[string]string, string, error) {
	ns, err := p.reader().Namespaces(1)
	if err == nil {
		return ns, "pid-1", nil
	}
	// A fixture root has no meaningful reference to this process.
	if p.Reader != nil {
		return nil, "", err
	}
	ns, err = p.reader().Namespaces(os.Getpid())
	return ns, "monitor-process", err
}
func (p ProcProber) Observe(pid int) Host {
	ns, via, err := p.hostReference()
	h := p.observe(context.Background(), pid)
	h.HostNamespaces, h.HostReference = ns, via
	if err != nil && h.Reason == "" {
		h.Reason = "host namespaces: " + err.Error()
	}
	return h
}
func (p ProcProber) observe(ctx context.Context, pid int) Host {
	h := Host{Available: true}
	fail := func(what string, err error) {
		if err != nil && h.Reason == "" {
			h.Reason = what + ": " + err.Error()
		}
	}
	if ctx.Err() != nil {
		return Host{Reason: ctx.Err().Error()}
	}
	h.Namespaces, _ = p.reader().Namespaces(pid)
	if len(h.Namespaces) != 7 {
		fail("namespaces", fmt.Errorf("some namespace links unreadable"))
	}
	if ctx.Err() != nil {
		return Host{Reason: ctx.Err().Error()}
	}
	if creds, err := p.reader().Credentials(pid); err == nil {
		h.Credentials = &creds
	} else {
		fail("credentials", err)
	}
	if ctx.Err() != nil {
		return Host{Reason: ctx.Err().Error()}
	}
	var err error
	h.Mounts, err = p.reader().Mounts(pid)
	fail("mounts", err)
	if len(h.Mounts) == 0 {
		fail("mounts", fmt.Errorf("empty mount table"))
	}
	if ctx.Err() != nil {
		return Host{Reason: ctx.Err().Error()}
	}
	h.UIDMap, err = p.reader().UIDMap(pid)
	fail("uid map", err)
	h.Cgroup, err = p.reader().Cgroup(pid)
	fail("cgroup", err)
	if h.Namespaces == nil && h.Credentials == nil && h.Mounts == nil {
		h.Available = false
	}
	return h
}

// TaskScanner must honor context cancellation and bound its output. No task
// fields may be returned as attributed without checking PID/start-time both
// before and after the reads. Cross-scan lineage is a separate event tracker.
type TaskScanner interface {
	Scan(context.Context, engine.State) TaskScan
}
type Task struct {
	Identity hostproc.Identity
	Host     Host
}
type TaskScan struct {
	Census           *ProcCensus
	CensusStale      bool
	TaskCount        int
	Init             hostproc.Identity
	Tasks            []Task
	Unreadable       []TaskFailure
	CensusUnreadable int
	Scope            string
	Reason           string
}
type TaskFailure struct {
	Identity hostproc.Identity
	Reason   string
}

const MaxScanTasks = 1024
const MaxScanBytes = 16 << 20

func (p ProcProber) Scan(ctx context.Context, st engine.State) TaskScan {
	out := TaskScan{Scope: "cgroup_and_live_descendants"}
	failureIndexes := map[[2]uint64]int{}
	fail := func(id hostproc.Identity, err error) {
		key := [2]uint64{uint64(id.PID), id.StartTicks}
		if index, ok := failureIndexes[key]; ok {
			out.Unreadable[index].Reason += "; " + err.Error()
			return
		}
		failureIndexes[key] = len(out.Unreadable)
		out.Unreadable = append(out.Unreadable, TaskFailure{id, err.Error()})
	}
	census := p.census
	if census == nil {
		census = p.CaptureCensus(ctx)
	}
	out.Census = census
	out.CensusUnreadable = census.Unreadable
	out.Reason = census.Reason
	if census.expired(time.Now()) {
		out.CensusStale = true
		out.Reason = "proc census expired before target scan"
		return out
	}
	init, err := p.reader().Identity(st.PID)
	if err != nil {
		fail(hostproc.Identity{PID: st.PID}, err)
		return out
	}
	out.Init = init
	cg, err := p.reader().Cgroup(st.PID)
	if err != nil {
		fail(init, err)
		return out
	}
	if st.CgroupPath != "" && !hostproc.HasCgroupPath(cg, st.CgroupPath) {
		fail(init, fmt.Errorf("init cgroup disagrees with inspected target"))
		return out
	}
	ns, via, hostErr := p.hostReference()
	candidates := census.tasks
	anchor, ok := candidates[init.PID]
	if !ok {
		fail(init, fmt.Errorf("init absent from shared census; task started later or census unreadable"))
		return out
	}
	if !init.Same(anchor.id) || init.PPID != anchor.id.PPID || cg != anchor.cgroup {
		fail(anchor.id, fmt.Errorf("init PID reused or membership changed since census"))
		return out
	}
	selected := census.members(ctx, cg)
	selected[init.PID] = true
	// Follow only live parents rooted in the captured init identity, not every
	// child of a cgroup sibling. Start-time ordering rejects reused parents.
	lineage := map[int]bool{init.PID: true}
	children := census.children
	queue := []int{init.PID}
	for index := 0; index < len(queue); index++ {
		parent := candidates[queue[index]].id
		for _, pid := range children[parent.PID] {
			if !lineage[pid] && parent.StartTicks <= candidates[pid].id.StartTicks {
				lineage[pid] = true
				selected[pid] = true
				queue = append(queue, pid)
			}
		}
		if ctx.Err() != nil {
			out.Reason = ctx.Err().Error()
			return out
		}
	}
	// Anchor and all parent links must still refer to their census identities.
	for pid := range lineage {
		if ctx.Err() != nil {
			out.Reason = ctx.Err().Error()
			return out
		}
		c := candidates[pid]
		after, err := p.reader().Identity(pid)
		if err != nil || !after.Same(c.id) || after.PPID != c.id.PPID {
			fail(c.id, fmt.Errorf("lineage changed during census"))
			if pid == init.PID {
				out.Tasks = nil
				return out
			}
			delete(lineage, pid)
		}
	}
	// Sorted census makes limits and results deterministic; init is always first.
	ordered := []int{init.PID}
	for pid := range selected {
		if pid != init.PID {
			ordered = append(ordered, pid)
		}
	}
	sort.Ints(ordered[1:])
	out.TaskCount = len(ordered)
	scanBytes := 0
	for _, pid := range ordered {
		if ctx.Err() != nil {
			out.Reason = ctx.Err().Error()
			break
		}
		if len(out.Tasks)+len(out.Unreadable) >= MaxScanTasks {
			out.Reason = "attributable task limit reached"
			break
		}
		c, ok := candidates[pid]
		if !ok {
			continue
		}
		// A non-member descendant is usable only while every live parent link is
		// stable. No remembered PPID association survives a census.
		if !hostproc.InCgroup(c.cgroup, cg) && pid != init.PID {
			valid := liveLineage(pid, init.PID, lineage, candidates)
			if !valid {
				fail(c.id, fmt.Errorf("descendant lineage no longer verifiable"))
				continue
			}
		}
		before, err := p.reader().Identity(pid)
		if err != nil || !before.Same(c.id) || before.PPID != c.id.PPID {
			fail(c.id, fmt.Errorf("PID reused or task changed before observation"))
			continue
		}
		h := p.observe(ctx, pid)
		scanBytes += len(h.UIDMap) + len(h.Cgroup)
		for _, m := range h.Mounts {
			scanBytes += len(m.Source) + len(m.Target) + len(m.FSType)
			for _, option := range m.Options {
				scanBytes += len(option)
			}
			for _, option := range m.SuperOptions {
				scanBytes += len(option)
			}
		}
		if scanBytes > MaxScanBytes {
			out.Reason = "task observation byte limit reached"
			break
		}
		h.HostNamespaces, h.HostReference = ns, via
		if hostErr != nil && h.Reason == "" {
			h.Reason = "host namespaces: " + hostErr.Error()
		}
		if len(ns) != 7 && h.Reason == "" {
			h.Reason = "host namespace reference incomplete"
		}
		after, err := p.reader().Identity(pid)
		if err != nil || !after.Same(before) || after.PPID != before.PPID || h.Cgroup != c.cgroup {
			fail(c.id, fmt.Errorf("PID reused or task moved during observation"))
			continue
		}
		if h.Reason != "" {
			fail(c.id, fmt.Errorf("%s", h.Reason))
		}
		out.Tasks = append(out.Tasks, Task{before, h})
	}
	// Recheck live parent links after observation too. A reused/moved parent
	// invalidates any descendant outside the cgroup, even if its own PID held.
	for pid := range lineage {
		if ctx.Err() != nil {
			out.Reason = ctx.Err().Error()
			break
		}
		c := candidates[pid]
		after, err := p.reader().Identity(pid)
		if err != nil || !after.Same(c.id) || after.PPID != c.id.PPID {
			delete(lineage, pid)
		}
	}
	kept := out.Tasks[:0]
	for _, task := range out.Tasks {
		valid := true
		if task.Identity.PID != init.PID && !hostproc.InCgroup(task.Host.Cgroup, cg) {
			valid = liveLineage(task.Identity.PID, init.PID, lineage, candidates)
		}
		if valid {
			kept = append(kept, task)
		} else {
			fail(task.Identity, fmt.Errorf("live parent identity changed during scan"))
		}
	}
	out.Tasks = kept
	after, err := p.reader().Identity(init.PID)
	finalCG, cgErr := p.reader().Cgroup(init.PID)
	if err != nil || !after.Same(init) || cgErr != nil || finalCG != cg {
		out.Tasks = nil
		fail(init, fmt.Errorf("init identity or cgroup changed during scan"))
	}
	if census.expired(time.Now()) {
		out.Tasks = nil
		out.CensusStale = true
		out.Reason = "proc census expired during target scan"
	}
	return out
}

// At most the bounded census size of links can belong to a live chain. This
// bound also terminates malformed/cyclic PPID hints without kernel assumptions.
func liveLineage(pid, init int, lineage map[int]bool, candidates map[int]censusTask) bool {
	for hops := 0; hops <= hostproc.MaxCensusTasks; hops++ {
		if pid == init {
			return lineage[init]
		}
		c, ok := candidates[pid]
		if !ok || !lineage[pid] {
			return false
		}
		pid = c.id.PPID
	}
	return false
}
