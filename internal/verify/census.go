package verify

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sloth/sady/internal/hostproc"
)

const CensusMaxAge = 3 * time.Second
const MaxCensusBytes = 32 << 20

type censusTask struct {
	id     hostproc.Identity
	cgroup string
}
type cgroupIndex struct {
	paths   []string
	members map[string][]int
}

// ProcCensus is an immutable host census shared by one scheduler batch. Only
// proc membership hints are cached; each target still rechecks identities,
// lineage and cgroups around its own field reads. Its lifetime is bounded
// from completion, with a separate bounded capture budget.
type ProcCensus struct {
	StartedAt  time.Time
	CapturedAt time.Time
	ValidUntil time.Time
	TimedOut   bool
	Reason     string
	Unreadable int
	tasks      map[int]censusTask
	children   map[int][]int
	cgroups    map[string]*cgroupIndex
}

// Processes returns detached hints for independent identity reconciliation.
// These are census-time candidates, not proof of current task membership.
func (c *ProcCensus) Processes() []hostproc.Process {
	out := make([]hostproc.Process, 0, len(c.tasks))
	for _, task := range c.tasks {
		out = append(out, hostproc.Process{Identity: task.id, Cgroup: task.cgroup})
	}
	return out
}

// CensusProber lets a host scheduler capture once and hand the same immutable
// snapshot to all target workers dispatched in its tick.
type CensusProber interface {
	CaptureCensus(context.Context) *ProcCensus
	WithCensus(*ProcCensus) Prober
}

func (p ProcProber) WithCensus(c *ProcCensus) Prober { p.census = c; return p }
func (p ProcProber) CaptureCensus(ctx context.Context) *ProcCensus {
	ctx, cancel := context.WithTimeout(ctx, ScanTimeout)
	defer cancel()
	c := &ProcCensus{StartedAt: time.Now(), tasks: map[int]censusTask{}, children: map[int][]int{}, cgroups: map[string]*cgroupIndex{}}
	pids, err := p.reader().TaskPIDs(ctx)
	if err != nil {
		c.Unreadable++
		c.Reason = "census enumeration: " + err.Error()
	}
	bytes := 0
	for _, pid := range pids {
		if ctx.Err() != nil {
			break
		}
		if len(c.tasks) >= hostproc.MaxCensusTasks {
			c.Reason = "census task limit reached"
			break
		}
		id, err := p.reader().Identity(pid)
		if err != nil {
			c.Unreadable++
			if c.Reason == "" {
				c.Reason = fmt.Sprintf("census identity for PID %d: %v", pid, err)
			}
			continue
		}
		cg, err := p.reader().Cgroup(pid)
		if err != nil {
			c.Unreadable++
			if c.Reason == "" {
				c.Reason = fmt.Sprintf("census cgroup for PID %d: %v", pid, err)
			}
			continue
		}
		bytes += len(cg)
		if bytes > MaxCensusBytes {
			c.Reason = "census cgroup byte limit reached"
			break
		}
		c.tasks[pid] = censusTask{id, cg}
		c.children[id.PPID] = append(c.children[id.PPID], pid)
		for _, line := range strings.Split(cg, "\n") {
			fields := strings.SplitN(line, ":", 3)
			if len(fields) != 3 {
				c.Unreadable++
				if c.Reason == "" {
					c.Reason = "invalid census cgroup record"
				}
				continue
			}
			key := fields[0] + ":" + fields[1]
			index := c.cgroups[key]
			if index == nil {
				index = &cgroupIndex{members: map[string][]int{}}
				c.cgroups[key] = index
			}
			index.members[fields[2]] = append(index.members[fields[2]], pid)
		}
	}
	for _, index := range c.cgroups {
		for path := range index.members {
			index.paths = append(index.paths, path)
		}
		sort.Strings(index.paths)
	}
	c.CapturedAt = time.Now()
	c.ValidUntil = c.CapturedAt.Add(CensusMaxAge)
	if ctx.Err() != nil {
		c.TimedOut = ctx.Err() == context.DeadlineExceeded
		c.Reason = "census capture: " + ctx.Err().Error()
	}
	return c
}
func (c *ProcCensus) expired(now time.Time) bool {
	return c.CapturedAt.IsZero() || now.Before(c.CapturedAt) || !now.Before(c.ValidUntil)
}

// members uses a sorted path index rather than walking every host task per
// target. Additional v1 controllers are checked only for selected candidates.
func (c *ProcCensus) members(ctx context.Context, reference string) map[int]bool {
	selected := map[int]bool{}
	for _, line := range strings.Split(reference, "\n") {
		q := strings.SplitN(line, ":", 3)
		if len(q) != 3 {
			continue
		}
		path := strings.TrimSuffix(q[2], "/")
		if path == "" {
			continue
		}
		index := c.cgroups[q[0]+":"+q[1]]
		if index == nil {
			return selected
		}
		add := func(pids []int) {
			for _, pid := range pids {
				if ctx.Err() != nil {
					return
				}
				if hostproc.InCgroup(c.tasks[pid].cgroup, reference) {
					selected[pid] = true
				}
			}
		}
		add(index.members[path])
		prefix := path + "/"
		for i := sort.SearchStrings(index.paths, prefix); i < len(index.paths) && strings.HasPrefix(index.paths[i], prefix); i++ {
			if ctx.Err() != nil {
				break
			}
			add(index.members[index.paths[i]])
		}
		return selected
	}
	return selected
}
