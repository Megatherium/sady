package verify

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sloth/sady/internal/finding"
	"github.com/sloth/sady/internal/hostproc"
)

type censusReader struct {
	count        int
	enumerations atomic.Int64
	identities   atomic.Int64
	cgroups      atomic.Int64
	badPID       int
}

func (r *censusReader) TaskPIDs(context.Context) ([]int, error) {
	r.enumerations.Add(1)
	out := make([]int, r.count)
	for i := range out {
		out[i] = i + 1
	}
	return out, nil
}
func (r *censusReader) Identity(pid int) (hostproc.Identity, error) {
	r.identities.Add(1)
	if pid == r.badPID {
		return hostproc.Identity{}, fmt.Errorf("unreadable recorded task")
	}
	ppid := 1
	if pid == 1 {
		ppid = 0
	}
	return hostproc.Identity{PID: pid, PPID: ppid, StartTicks: uint64(pid)}, nil
}
func (r *censusReader) Cgroup(pid int) (string, error) {
	r.cgroups.Add(1)
	if pid == 2 || pid == 3 {
		return fmt.Sprintf("0::/target/%d", pid), nil
	}
	return "0::/host", nil
}
func (*censusReader) Namespaces(pid int) (map[string]string, error) {
	out := map[string]string{}
	for _, ns := range []string{"mnt", "pid", "net", "user", "uts", "ipc", "cgroup"} {
		out[ns] = fmt.Sprintf("%d:%s", pid, ns)
	}
	return out, nil
}
func (*censusReader) Credentials(int) (hostproc.Credentials, error) {
	return hostproc.Credentials{UIDs: [4]int{1000, 1000, 1000, 1000}}, nil
}
func (*censusReader) Mounts(int) ([]hostproc.MountEntry, error) {
	return []hostproc.MountEntry{{Target: "/", Source: "overlay", FSType: "overlay"}}, nil
}
func (*censusReader) UIDMap(int) (string, error) { return "0 1000 65536", nil }

func TestSharedCensusAtHostCapDoesNotRereadHostPerTarget(t *testing.T) {
	reader := &censusReader{count: hostproc.MaxCensusTasks}
	p := ProcProber{Reader: reader}
	c := p.CaptureCensus(t.Context())
	if c.Reason != "" || c.Unreadable != 0 || len(c.tasks) != hostproc.MaxCensusTasks {
		t.Fatalf("census cap: %+v", c)
	}
	reads := reader.identities.Load()
	cgReads := reader.cgroups.Load()
	for _, pid := range []int{2, 3} {
		st := hardenedState()
		st.PID = pid
		st.CgroupPath = fmt.Sprintf("/target/%d", pid)
		rep := NewRecord().Verify(t.Context(), New().WithProber(p.WithCensus(c)), testSpec(t), st, time.Now())
		if !rep.Scan.Complete || rep.Scan.TaskCount != 1 || !rep.Scan.CensusCapturedAt.Equal(c.CapturedAt) {
			t.Fatalf("target %d: %+v", pid, rep.Scan)
		}
	}
	if reader.enumerations.Load() != 1 || reader.identities.Load()-reads > 20 || reader.cgroups.Load()-cgReads > 10 {
		t.Fatalf("host reads amplified: enumerations=%d identities=%d cgroups=%d", reader.enumerations.Load(), reader.identities.Load()-reads, reader.cgroups.Load()-cgReads)
	}
}
func TestSharedCensusRetainsFreshnessAndIncompleteReason(t *testing.T) {
	reader := &censusReader{count: 8, badPID: 5}
	p := ProcProber{Reader: reader}
	c := p.CaptureCensus(t.Context())
	st := hardenedState()
	st.PID = 2
	st.CgroupPath = "/target/2"
	record := NewRecord()
	v := New().WithProber(p.WithCensus(c))
	rep := record.Verify(t.Context(), v, testSpec(t), st, time.Now())
	if rep.Scan.Complete || rep.Scan.CensusUnreadable != 1 || rep.Scan.CensusReason == "" || rep.Scan.CensusValidUntil.IsZero() {
		t.Fatalf("incomplete census lost: %+v", rep.Scan)
	}
	c.ValidUntil = time.Now().Add(-time.Second)
	rep = record.Verify(t.Context(), v, testSpec(t), st, time.Now())
	if rep.Scan.Complete || !rep.Scan.CensusStale || rep.Scan.Reason != "proc census expired before target scan" {
		t.Fatalf("stale census lost: %+v", rep.Scan)
	}
}
func TestSharedCensusRejectsInitAndChildReuse(t *testing.T) {
	reader, st := procFixture(t)
	fixtureTask(t, reader, 101, 100, 1001, "/agent", "host")
	p := ProcProber{Reader: reader}
	c := p.CaptureCensus(t.Context())
	fixtureWrite(t, reader.Root+"/101/stat", fixtureStat(101, 100, 9999))
	rep := NewRecord().Verify(t.Context(), New().WithProber(p.WithCensus(c)), testSpec(t), st, time.Now())
	if rep.Scan.Complete || rep.Scan.UnreadableTasks != 1 || hasFinding(rep.Findings, CheckHostNamespaceLeak.Name(), finding.Critical) {
		t.Fatalf("shared snapshot authorized reused child: %+v", rep)
	}
	fixtureWrite(t, reader.Root+"/100/stat", fixtureStat(100, 1, 9000))
	rep = NewRecord().Verify(t.Context(), New().WithProber(p.WithCensus(c)), testSpec(t), st, time.Now())
	if rep.Scan.Complete || rep.Scan.IdentityVerified {
		t.Fatal("shared snapshot authorized reused init")
	}
}
func TestLineageCycleHasLocalHopBound(t *testing.T) {
	tasks := map[int]censusTask{2: {id: hostproc.Identity{PID: 2, PPID: 3}}, 3: {id: hostproc.Identity{PID: 3, PPID: 2}}}
	if liveLineage(2, 1, map[int]bool{1: true, 2: true, 3: true}, tasks) {
		t.Fatal("cyclic parent hints accepted")
	}
}
func TestUIDMappingDriftIsAggregatedAndIncarnationReasonSurvives(t *testing.T) {
	reader, st := procFixture(t)
	for _, pid := range []int{101, 102} {
		fixtureTask(t, reader, pid, 100, uint64(pid+1000), "/agent", "private")
		fixtureWrite(t, fmt.Sprintf("%s/%d/uid_map", reader.Root, pid), "0 2000 65536\n")
	}
	record := NewRecord()
	v := New().WithProber(ProcProber{Reader: reader})
	rep := record.Verify(t.Context(), v, testSpec(t), st, time.Now())
	count := 0
	for _, f := range rep.Findings {
		if f.Check == CheckUIDMapping.Name() && f.Severity == finding.High {
			count++
			if f.Evidence["task_count"] != "2" || f.Resource != "uid_map" {
				t.Fatalf("missing aggregate: %+v", f)
			}
		}
	}
	if count != 1 {
		t.Fatalf("got %d UID drift findings", count)
	}
	st.ID = "another incarnation"
	rep = record.Verify(t.Context(), v, testSpec(t), st, time.Now())
	if rep.Scan.Reason != "target incarnation differs from this polling record" {
		t.Fatalf("wrong mismatch reason: %+v", rep.Scan)
	}
}
