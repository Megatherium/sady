package verify

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/finding"
	"github.com/sloth/sady/internal/hostproc"
)

func procFixture(t *testing.T) (hostproc.Reader, engine.State) {
	t.Helper()
	r := hostproc.Reader{Root: t.TempDir()}
	fixtureTask(t, r, 1, 0, 1, "/", "host")
	fixtureTask(t, r, 100, 1, 1000, "/agent", "private")
	st := hardenedState()
	st.PID = 100
	st.CgroupPath = "/agent"
	st.StartedAt = time.Unix(100, 0)
	return r, st
}
func fixtureWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}
func fixtureStat(pid, ppid int, ticks uint64) string {
	fields := make([]string, 20)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0] = "S"
	fields[1] = strconv.Itoa(ppid)
	fields[19] = strconv.FormatUint(ticks, 10)
	return fmt.Sprintf("%d (task with ) parens) %s\n", pid, strings.Join(fields, " "))
}
func fixtureTask(t *testing.T, r hostproc.Reader, pid, ppid int, ticks uint64, cgroup, ns string) {
	t.Helper()
	dir := filepath.Join(r.Root, strconv.Itoa(pid))
	if err := os.MkdirAll(filepath.Join(dir, "task", strconv.Itoa(pid)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "ns"), 0700); err != nil {
		t.Fatal(err)
	}
	fixtureWrite(t, filepath.Join(dir, "stat"), fixtureStat(pid, ppid, ticks))
	fixtureWrite(t, filepath.Join(dir, "cgroup"), "0::"+cgroup+"\n")
	fixtureWrite(t, filepath.Join(dir, "status"), "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n")
	fixtureWrite(t, filepath.Join(dir, "uid_map"), "0 1000 65536\n")
	fixtureWrite(t, filepath.Join(dir, "mounts"), "overlay / overlay ro 0 0\nproc /proc proc rw,nosuid 0 0\n")
	for _, name := range []string{"mnt", "pid", "net", "user", "uts", "ipc", "cgroup"} {
		if err := os.Symlink(ns+":"+name, filepath.Join(dir, "ns", name)); err != nil {
			t.Fatal(err)
		}
	}
}
func TestAllTaskSnapshotSeesChildrenAndThreads(t *testing.T) {
	r, st := procFixture(t)
	fixtureTask(t, r, 101, 100, 1001, "/agent/sub", "private")
	fixtureTask(t, r, 102, 100, 1002, "/escaped", "private")
	fixtureTask(t, r, 103, 1, 1003, "/agent-other", "host") // not attributable
	// A thread need not have the leader as PPID. Census its task directory.
	fixtureTask(t, r, 104, 1, 1004, "/agent", "private")
	if err := os.Mkdir(filepath.Join(r.Root, "100", "task", "104"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(r.Root, "104", "ns", "mnt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("host:mnt", filepath.Join(r.Root, "104", "ns", "mnt")); err != nil {
		t.Fatal(err)
	}
	fixtureWrite(t, filepath.Join(r.Root, "102", "uid_map"), "0 2000 65536\n")
	v := New().WithProber(ProcProber{Reader: r})
	rep := NewRecord().Verify(t.Context(), v, testSpec(t), st, time.Unix(200, 0))
	if rep.Scan.TaskCount != 4 || !rep.Scan.Complete || !rep.Scan.IdentityVerified {
		t.Fatalf("scan: %+v", rep.Scan)
	}
	if !hasFinding(rep.Findings, CheckHostNamespaceLeak.Name(), finding.Critical) || !hasFinding(rep.Findings, CheckUIDMapping.Name(), finding.High) {
		t.Fatalf("missed child/thread boundary drift: %+v", rep.Findings)
	}
	for _, f := range rep.Findings {
		if f.Check == CheckHostNamespaceLeak.Name() && f.Evidence["host_pid"] != "104" {
			t.Fatalf("wrong task: %+v", f)
		}
	}
	if rep.Scan.BaselineTrust != PostStartTrust || !rep.Scan.BaselineCapturedAt.Equal(time.Unix(200, 0)) {
		t.Fatal("capture lacks honest provenance")
	}
}
func TestPerTargetBaselineIsolationAndCopy(t *testing.T) {
	r, st := procFixture(t)
	v := New().WithProber(ProcProber{Reader: r})
	a, b := NewRecord(), NewRecord()
	fixtureWrite(t, filepath.Join(r.Root, "100", "mounts"), "overlay / overlay ro 0 0\ntmpfs /earlier tmpfs rw 0 0\n")
	a.Verify(t.Context(), v, testSpec(t), st, time.Unix(200, 0))
	exported := a.State()
	exported.Baseline.Mounts["/fake"] = hostproc.MountEntry{Target: "/fake"}
	exported.Baseline.Mounts["/earlier"].Options[0] = "ro"
	if _, ok := a.State().Baseline.Mounts["/fake"]; ok || a.State().Baseline.Mounts["/earlier"].Options[0] != "rw" {
		t.Fatal("baseline alias leaked")
	}
	fixtureWrite(t, filepath.Join(r.Root, "100", "mounts"), "overlay / overlay ro 0 0\n")
	st.ID = "second"
	b.Verify(t.Context(), v, testSpec(t), st, time.Unix(210, 0))
	fixtureWrite(t, filepath.Join(r.Root, "100", "mounts"), "overlay / overlay ro 0 0\ntmpfs /earlier tmpfs rw 0 0\n")
	rep := b.Verify(t.Context(), v, testSpec(t), st, time.Unix(220, 0))
	if !hasFinding(rep.Findings, CheckMountDrift.Name(), finding.High) {
		t.Fatal("another target's baseline hid drift")
	}
	if b.State().Baseline.CapturedAt.Equal(a.State().Baseline.CapturedAt) {
		t.Fatal("shared target capture")
	}
	// Reusing a record for a different incarnation must refuse rather than
	// silently comparing it against another target's mounts.
	st.ID = "third"
	if rep := b.Verify(t.Context(), v, testSpec(t), st, time.Unix(230, 0)); rep.Scan.Complete || rep.Scan.Reason == "" {
		t.Fatal("record accepted another incarnation")
	}
}
func TestUnreadableAndPIDReuseRetainLastSuccess(t *testing.T) {
	r, st := procFixture(t)
	v := New().WithProber(ProcProber{Reader: r})
	record := NewRecord()
	now := time.Unix(200, 0)
	rep := record.Verify(t.Context(), v, testSpec(t), st, now)
	if !rep.Scan.Complete {
		t.Fatalf("initial scan failed: %+v", rep.Scan)
	}
	fixtureTask(t, r, 101, 100, 1001, "/agent", "private")
	fixtureWrite(t, filepath.Join(r.Root, "101", "status"), "Uid:\t1000\n")
	rep = record.Verify(t.Context(), v, testSpec(t), st, now.Add(time.Second))
	if rep.Scan.Complete || rep.Scan.UnreadableTasks != 1 || !rep.Scan.LastSuccess.Equal(now) {
		t.Fatalf("bad unreadable health: %+v", rep.Scan)
	}
	if hasFinding(rep.Findings, CheckHostCredentials.Name(), finding.Critical) {
		t.Fatal("partial credentials invented host root")
	}
	fixtureWrite(t, filepath.Join(r.Root, "100", "stat"), fixtureStat(100, 1, 9000))
	rep = record.Verify(t.Context(), v, testSpec(t), st, now.Add(2*time.Second))
	if rep.Scan.Complete || rep.Scan.IdentityVerified || !strings.Contains(rep.Scan.Reason, "PID reuse") || !rep.Scan.LastSuccess.Equal(now) {
		t.Fatalf("reuse: %+v", rep.Scan)
	}
	if hasFinding(rep.Findings, CheckHostNamespaceLeak.Name(), finding.Critical) {
		t.Fatal("reused init authorized unrelated task findings")
	}
}

type duringReadReuse struct {
	hostproc.Reader
	reused bool
}

func (r *duringReadReuse) Mounts(pid int) ([]hostproc.MountEntry, error) {
	mounts, err := r.Reader.Mounts(pid)
	if pid == 101 && !r.reused {
		r.reused = true
		err = os.WriteFile(filepath.Join(r.Root, "101", "stat"), []byte(fixtureStat(101, 100, 9999)), 0600)
	}
	return mounts, err
}
func TestPIDReuseDuringReadsDiscardsTaskFacts(t *testing.T) {
	r, st := procFixture(t)
	fixtureTask(t, r, 101, 100, 1001, "/agent", "host")
	rep := NewRecord().Verify(t.Context(), New().WithProber(ProcProber{Reader: &duringReadReuse{Reader: r}}), testSpec(t), st, time.Now())
	if rep.Scan.Complete || rep.Scan.UnreadableTasks < 1 {
		t.Fatalf("lost read race: %+v", rep.Scan)
	}
	if hasFinding(rep.Findings, CheckHostNamespaceLeak.Name(), finding.Critical) {
		t.Fatal("stale PID facts passed through verifier")
	}
}

type waitingReader struct{ hostproc.Reader }

func (r waitingReader) TaskPIDs(ctx context.Context) ([]int, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func TestScanDeadlineIsReported(t *testing.T) {
	r, st := procFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	rep := NewRecord().Verify(ctx, New().WithProber(ProcProber{Reader: waitingReader{r}}), testSpec(t), st, time.Now())
	if !rep.Scan.TimedOut || rep.Scan.Complete || !rep.Scan.LastSuccess.IsZero() {
		t.Fatalf("deadline: %+v", rep.Scan)
	}
}
