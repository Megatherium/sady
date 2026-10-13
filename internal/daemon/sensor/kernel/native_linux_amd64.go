//go:build linux && amd64

package kernel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/sloth/sady/internal/hostproc"
	"golang.org/x/sys/unix"
)

type nativeBackend struct{}

func (nativeBackend) Clock() (ClockSample, error) {
	var t unix.Timespec
	before := time.Now()
	err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &t)
	after := time.Now()
	return ClockSample{BootNS: uint64(t.Nano()), Wall: before.Add(after.Sub(before) / 2)}, err
}
func (nativeBackend) Probe(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var header = unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	if err := unix.Capget(&header, &caps[0]); err != nil {
		return err
	}
	effective := uint64(caps[0].Effective) | uint64(caps[1].Effective)<<32
	if effective&(1<<unix.CAP_SYS_ADMIN) == 0 && effective&((1<<unix.CAP_BPF)|(1<<unix.CAP_PERFMON)) != ((1<<unix.CAP_BPF)|(1<<unix.CAP_PERFMON)) {
		return errors.New("native adapter requires CAP_BPF and CAP_PERFMON, or CAP_SYS_ADMIN")
	}
	// Kernel PIDs and clock ticks must use the host proc view. Namespaced daemon
	// deployments are unsupported; the attachment witness also verifies this.
	for _, ns := range []string{"pid", "mnt", "time"} {
		own, err := os.Readlink("/proc/self/ns/" + ns)
		if err != nil {
			return err
		}
		init, err := os.Readlink("/proc/1/ns/" + ns)
		if err != nil {
			return err
		}
		if own != init {
			return fmt.Errorf("native adapter needs host %s namespace", ns)
		}
	}
	var fs unix.Statfs_t
	if err := unix.Statfs("/sys/fs/cgroup", &fs); err != nil {
		return err
	}
	if fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return errors.New("native adapter requires host cgroup v2")
	}
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return fmt.Errorf("native adapter requires readable kernel BTF: %w", err)
	}
	// numbers[level] uses the stable upid array stride; refuse another layout.
	var upid *btf.Struct
	if err := spec.TypeByName("upid", &upid); err != nil || upid.Size != 16 {
		return errors.New("unsupported kernel PID namespace array layout")
	}
	return ctx.Err()
}

type nativeTransport struct {
	objects       nativeObjects
	links         []link.Link
	reader        *ringbuf.Reader
	once          sync.Once
	closeErr      error
	witnessMu     sync.Mutex
	witnessTasks  map[uint32]witnessIdentity
	witnessObject nativeObject
}

type witnessIdentity struct {
	startTicks, cgroup uint64
	child              bool
}

func (nativeBackend) Open(ctx context.Context) (Transport, error) {
	if err := (nativeBackend{}).Probe(ctx); err != nil {
		return nil, err
	}
	spec, err := loadNative()
	if err != nil {
		return nil, err
	}
	if err = spec.Variables["probe_pid"].Set(uint32(os.Getpid())); err != nil {
		return nil, err
	}
	t := &nativeTransport{}
	if err = spec.LoadAndAssign(&t.objects, nil); err != nil {
		return nil, fmt.Errorf("load native CO-RE programs: %w", err)
	}
	fail := func(err error) (Transport, error) { _ = t.Close(); return nil, err }
	for id := range syscallNames {
		if id == 39 {
			continue
		}
		key, value := uint32(id), uint32(1)
		if err = t.objects.Calls.Update(key, value, ebpf.UpdateAny); err != nil {
			return fail(err)
		}
	}
	for _, attachment := range []struct {
		name string
		p    *ebpf.Program
	}{
		{"sched_process_fork", t.objects.OnFork}, {"sched_process_exec", t.objects.OnExec}, {"sched_process_exit", t.objects.OnExit}, {"sys_enter", t.objects.OnEnter},
	} {
		if err = ctx.Err(); err != nil {
			return fail(err)
		}
		l, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: attachment.name, Program: attachment.p})
		if err != nil {
			return fail(fmt.Errorf("attach %s: %w", attachment.name, err))
		}
		t.links = append(t.links, l)
	}
	l, err := link.Tracepoint("raw_syscalls", "sys_exit", t.objects.OnReturn, nil)
	if err != nil {
		return fail(fmt.Errorf("attach syscall return: %w", err))
	}
	t.links = append(t.links, l)
	l, err = link.AttachTracing(link.TracingOptions{Program: t.objects.OnOpen})
	if err != nil {
		return fail(fmt.Errorf("attach resolved-object hook: %w", err))
	}
	t.links = append(t.links, l)
	l, err = link.AttachTracing(link.TracingOptions{Program: t.objects.OnOpenDone})
	if err != nil {
		return fail(fmt.Errorf("attach completed-open hook: %w", err))
	}
	t.links = append(t.links, l)
	t.reader, err = ringbuf.NewReader(t.objects.Events)
	if err != nil {
		return fail(err)
	}
	return t, nil
}
func (t *nativeTransport) Read() ([]byte, error) {
	t.reader.SetDeadline(time.Now().Add(100 * time.Millisecond))
	r, err := t.reader.Read()
	return r.RawSample, err
}
func (t *nativeTransport) Loss() (uint64, error) {
	counters, err := t.LossCounters()
	return counters.Evidence + counters.Compat, err
}
func (t *nativeTransport) LossCounters() (LossCounters, error) {
	var counters LossCounters
	for key := uint32(0); key < 4; key++ {
		var values []uint64
		if err := t.objects.Losses.Lookup(key, &values); err != nil {
			return counters, err
		}
		for _, v := range values {
			if key == 3 {
				counters.Compat += v
			} else {
				counters.Evidence += v
			}
		}
	}
	return counters, nil
}
func (t *nativeTransport) Close() error {
	t.once.Do(func() {
		if t.reader != nil {
			t.closeErr = errors.Join(t.closeErr, t.reader.Close())
		}
		for _, l := range t.links {
			t.closeErr = errors.Join(t.closeErr, l.Close())
		}
		t.closeErr = errors.Join(t.closeErr, t.objects.Close())
	})
	return t.closeErr
}

// Verify exercises every attached path. A child remains alive while its fork
// and exec records are compared with independent proc identity/namespace reads.
// Closing stdin then produces a measured exit. getpid checks syscall entry AND
// return; opening a private registered inode checks the resolved-object hook.
func (t *nativeTransport) Verify(ctx context.Context, snapshot func() []Record) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	reader := hostproc.Reader{}
	self, err := reader.Identity(unix.Gettid())
	if err != nil {
		return "", err
	}
	parent, err := reader.Identity(os.Getpid())
	if err != nil {
		return "", err
	}
	selfNS, err := reader.Namespaces(self.PID)
	if err != nil {
		return "", err
	}
	selfCG, err := measuredCgroup(reader, self.PID)
	if err != nil {
		return "", err
	}
	start, err := (nativeBackend{}).Clock()
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp("", "sady-kernel-witness-")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	var stat unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &stat); err != nil {
		return "", err
	}
	key := nativeObject{Inode: stat.Ino, Device: unix.Major(stat.Dev)<<20 | unix.Minor(stat.Dev)}
	t.witnessMu.Lock()
	t.witnessTasks = map[uint32]witnessIdentity{uint32(self.PID): {startTicks: self.StartTicks, cgroup: selfCG}}
	t.witnessObject = key
	t.witnessMu.Unlock()
	if err = t.objects.WitnessObjects.Update(key, uint32(1), ebpf.UpdateAny); err != nil {
		return "", err
	}
	defer t.objects.WitnessObjects.Delete(key)
	testFile, err := os.Open(f.Name())
	if err != nil {
		return "", err
	}
	testFile.Close()
	if _, _, errno := unix.RawSyscall(unix.SYS_GETPID, 0, 0, 0); errno != 0 {
		return "", errno
	}
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "read -r sady_kernel_witness")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return "", err
	}
	// Classification waits across fork/exec and independent child measurement.
	// The reader may already have the fork record, but cannot publish it before
	// the exact child incarnation is registered. Other daemon children are never
	// registered merely because they share a parent or cgroup with this probe.
	t.witnessMu.Lock()
	if err = cmd.Start(); err != nil {
		t.witnessMu.Unlock()
		stdin.Close()
		return "", err
	}
	defer func() {
		stdin.Close()
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	child, err := reader.Identity(cmd.Process.Pid)
	if err != nil {
		t.witnessMu.Unlock()
		return "", err
	}
	childCG, err := measuredCgroup(reader, child.PID)
	if err != nil {
		t.witnessMu.Unlock()
		return "", err
	}
	t.witnessTasks[uint32(child.PID)] = witnessIdentity{startTicks: child.StartTicks, cgroup: childCG, child: true}
	t.witnessMu.Unlock()
	childNS, err := reader.Namespaces(child.PID)
	if err != nil {
		return "", err
	}
	var fork, execution, syscall, object, completedObject, exit bool
	timer := time.NewTicker(time.Millisecond)
	defer timer.Stop()
	closed := false
	for {
		for _, r := range snapshot() {
			if r.Boot < start.BootNS {
				continue
			}
			if int(r.PID) == self.PID && r.Start/10000000 == self.StartTicks && r.Cgroup == selfCG && sameNamespaces(r, selfNS) {
				syscall = syscall || r.Kind == 4 && r.Syscall == 39 && r.Return == int64(os.Getpid())
				object = object || r.Kind == 5 && r.Inode == stat.Ino && r.Device == uint64(key.Device)
				completedObject = completedObject || r.Kind == 6 && r.Inode == stat.Ino && r.Device == uint64(key.Device)
			}
			if int(r.PID) == child.PID && r.Start/10000000 == child.StartTicks {
				exit = exit || r.Kind == 3
				if r.Cgroup == childCG && sameNamespaces(r, childNS) {
					fork = fork || r.Kind == 1 && int(r.Parent) == parent.PID && r.ParentStart/10000000 == parent.StartTicks
					execution = execution || r.Kind == 2
				}
			}
		}
		if fork && execution && syscall && object && completedObject && !closed {
			stdin.Close()
			_ = cmd.Wait()
			closed = true
		}
		if fork && execution && syscall && object && completedObject && exit {
			return "safe fork/exec/exit, syscall return and resolved inode attempt/completed-open independently verified against host proc", nil
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("safe kernel witness incomplete (fork=%t exec=%t exit=%t syscall=%t object=%t completed_object=%t): %w", fork, execution, exit, syscall, object, completedObject, ctx.Err())
		case <-timer.C:
		}
	}
}
func sameNamespaces(r Record, namespaces map[string]string) bool {
	ids := hostproc.NamespaceIDs(namespaces)
	for i, name := range namespaceNames {
		if r.Namespaces[i] == 0 || r.Namespaces[i] != ids[name] {
			return false
		}
	}
	return true
}
func measuredCgroup(reader hostproc.Reader, pid int) (uint64, error) {
	cg, err := reader.Cgroup(pid)
	if err != nil {
		return 0, err
	}
	if !strings.HasPrefix(cg, "0::/") || strings.Contains(cg, "\n") {
		return 0, errors.New("witness lacks single unified cgroup")
	}
	path := strings.TrimPrefix(cg, "0::")
	if filepath.Clean(path) != path {
		return 0, errors.New("witness cgroup path is not canonical")
	}
	return reader.CgroupObjectID(cg)
}

var _ io.Closer = (*nativeTransport)(nil)

// Only the two independently measured probe incarnations can enter the witness
// window or be suppressed downstream. Shared cgroups and parentage alone never
// identify a witness. An incarnation-only late exit still identifies the child.
func (t *nativeTransport) KeepWitness(r Record) bool {
	t.witnessMu.Lock()
	defer t.witnessMu.Unlock()
	identity, ok := t.witnessTasks[r.PID]
	if !ok || r.Start/10000000 != identity.startTicks || (r.Cgroup != identity.cgroup && !(identity.child && r.Kind == 3 && r.Cgroup == 0)) {
		return false
	}
	if identity.child {
		return r.Kind >= 1 && r.Kind <= 3
	}
	return r.Kind == 4 && r.Syscall == 39 || (r.Kind == 5 || r.Kind == 6) && r.Inode == t.witnessObject.Inode && r.Device == uint64(t.witnessObject.Device)
}

func (t *nativeTransport) SetObjects(ctx context.Context, objects []Object) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	table, err := ebpf.NewMap(&ebpf.MapSpec{Name: "sady_objects", Type: ebpf.Hash, KeySize: 16, ValueSize: 4, MaxEntries: 1024})
	if err != nil {
		return err
	}
	defer table.Close()
	for _, o := range objects {
		if err := ctx.Err(); err != nil {
			return err
		}
		major, minor := unix.Major(o.Device), unix.Minor(o.Device)
		if major >= 1<<12 || minor >= 1<<20 {
			return errors.New("object device outside Linux kernel dev_t range")
		}
		key := nativeObject{Inode: o.Inode, Device: major<<20 | minor}
		if err := table.Update(key, uint32(1), ebpf.UpdateAny); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Publish one complete table. The kernel retains the inner map reference
	// after userspace closes its fd; readers see either old or new full set.
	return t.objects.ObjectSets.Update(uint32(0), table, ebpf.UpdateAny)
}
