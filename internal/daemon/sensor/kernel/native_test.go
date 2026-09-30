//go:build linux && amd64

package kernel

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/sloth/sady/internal/daemon/source"
	"golang.org/x/sys/unix"
)

func TestNativeRecordABIAndHostCORERelocations(t *testing.T) {
	if binary.Size(nativeEvent{}) != RecordBytes || binary.Size(Record{}) != RecordBytes {
		t.Fatal("kernel/decoder ABI size mismatch")
	}
	spec, err := loadNative()
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Programs) != 6 || spec.Maps["events"].MaxEntries != 4<<20 || spec.Maps["pending_calls"].MaxEntries != 32768 {
		t.Fatal("native attachment/maps are incomplete")
	}
	kernel, err := btf.LoadKernelSpec()
	if err != nil {
		t.Skipf("host BTF unavailable: %v", err)
	}
	builder, err := btf.NewBuilder(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, p := range spec.Programs {
		var relos []*btf.CORERelocation
		var instructions []*asm.Instruction
		for i := range p.Instructions {
			ins := &p.Instructions[i]
			if r := btf.CORERelocationMetadata(ins); r != nil {
				relos = append(relos, r)
				instructions = append(instructions, ins)
			}
		}
		fixups, err := btf.CORERelocate(relos, []*btf.Spec{kernel}, binary.LittleEndian, builder.Add)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for i := range fixups {
			if strings.Contains(fixups[i].String(), "poison") {
				t.Fatalf("%s unsupported host field: %s => %s", name, relos[i], &fixups[i])
			}
			if err := fixups[i].Apply(instructions[i]); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		t.Logf("%s: %d host field relocations verified", name, len(fixups))
	}
}
func TestNativePrivilegedAttachmentAndSyscallBurst(t *testing.T) {
	if os.Getenv("SADY_TEST_BPF") != "1" {
		t.Skip("set SADY_TEST_BPF=1 on a privileged host to exercise actual kernel attachment")
	}
	a := New()
	p, err := a.Probe(t.Context())
	if err != nil || !p.Available {
		t.Fatalf("host probe: %+v %v", p, err)
	}
	supervisor := source.New(source.Options{HealthInterval: time.Second, CallTimeout: 5 * time.Second})
	if err := supervisor.Register(a); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- supervisor.Run(ctx) }()
	var received uint64
	var mu = make(chan struct{}, 1)
	mu <- struct{}{}
	go func() {
		for {
			o, err := supervisor.Next(ctx)
			if err != nil {
				return
			}
			if o.Payload["syscall"] == "setns" {
				<-mu
				received++
				mu <- struct{}{}
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	wait(t, func() bool {
		status := supervisor.StatusFor("ebpf")
		if status.State == "failed" {
			t.Fatalf("native attachment: %+v", status)
		}
		return status.Healthy
	})
	// EBADF for an invalid fd is harmless; no namespace is entered.
	ticker := time.NewTicker(4 * time.Millisecond)
	defer ticker.Stop()
	for batch := 0; batch < 500; batch++ {
		<-ticker.C
		for i := 0; i < 20; i++ {
			_, _, err := unix.RawSyscall(unix.SYS_SETNS, ^uintptr(0), 0, 0)
			if err != unix.EBADF {
				t.Fatal(fmt.Errorf("safe setns: %v", err))
			}
		}
	}
	wait(t, func() bool { <-mu; n := received; mu <- struct{}{}; return n >= 10000 })
	status := supervisor.StatusFor("ebpf")
	if !status.Healthy || status.LossCount != 0 || status.QueueDrops != 0 {
		t.Fatalf("kernel burst lost coverage: %+v", status)
	}
	if len(status.AttachEvidence) == 0 {
		t.Fatal("no safe attachment witness")
	}
	// An ia32 getpid from a native code segment must disarm the source, rather
	// than letting its syscall number be interpreted using the native table.
	if err := compatFixture(t).Run(); err != nil {
		t.Fatalf("safe int80 fixture: %v", err)
	}
	wait(t, func() bool {
		s := supervisor.StatusFor("ebpf")
		return !s.Healthy && s.LossCount > 0
	})
}

// This tiny static x86_64 executable invokes ia32 getpid through int 0x80,
// retaining CS=0x33, then exits using the native syscall ABI. It needs no libc.
func compatFixture(t *testing.T) *exec.Cmd {
	t.Helper()
	compiler, err := exec.LookPath("clang")
	if err != nil {
		if os.Getenv("SADY_TEST_BPF") == "1" {
			t.Fatal("privileged ABI regression requires clang")
		}
		t.Skip("clang unavailable for safe int80 fixture")
	}
	dir := t.TempDir()
	assembly, binary := filepath.Join(dir, "int80.S"), filepath.Join(dir, "int80")
	const code = ".text\n.globl _start\n_start:\n mov $20, %eax\n int $0x80\n xor %edi, %edi\n mov $60, %eax\n syscall\n"
	if err := os.WriteFile(assembly, []byte(code), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), compiler, "-nostdlib", "-static", "-Wl,--build-id=none", "-o", binary, assembly).CombinedOutput(); err != nil {
		t.Fatalf("compile safe int80 fixture: %v: %s", err, out)
	}
	return exec.CommandContext(t.Context(), binary)
}

func TestNativeCompatFixture(t *testing.T) {
	if err := compatFixture(t).Run(); err != nil {
		t.Fatalf("safe int80 fixture: %v", err)
	}
}

func TestNativeWitnessIsNotEvictedByUnrelatedHostBurst(t *testing.T) {
	transport := &nativeTransport{witnessTasks: map[uint32]witnessIdentity{
		123: {startTicks: 1234, cgroup: 1234},
		456: {startTicks: 1234, cgroup: 1234, child: true},
	}, witnessObject: nativeObject{Inode: 444, Device: 8 << 20}}
	for i := 0; i < 30000; i++ {
		if transport.KeepWitness(Record{PID: uint32(100000 + i), Kind: 1, Parent: 99}) {
			t.Fatal("unrelated host record entered liveness window")
		}
	}
	r := sampleRecord()
	r.PID, r.Kind, r.Syscall = 123, 4, 39
	if !transport.KeepWitness(r) {
		t.Fatal("safe syscall witness lost")
	}
	r.PID = 456
	for _, kind := range []uint64{1, 2, 3} {
		r.Kind = kind
		if !transport.KeepWitness(r) {
			t.Fatal("witness child lifecycle not retained")
		}
	}
	r.Cgroup, r.Namespaces = 0, [7]uint64{}
	if !transport.KeepWitness(r) {
		t.Fatal("incarnation-only witness exit leaked")
	}
	r.Start += 10000000
	if transport.KeepWitness(r) {
		t.Fatal("reused PID suppressed")
	}
	r = sampleRecord()
	r.PID, r.Kind, r.Syscall = 123, 4, 308
	if transport.KeepWitness(r) {
		t.Fatal("genuine daemon operation suppressed")
	}
	r.Kind, r.Inode, r.Device = 5, 445, 8<<20
	if transport.KeepWitness(r) {
		t.Fatal("non-witness inode suppressed")
	}
	r.Inode = 444
	if !transport.KeepWitness(r) {
		t.Fatal("private witness inode leaked")
	}
	for i := 0; i < 1000; i++ {
		transport.KeepWitness(Record{PID: uint32(200000 + i), Parent: uint32(os.Getpid()), Kind: 1})
	}
	if len(transport.witnessTasks) != 2 {
		t.Fatal("witness task set is unbounded")
	}
}

type witnessReplay struct {
	*replayTransport
	native nativeTransport
	t      *testing.T
	checks atomic.Uint32
}

func (r *witnessReplay) KeepWitness(record Record) bool { return r.native.KeepWitness(record) }
func (r *witnessReplay) Verify(ctx context.Context, snapshot func() []Record) (string, error) {
	check := r.checks.Add(1)
	childPID := uint32(1000) + check
	r.native.witnessMu.Lock()
	r.native.witnessTasks = map[uint32]witnessIdentity{
		123:      {startTicks: 1234, cgroup: 1234},
		childPID: {startTicks: 1234, cgroup: 1234, child: true},
	}
	r.native.witnessObject = nativeObject{Inode: uint64(check), Device: 8 << 20}
	r.native.witnessMu.Unlock()
	record := sampleRecord()
	record.PID = childPID
	for _, kind := range []uint64{1, 2, 3} {
		record.Kind = kind
		r.frames <- bytesOf(r.t, record)
	}
	record.PID, record.Kind, record.Syscall = 123, 4, 39
	r.frames <- bytesOf(r.t, record)
	record.Kind, record.Inode, record.Device = 5, uint64(check), 8<<20
	r.frames <- bytesOf(r.t, record)
	// Synchronize against a record that follows all witness records, while
	// proving a genuine fork sharing the daemon's cgroup is not suppressed.
	record.Kind, record.PID, record.Parent = 1, uint32(2000)+check, uint32(os.Getpid())
	r.frames <- bytesOf(r.t, record)
	timer := time.NewTicker(time.Millisecond)
	defer timer.Stop()
	for {
		var lifecycle, inode int
		for _, seen := range snapshot() {
			if seen.PID == childPID {
				lifecycle++
			}
			if seen.Kind == 5 && seen.Inode == uint64(check) {
				inode++
			}
		}
		if lifecycle == 3 && inode == 1 {
			return "verified internal replay", nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-timer.C:
		}
	}
}

type witnessBackend struct{ r *witnessReplay }

func (b witnessBackend) Probe(context.Context) error             { return nil }
func (b witnessBackend) Open(context.Context) (Transport, error) { return b.r, nil }
func (b witnessBackend) Clock() (ClockSample, error) {
	return ClockSample{BootNS: 100000000000, Wall: time.Now()}, nil
}

func TestNativeWitnessTrafficStaysInternalAcrossHealthChecks(t *testing.T) {
	r := &witnessReplay{replayTransport: newReplay(), t: t}
	a := NewWithBackend(witnessBackend{r})
	observations := make(chan source.Observation, 32)
	if _, err := a.Start(t.Context(), func(o source.Observation) bool { observations <- o; return true }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := a.Stop(ctx); err != nil {
			t.Error(err)
		}
	})
	for i := 0; i < 3; i++ {
		if h, err := a.Health(t.Context()); err != nil || !h.Healthy {
			t.Fatalf("health: %+v %v", h, err)
		}
	}
	// A genuine target-cgroup fork must also pass through the same production
	// decoder/filter/emitter used by the attribution and collector consumers.
	target := sampleRecord()
	target.PID, target.Cgroup = 9999, 8888
	r.frames <- bytesOf(t, target)
	for i := 0; i < 5; i++ {
		select {
		case o := <-observations:
			if o.Kind != "process.fork" || !(o.PID >= 2001 && o.PID <= 2004 || o.PID == 9999) {
				t.Fatalf("witness escaped downstream: %+v", o)
			}
		case <-time.After(time.Second):
			t.Fatal("genuine fork suppressed")
		}
	}
	// The target record follows every witness record in the single reader.
	if len(observations) != 0 {
		t.Fatal("extra witness observations escaped")
	}
}

// Run automatically with the pinned compiler, or require the gate explicitly
// via SADY_TEST_BPF_GENERATION=1. Build into a temporary directory so checking
// for drift never rewrites the artifacts under review.
func TestNativeELFMatchesSource(t *testing.T) {
	compiler, err := exec.LookPath("clang")
	var version []byte
	if err == nil {
		version, err = exec.CommandContext(t.Context(), compiler, "--version").Output()
	}
	if err != nil || !strings.Contains(string(version), "clang version 23.1.2 ") {
		if os.Getenv("SADY_TEST_BPF_GENERATION") == "1" {
			t.Fatal("ELF drift check requires clang 23.1.2")
		}
		t.Skip("ELF drift check requires pinned clang 23.1.2; set SADY_TEST_BPF_GENERATION=1 to require it")
	}
	// Read the source in this test process as well: go test's result cache does
	// not track input files opened only by the generator subprocess.
	if _, err := os.ReadFile("events.bpf.c"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	args := []string{"run", "github.com/cilium/ebpf/cmd/bpf2go", "-go-package", "kernel", "-cc", compiler, "-no-strip", "-target", "bpfel", "-tags", "linux,amd64", "-type", "event", "-output-dir", dir, "native", "events.bpf.c", "--", "-O2", "-g", "-Wall", "-Werror"}
	if out, err := exec.CommandContext(t.Context(), "go", args...).CombinedOutput(); err != nil {
		t.Fatalf("regenerate: %v: %s", err, out)
	}
	for _, name := range []string{"native_bpfel.o", "native_bpfel.go"} {
		checked, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		generated, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(checked, generated) {
			t.Fatalf("%s diverges from source; run go generate ./internal/daemon/sensor/kernel using clang 23.1.2", name)
		}
	}
}
