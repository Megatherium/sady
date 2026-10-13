package canary

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/hostproc"
	"golang.org/x/sys/unix"
)

func testRegistry(t *testing.T) *registry {
	t.Helper()
	r, err := newRegistry([]string{t.TempDir()}, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	r.files, err = r.create(t.Context())
	if err != nil {
		r.close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.close(); err != nil {
			t.Error(err)
		}
	})
	return r
}
func TestRegistryCreationTraversalCrashSweepAndOwnership(t *testing.T) {
	dir := t.TempDir()
	owner := uint32(os.Getuid())
	link := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if r, err := newRegistry([]string{link}, owner); err == nil {
		r.close()
		t.Fatal("symlink traversal accepted")
	}
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	if r, err := newRegistry([]string{dir}, owner); err == nil {
		r.close()
		t.Fatal("writable host directory accepted")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	r, err := newRegistry([]string{dir}, owner)
	if err != nil {
		t.Fatal(err)
	}
	r.files, err = r.create(t.Context())
	if err != nil {
		r.close()
		t.Fatal(err)
	}
	if _, err := newRegistry([]string{dir}, owner); err == nil {
		t.Fatal("second registry obtained same directory lock")
	}
	f := r.files[0]
	if err := r.check(); err != nil {
		t.Fatal(err)
	}
	if !generatedName.MatchString(f.name) || f.Device == 0 || f.Inode == 0 {
		t.Fatal("missing unpredictable object identity")
	}
	operator := filepath.Join(r.paths[0], "operator")
	if err := os.WriteFile(operator, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	// Simulate abrupt exit: kernel closes fds/locks without unlinking files.
	for _, f := range r.files {
		unix.Close(f.fd)
	}
	for _, fd := range r.dirs {
		unix.Close(fd)
	}
	r.files = nil
	r.dirs = nil
	restarted, err := newRegistry([]string{dir}, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.close()
	if _, err := os.Stat(f.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("crash-stranded canonical canary retained")
	}
	if b, err := os.ReadFile(operator); err != nil || string(b) != "keep" {
		t.Fatal("operator file changed")
	}
}
func TestRegistryMutationAndExactCleanup(t *testing.T) {
	for _, kind := range []string{"rename", "delete", "replace", "hardlink", "contents"} {
		t.Run(kind, func(t *testing.T) {
			r := testRegistry(t)
			f := r.files[0]
			switch kind {
			case "rename":
				if err := os.Rename(f.path, f.path+"-moved"); err != nil {
					t.Fatal(err)
				}
			case "delete":
				if err := os.Remove(f.path); err != nil {
					t.Fatal(err)
				}
			case "replace":
				if err := os.Remove(f.path); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(f.path, []byte("operator replacement"), 0600); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(f.path, f.path+"-linked"); err != nil {
					t.Fatal(err)
				}
			case "contents":
				if err := os.WriteFile(f.path, []byte("modified"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := r.check(); err == nil {
				t.Fatal("mutated canary retained proof")
			}
			if err := r.close(); err != nil {
				t.Fatal(err)
			}
			if kind == "replace" {
				if b, err := os.ReadFile(f.path); err != nil || string(b) != "operator replacement" {
					t.Fatal("cleanup deleted replacement inode")
				}
			}
		})
	}
}
func TestMountViewObjectAbsenceIncludesBindAliases(t *testing.T) {
	f := &file{Object: Object{unix.Mkdev(8, 1), 20}, fsPath: "/private/sady-canaries/file"}
	for _, tc := range []struct {
		root, device, kind string
		absent             bool
	}{
		{"/", "8:1", "ext4", false},
		{"/private", "8:1", "ext4", false},
		{"/private/sady-canaries/file", "8:1", "ext4", false},
		{"/private/other", "8:1", "ext4", true},
		{"/", "9:1", "ext4", true},
		{"/", "0:99", "proc", false},
	} {
		t.Run(tc.root+tc.device+tc.kind, func(t *testing.T) {
			raw := []byte(fmt.Sprintf("101 1 %s %s /different/path rw - %s source rw\n", tc.device, tc.root, tc.kind))
			ms, err := mountTable(raw)
			if err != nil {
				t.Fatal(err)
			}
			if err := absent([]*file{f}, ms, unix.Mkdev(0, 99)); (err == nil) != tc.absent {
				t.Fatalf("absence=%t: %v", tc.absent, err)
			}
		})
	}
	for _, raw := range []string{"", "1 2 junk / / rw - ext4 x rw", "1 2 8:1 ../root / rw - ext4 x rw", "missing separator"} {
		if _, err := mountTable([]byte(raw)); err == nil {
			t.Fatalf("malformed mountinfo accepted: %q", raw)
		}
	}
	r := testRegistry(t)
	self, err := (hostproc.Reader{}).Identity(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.view(t.Context(), self); err == nil {
		t.Fatal("host's own mount view claimed absent")
	}
	self.StartTicks++
	if err := r.view(t.Context(), self); err == nil {
		t.Fatal("wrong incarnation accepted")
	}
}
func testAdapter(t *testing.T) *Adapter {
	t.Helper()
	a := New(Options{Paths: []string{t.TempDir()}}, func(context.Context, []Object) error { return nil })
	a.owner = uint32(os.Getuid())
	a.hostView = func() error { return nil } // fixture's own sandbox view, never production scope
	// Force the supplemental inotify path regardless of host capabilities.
	a.open = func(Options) (transport, error) {
		fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
		if err != nil {
			return nil, err
		}
		return &nativeTransport{fd: fd, files: map[Object]*file{}, marks: map[int]Object{}}, nil
	}
	return a
}
func TestInotifyWitnessRotationRetentionAndLoss(t *testing.T) {
	a := testAdapter(t)
	now := time.Now()
	a.clock = func() time.Time { return now }
	a.options.RotateEvery = time.Minute
	a.options.RetainFor = time.Second
	observed := make(chan source.Observation, 32)
	p, err := a.Probe(t.Context())
	if err != nil || len(p.Capabilities) != 0 {
		t.Fatalf("inotify acquired attribution capability: %+v %v", p, err)
	}
	if _, err := a.Start(t.Context(), func(o source.Observation) bool { observed <- o; return true }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := a.Stop(ctx); err != nil {
			t.Error(err)
		}
	})
	old := a.run.registry.files[0]
	for range 3 {
		if h, err := a.Health(t.Context()); err != nil || !h.Healthy {
			t.Fatalf("health: %+v %v", h, err)
		}
	}
	if len(observed) != 0 {
		t.Fatal("private witness escaped downstream")
	}
	now = now.Add(time.Minute)
	if h, err := a.Health(t.Context()); err != nil || !h.Healthy {
		t.Fatalf("rotation: %+v %v", h, err)
	}
	if len(a.run.registry.files) != 2 || !a.Known(t.Context(), old.Object) {
		t.Fatal("rotation lost retained watch")
	}
	now = now.Add(2 * time.Second)
	if h, err := a.Health(t.Context()); err != nil || !h.Healthy {
		t.Fatalf("retention: %+v %v", h, err)
	}
	if len(a.run.registry.files) != 1 || a.Known(t.Context(), old.Object) {
		t.Fatal("expired object retained")
	}
	if _, err := os.Stat(old.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expired file retained")
	}
	f := a.run.registry.files[0]
	opened, err := os.Open(f.path)
	if err != nil {
		t.Fatal(err)
	}
	opened.Close()
	select {
	case o := <-observed:
		if o.Kind != "canary.access" || o.PIDStartTicks != 0 || o.PID != 0 || !o.SourceTime.IsZero() {
			t.Fatalf("inotify invented attribution/time: %+v", o)
		}
	case <-time.After(time.Second):
		t.Fatal("inotify access missing")
	}
	if err := os.Rename(f.path, f.path+"-renamed"); err != nil {
		t.Fatal(err)
	}
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	for {
		select {
		case o := <-observed:
			if o.Kind == "source.loss" {
				h, err := a.Health(t.Context())
				if err == nil && h.Healthy {
					t.Fatal("rename gap recovered without reprobe")
				}
				return
			}
		case <-deadline.C:
			t.Fatal("rename did not report watcher loss")
		}
	}
}

type responseTransport struct {
	calls  []string
	fail   bool
	closed bool
}

func TestPermissionBatchRepliesBeforeObjectWorkAndUsesDequeueDeadline(t *testing.T) {
	a := New(Options{PermissionAction: "deny", FailurePolicy: "allow"}, nil)
	tr := &responseTransport{}
	s := &session{transport: tr, emit: func(source.Observation) bool {
		if len(tr.calls) != 3 {
			t.Fatal("batch object/report work preceded pending permission replies")
		}
		return true
	}}
	now := time.Now()
	batch := []event{
		{fd: -1, pidfd: -1, pid: 123, object: Object{1, 2}, permission: true, dequeued: now},
		{fd: -1, pidfd: -1, pid: 123, object: Object{1, 3}, permission: true, dequeued: now},
		{fd: -1, pidfd: -1, pid: 123, object: Object{1, 4}, permission: true, dequeued: now.Add(-time.Second)},
	}
	a.batch(t.Context(), s, batch)
	if strings.Join(tr.calls, ",") != "deny,deny,allow" || s.loss == 0 {
		t.Fatalf("dequeue expiry did not use failure policy/disarm: %+v loss=%d", tr.calls, s.loss)
	}
}

func (*responseTransport) Watch([]*file) error                   { return nil }
func (*responseTransport) Read(context.Context) ([]event, error) { return nil, os.ErrClosed }
func (t *responseTransport) Respond(ctx context.Context, _ event, decision string) error {
	t.calls = append(t.calls, decision)
	if t.fail && len(t.calls) == 1 {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}
func (t *responseTransport) Close() error    { t.closed = true; return nil }
func (*responseTransport) Mechanism() string { return "fixture permission" }
func TestPermissionResponsePrecedesReportingAndDeadlineFallback(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			a := New(Options{PermissionAction: "deny", FailurePolicy: "allow", ResponseDeadline: time.Millisecond}, nil)
			tr := &responseTransport{fail: fail}
			var observation source.Observation
			s := &session{transport: tr, emit: func(o source.Observation) bool {
				if len(tr.calls) == 0 {
					t.Fatal("reporting preceded permission reply")
				}
				observation = o
				return true
			}}
			start := time.Now()
			a.accept(t.Context(), s, event{object: Object{1, 2}, fd: -1, pidfd: -1, pid: 123, permission: true})
			if time.Since(start) > 100*time.Millisecond {
				t.Fatal("permission response exceeded bounded deadline")
			}
			if tr.calls[0] != "deny" {
				t.Fatal("permission decision changed")
			}
			if fail {
				if len(tr.calls) != 2 || tr.calls[1] != "allow" || observation.Kind != "source.loss" {
					t.Fatalf("fallback/loss missing: %v %+v", tr.calls, observation)
				}
			} else if observation.Result != "denied" {
				t.Fatal("denial reported as access success")
			}
		})
	}
}
func TestNativeQueueOverflowAndPIDFDIncarnation(t *testing.T) {
	tr := &nativeTransport{marks: map[int]Object{1: {1, 2}}}
	wire := make([]byte, 16)
	binary.NativeEndian.PutUint32(wire[4:], unix.IN_Q_OVERFLOW)
	if _, err := tr.inotifyEvents(wire); err == nil {
		t.Fatal("inotify loss ignored")
	}
	if _, err := fanEvents([]byte{1, 2, 3}); err == nil {
		t.Fatal("partial fanotify event accepted")
	}
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Skip(err)
	}
	defer unix.Close(fd)
	self, err := (hostproc.Reader{}).Identity(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if got := eventStart(event{pid: os.Getpid(), pidfd: fd}); got != self.StartTicks {
		t.Fatalf("live event incarnation: %d", got)
	}
	if eventStart(event{pid: os.Getpid() + 1, pidfd: fd}) != 0 || eventStart(event{pid: os.Getpid(), pidfd: -1}) != 0 {
		t.Fatal("unrelated/missing pidfd supplied identity")
	}
}
func TestNativeCanaryPermissionOnLiveHost(t *testing.T) {
	if os.Getenv("SADY_TEST_CANARY") != "1" {
		t.Skip("requires root/CAP_SYS_ADMIN on disposable Linux host")
	}
	a := New(Options{Paths: []string{t.TempDir()}, Mode: "permission", PermissionAction: "deny"}, nil)
	events := make(chan source.Observation, 16)
	if _, err := a.Start(t.Context(), func(o source.Observation) bool { events <- o; return true }); err != nil {
		t.Fatal(err)
	}
	defer a.Stop(t.Context())
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCanaryOpenHelper$")
	cmd.Env = append(os.Environ(), "SADY_CANARY_OPEN="+a.run.registry.files[0].path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("permission child: %v %s", err, out)
	}
	select {
	case o := <-events:
		if o.Result != "denied" || !o.SourceTime.IsZero() {
			t.Fatalf("permission outcome: %+v", o)
		}
	case <-ctx.Done():
		t.Fatal("real permission denial missing")
	}
}
func TestCanaryOpenHelper(t *testing.T) {
	path := os.Getenv("SADY_CANARY_OPEN")
	if path == "" {
		t.Skip("permission helper")
	}
	f, err := os.Open(path)
	if f != nil {
		f.Close()
	}
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("canary open was not denied: %v", err)
	}
}

func TestProofLeasePrecedesNativeEventAndIsBounded(t *testing.T) {
	r := testRegistry(t)
	now := time.Now()
	a := New(Options{}, nil)
	a.clock = func() time.Time { return now }
	a.installSession(&session{registry: r})
	a.publishObjects(a.run)
	good := View{Ready: true, At: now, ValidUntil: now.Add(ViewFreshFor)}
	a.views["target"] = []view{{View: good}}
	a.latest["target"] = good
	o := r.files[0].Object
	if a.Proof(t.Context(), "target", o, now.Add(time.Millisecond)) == nil {
		t.Fatal("registered event within measured lease lost proof")
	}
	if a.Proof(t.Context(), "target", o, now.Add(-time.Millisecond)) != nil || a.Proof(t.Context(), "other", o, now) != nil {
		t.Fatal("absence measured after event or for wrong target accepted")
	}
	now = good.ValidUntil
	if a.Proof(t.Context(), "target", o, now) != nil || a.View("target").Ready {
		t.Fatal("expired lease retained readiness")
	}
	a.Forget("target")
	if !strings.Contains(a.View("target").Reason, "not measured") {
		t.Fatal("view retained after forget")
	}
}

func leaseFixture(t *testing.T) (*Adapter, *session, Object, View, hostproc.Identity) {
	t.Helper()
	r := testRegistry(t)
	a := New(Options{}, nil)
	s := &session{registry: r, emit: func(source.Observation) bool { return true }}
	a.installSession(s)
	a.publishObjects(s)
	a.measureView = func(context.Context, *registry, hostproc.Identity) error { return nil }
	init := hostproc.Identity{PID: 123, StartTicks: 100}
	v := a.RefreshView(t.Context(), "target", init)
	if !v.Ready {
		t.Fatal(v.Reason)
	}
	return a, s, r.files[0].Object, v, init
}

func TestCanaryOpenLookupsDoNotWaitForInflightRefresh(t *testing.T) {
	a, _, object, lease, init := leaseFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	a.measureView = func(ctx context.Context, _ *registry, _ hostproc.Identity) error {
		close(entered)
		select {
		case <-release:
			return errors.New("transient mountinfo read error")
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	refresh, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	finished := make(chan View, 1)
	go func() { finished <- a.RefreshView(refresh, "target", init) }()
	<-entered
	defer func() { close(release); <-finished }()
	start := time.Now()
	for range 10000 {
		ctx, done := context.WithTimeout(t.Context(), LookupTimeout)
		known := a.Known(ctx, object)
		proof := a.Proof(ctx, "target", object, lease.At)
		err := ctx.Err()
		done()
		if err == nil && (!known || proof == nil) {
			t.Fatal("refresh stalled/invalidated a valid canary lookup")
		}
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("canary burst waited behind lifecycle work")
	}
	select {
	case <-finished:
		t.Fatal("fixture refresh was not in flight during burst")
	default:
	}
	expired, expire := context.WithCancel(t.Context())
	expire()
	if a.Known(expired, object) || a.Proof(expired, "target", object, lease.At) != nil {
		t.Fatal("canceled lookup supplied membership/proof")
	}
	// A cache publisher cannot force even Proof to wait on its mutex.
	a.mu.Lock()
	ctx, done := context.WithTimeout(t.Context(), LookupTimeout)
	known := a.Known(ctx, object)
	proof := a.Proof(ctx, "target", object, lease.At)
	a.mu.Unlock()
	done()
	if !known || proof != nil {
		t.Fatal("cache contention blocked membership or fabricated proof")
	}
}

func TestTransientRefreshFailureRetainsOriginalLeaseWithoutRenewal(t *testing.T) {
	a, _, object, lease, init := leaseFixture(t)
	now := lease.At.Add(time.Millisecond)
	a.clock = func() time.Time { return now }
	a.measureView = func(context.Context, *registry, hostproc.Identity) error {
		return errors.New("mountinfo temporarily unavailable")
	}
	// More failures than the history limit must not evict a sound lease.
	for range 20 {
		if v := a.RefreshView(t.Context(), "target", init); v.Ready {
			t.Fatal("failed measurement reported success")
		}
	}
	if v := a.View("target"); v.Ready || !strings.Contains(v.Reason, "temporarily unavailable") {
		t.Fatalf("latest failed measurement hidden: %+v", v)
	}
	proof := a.Proof(t.Context(), "target", object, lease.At)
	if proof == nil || !proof.At.Equal(lease.At) || !proof.ValidUntil.Equal(lease.ValidUntil) {
		t.Fatal("failure discarded, backdated or renewed prior lease")
	}
	if len(a.views["target"]) != 1 {
		t.Fatal("measurement failures consumed proof history")
	}
	now = lease.ValidUntil
	if a.Proof(t.Context(), "target", object, lease.At) != nil {
		t.Fatal("failure extended expired proof")
	}
}

func TestProofInvalidationOnMutationLossAndVisibleView(t *testing.T) {
	for _, kind := range []string{"mutation", "watcher loss", "visible view"} {
		t.Run(kind, func(t *testing.T) {
			a, s, object, lease, init := leaseFixture(t)
			switch kind {
			case "mutation":
				if err := os.Rename(s.registry.files[0].path, s.registry.files[0].path+"-moved"); err != nil {
					t.Fatal(err)
				}
				// Membership is intentionally cached; refresh detects the mutation.
				v := a.RefreshView(t.Context(), "target", init)
				if v.Ready || !s.invalid.Load() {
					t.Fatal("registry mutation did not disarm the session")
				}
			case "watcher loss":
				s.gap("fixture watcher overflow")
			case "visible view":
				a.measureView = func(context.Context, *registry, hostproc.Identity) error { return errTargetVisible }
				if v := a.RefreshView(t.Context(), "target", init); v.Ready {
					t.Fatal("visible canary reported absent")
				}
			}
			if a.Proof(t.Context(), "target", object, lease.At) != nil || len(a.views["target"]) != 0 {
				t.Fatal("invalidated lease survived")
			}
			if kind != "visible view" && a.Known(t.Context(), object) {
				t.Fatal("invalid registry remained known")
			}
		})
	}
}
