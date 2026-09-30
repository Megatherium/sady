package service

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/identity"
	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/hostproc"
)

type identityFixtureReader struct {
	pid   int
	cg    string
	ticks uint64
}

func (r identityFixtureReader) Identity(pid int) (hostproc.Identity, error) {
	if pid != r.pid {
		return hostproc.Identity{}, os.ErrNotExist
	}
	return hostproc.Identity{PID: pid, PPID: 1, StartTicks: r.ticks}, nil
}
func (r identityFixtureReader) Cgroup(pid int) (string, error) {
	if pid != r.pid {
		return "", os.ErrNotExist
	}
	return r.cg, nil
}
func (r identityFixtureReader) Namespaces(int) (map[string]string, error) {
	ns := map[string]string{}
	for index, name := range []string{"mnt", "pid", "net", "user", "uts", "ipc", "cgroup"} {
		ns[name] = fmt.Sprintf("%s:[%d]", name, index+1000)
	}
	return ns, nil
}
func (identityFixtureReader) CgroupObjectID(string) (uint64, error) { return 1234, nil }

type emittingSource struct {
	testSource
	mu   sync.Mutex
	emit source.Emit
}

func (s *emittingSource) Start(ctx context.Context, emit source.Emit) (source.Activation, error) {
	activation, err := s.testSource.Start(ctx, emit)
	s.mu.Lock()
	s.emit = emit
	s.mu.Unlock()
	return activation, err
}
func (s *emittingSource) send(obs source.Observation) bool {
	s.mu.Lock()
	emit := s.emit
	s.mu.Unlock()
	return emit != nil && emit(obs)
}
func TestObservationConsumerDrainsQueueAndArmsMeasuredAttribution(t *testing.T) {
	s, inv := sourceService(t)
	target, _ := bindForPolling(t, s, inv)
	reader := identityFixtureReader{pid: target.InitPID, cg: "0::" + target.CgroupPath, ticks: 1000}
	s.identities = identity.New(s.bootID, reader, nil)
	adapter := &emittingSource{testSource: testSource{name: "sensor", cap: source.Capability{Objective: source.EventTime, Mode: source.Event, NeedsAttribution: true}}}
	adapter.healthy.Store(true)
	s.sources = source.New(source.Options{HealthInterval: time.Millisecond, CallTimeout: time.Second})
	if err := s.sources.Register(adapter); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	sourceDone := make(chan error, 1)
	consumerDone := make(chan struct{})
	go func() { sourceDone <- s.sources.Run(ctx) }()
	go func() { s.consumeObservations(ctx); close(consumerDone) }()
	t.Cleanup(func() {
		cancel()
		<-consumerDone
		if err := <-sourceDone; err != nil {
			t.Error(err)
		}
	})
	waitForSources(t, func() bool { return s.sources.Status()[0].Healthy && s.identities.Status().Running })
	for _, row := range s.status("mine", uint32(os.Getuid())).Targets[0].Coverage {
		if row.Met(source.Event) {
			t.Fatal("source health alone claimed attribution")
		}
	}
	now := time.Now()
	s.identities.Reconcile(t.Context(), identity.Snapshot{StartedAt: now, CapturedAt: now, ValidUntil: now.Add(3 * time.Second), Complete: true, Processes: []hostproc.Process{{Identity: hostproc.Identity{PID: 1, StartTicks: 1}, Cgroup: "0::/"}, {Identity: hostproc.Identity{PID: target.InitPID, StartTicks: 1000}, Cgroup: reader.cg}}}, []identity.Root{{Ref: target.Key.String(), StoreID: "mine", BootID: s.bootID, Init: hostproc.Identity{PID: target.InitPID, StartTicks: 1000}, CgroupPath: target.CgroupPath}})
	eventMet := false
	for _, row := range s.status("mine", uint32(os.Getuid())).Targets[0].Coverage {
		eventMet = eventMet || row.Met(source.Event)
	}
	if !eventMet {
		t.Fatal("measured identity did not enable scoped event coverage")
	}
	for i := 0; i < 100; i++ {
		if !adapter.send(source.Observation{Kind: "operation", Result: "observed", Payload: map[string]string{"target": target.Key.String(), "uid": "1000"}}) {
			t.Fatal("consumer left ingress blocked")
		}
	}
	if !adapter.send(source.Observation{Kind: "operation", Result: "observed", PID: target.InitPID, PIDStartTicks: 1000}) {
		t.Fatal("matched event not accepted")
	}
	waitForSources(t, func() bool { h := s.identities.Status(); return h.Unknown == 100 && h.Matched == 1 })
	if s.sources.Status()[0].QueueDrops != 0 {
		t.Fatal("consumed observations still overflowed source")
	}
	if len(s.status("mine", 0).HostAlerts) != 101 || len(s.status("mine", uint32(os.Getuid()+1)).HostAlerts) != 0 {
		t.Fatal("host alerts missing or exposed to another operator")
	}
	alerts := s.identities.Alerts()
	if alerts[len(alerts)-1].Attribution.TargetRef != target.Key.String() {
		t.Fatal("independent process facts did not assign target")
	}
	if !adapter.send(source.Observation{Kind: "source.loss", Result: "observed", SensorLoss: 1}) {
		t.Fatal("loss notification not accepted")
	}
	waitForSources(t, func() bool { return !s.identities.Status().Ready })
	for _, row := range s.status("mine", uint32(os.Getuid())).Targets[0].Coverage {
		if row.Met(source.Event) {
			t.Fatal("loss left event coverage armed")
		}
	}
}
func TestRestartRequiresNewGraphReconciliation(t *testing.T) {
	s, inv, reopen := persistentFixture(t)
	target, _ := bindForPolling(t, s, inv)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen()
	defer s.Close()
	status := s.status("mine", uint32(os.Getuid()))
	if status.Attribution.Ready || status.Targets[0].Attribution.Ready || !sameTargetKey(status.Targets[0].Key, target.Key) {
		t.Fatal("daemon restart invented attribution or changed target key")
	}
}
