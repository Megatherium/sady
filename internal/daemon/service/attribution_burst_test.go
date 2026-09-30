package service

import (
	"context"
	"log/slog"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/identity"
	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/hostproc"
)

// Models independently measurable unique fork children with a 15 us
// namespace-read cost. It does not model a real kernel adapter's losses.
type burstReader struct {
	identityFixtureReader
	parentNamespaceReads, childNamespaceReads atomic.Uint64
}

func (r *burstReader) Identity(pid int) (hostproc.Identity, error) {
	if pid >= 100000 && pid < 110000 {
		return hostproc.Identity{PID: pid, PPID: r.pid, StartTicks: uint64(pid + 1000)}, nil
	}
	return r.identityFixtureReader.Identity(pid)
}
func (r *burstReader) Cgroup(pid int) (string, error) {
	if pid == r.pid || (pid >= 100000 && pid < 110000) {
		return r.cg, nil
	}
	return "", os.ErrNotExist
}
func (r *burstReader) Namespaces(pid int) (map[string]string, error) {
	if pid == r.pid {
		r.parentNamespaceReads.Add(1)
	} else {
		r.childNamespaceReads.Add(1)
	}
	deadline := time.Now().Add(15 * time.Microsecond)
	for time.Now().Before(deadline) {
	}
	return r.identityFixtureReader.Namespaces(pid)
}

func TestAttributionSustainedForkBurstDoesNotDisarmCoverage(t *testing.T) {
	s, inv := sourceService(t)
	target, _ := bindForPolling(t, s, inv)
	r := &burstReader{identityFixtureReader: identityFixtureReader{pid: target.InitPID, cg: "0::" + target.CgroupPath, ticks: 1000}}
	s.identities = identity.New(s.bootID, r, nil)
	adapter := &emittingSource{testSource: testSource{name: "burst_sensor", cap: source.Capability{Objective: source.EventTime, Mode: source.Event, NeedsAttribution: true}}}
	adapter.healthy.Store(true)
	s.sources = source.New(source.Options{HealthInterval: 10 * time.Millisecond, CallTimeout: time.Second}) // default 128+128 queues
	if err := s.sources.Register(adapter); err != nil {
		t.Fatal(err)
	}
	h := &captureHandler{delay: 200 * time.Microsecond}
	previous := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(previous) })
	ctx, cancel := context.WithCancel(t.Context())
	sourceDone, consumerDone := make(chan error, 1), make(chan struct{})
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
	now := time.Now()
	s.identities.Reconcile(t.Context(), identity.Snapshot{StartedAt: now, CapturedAt: now, ValidUntil: now.Add(3 * time.Second), Complete: true, Processes: []hostproc.Process{{Identity: hostproc.Identity{PID: 1, StartTicks: 1}, Cgroup: "0::/"}, {Identity: hostproc.Identity{PID: target.InitPID, StartTicks: 1000}, Cgroup: r.cg}}}, []identity.Root{{Ref: target.Key.String(), StoreID: "mine", BootID: s.bootID, Init: hostproc.Identity{PID: target.InitPID, StartTicks: 1000}, CgroupPath: target.CgroupPath}})
	const events = 10000
	const batch = 20
	ticker := time.NewTicker(4 * time.Millisecond) // 5,000 unique fork events/sec for two seconds
	defer ticker.Stop()
	start := time.Now()
	for sent := 0; sent < events; {
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		for i := 0; i < batch; i++ {
			pid := 100000 + sent
			obs := source.Observation{Kind: "process.fork", Result: "observed", PID: pid, PIDStartTicks: uint64(pid + 1000), ParentPID: target.InitPID, ParentStartTicks: 1000, CgroupID: 1234}
			if !adapter.send(obs) {
				t.Fatalf("fork burst overflowed at event %d: %+v", sent, s.sources.Status()[0])
			}
			sent++
		}
	}
	deadline := time.Now().Add(time.Second)
	for s.identities.Status().Matched != events {
		if time.Now().After(deadline) {
			t.Fatalf("burst did not resolve: graph=%+v alerts=%+v", s.identities.Status(), s.identities.Alerts()[0])
		}
		time.Sleep(time.Millisecond)
	}
	elapsed := time.Since(start)
	status, health := s.sources.Status()[0], s.identities.Status()
	if !status.Healthy || status.QueueDrops != 0 || status.LossCount != 0 || !health.Ready || health.Unknown != 0 || health.Ambiguous != 0 {
		t.Fatalf("consumer disarmed on burst: source=%+v graph=%+v", status, health)
	}
	if r.childNamespaceReads.Load() != events || r.parentNamespaceReads.Load() > 1+uint64(elapsed/identity.FactFreshFor)+2 || health.FactCacheHits < events-100 {
		t.Fatalf("fork reads not amortized: children=%d parent=%d health=%+v", r.childNamespaceReads.Load(), r.parentNamespaceReads.Load(), health)
	}
	// Drain final sampling summary before accounting for all provenance.
	cancel()
	<-consumerDone
	var samples, summarized uint64
	for _, record := range h.snapshot() {
		switch record.message {
		case "host observation attributed":
			samples++
		case "lifecycle observation logs sampled":
			summarized += record.attrs["suppressed"].(uint64)
		}
	}
	if samples > 100 || samples+summarized != events {
		t.Fatalf("unbounded/incomplete burst logs: samples=%d summarized=%d", samples, summarized)
	}
	t.Logf("processed %d unique forks in %s (%.0f events/sec), full parent reads=%d, lifecycle samples=%d", events, elapsed, float64(events)/elapsed.Seconds(), r.parentNamespaceReads.Load(), samples)
}
