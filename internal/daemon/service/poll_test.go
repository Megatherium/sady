package service

import (
	"context"
	"encoding/json"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/protocol"
	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/finding"
	"github.com/sloth/sady/internal/hostproc"
	"github.com/sloth/sady/internal/spec"
	"github.com/sloth/sady/internal/verify"
)

type recordedTasks struct{ drift atomic.Bool }

func (*recordedTasks) Observe(int) verify.Host { panic("poll must scan all tasks") }
func (f *recordedTasks) Scan(ctx context.Context, st engine.State) verify.TaskScan {
	init := hostproc.Identity{PID: st.PID, StartTicks: 1000}
	h := verify.Host{Available: true, Mounts: []hostproc.MountEntry{{Source: "overlay", Target: "/", FSType: "overlay"}}, UIDMap: "0 1000 65536", Credentials: &hostproc.Credentials{UIDs: [4]int{1000, 1000, 1000, 1000}}}
	if f.drift.Load() {
		h.Mounts = append(h.Mounts, hostproc.MountEntry{Source: "tmpfs", Target: "/after-restart", FSType: "tmpfs"})
	}
	return verify.TaskScan{Init: init, Tasks: []verify.Task{{Identity: init, Host: h}}, Scope: "cgroup_and_live_descendants", TaskCount: 1}
}
func bindForPolling(t *testing.T, s *Service, inv *fakeInventory) (BoundTarget, engine.State) {
	t.Helper()
	peer := protocol.Peer{UID: uint32(os.Getuid())}
	workload := spec.Default()
	prep := s.Handle(t.Context(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, workload)})
	if prep.Error != nil {
		t.Fatal(prep.Error)
	}
	st := managedState(t, prep.Data.(PrepareResult), workload)
	inv.states[st.ID] = st
	raw, _ := json.Marshal(BindRequest{LaunchID: prep.Data.(PrepareResult).LaunchID, ContainerID: st.ID})
	resp := s.Handle(t.Context(), peer, protocol.Request{Method: "bind", StoreID: "mine", Payload: raw})
	if resp.Error != nil {
		t.Fatal(resp.Error)
	}
	return resp.Data.(BoundTarget), st
}
func runPollDirect(t *testing.T, s *Service, target BoundTarget) {
	t.Helper()
	key := target.Key.StoreID + ":" + target.Key.ContainerID
	if s.polls[key] == nil {
		s.polls[key] = newPollSlot(verify.NewRecord())
	}
	s.pollTarget(t.Context(), pollJob{key: key, target: target, policy: *s.policies[key], slot: s.polls[key]})
}
func TestPollPolicyAndBaselineSurviveRestartAndCompaction(t *testing.T) {
	s, inv, reopen := persistentFixture(t)
	target, _ := bindForPolling(t, s, inv)
	scanner := &recordedTasks{}
	s.verifier = verify.New().WithProber(scanner)
	runPollDirect(t, s, target)
	key := "mine:" + target.Key.ContainerID
	original := s.polls[key].durable
	if original.Baseline == nil || original.Init.StartTicks != 1000 {
		t.Fatal("baseline not durably captured")
	}
	s.compactAtBytes = 0
	if err := s.CompactIfNeeded(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen()
	defer s.Close()
	if s.policies[key] == nil || s.polls[key] == nil || !s.polls[key].durable.Baseline.CapturedAt.Equal(original.Baseline.CapturedAt) {
		t.Fatal("restart lost policy or original capture")
	}
	scanner.drift.Store(true)
	s.verifier = verify.New().WithProber(scanner)
	runPollDirect(t, s, target)
	status := s.polls[key].status
	if status.Worst != finding.High.String() || !status.Scan.BaselineCapturedAt.Equal(original.Baseline.CapturedAt) {
		t.Fatalf("restart established a new baseline hiding drift: %+v", status)
	}
	s.pollRunning = true
	response := s.status("mine", uint32(os.Getuid()))
	var pollMet, eventMet bool
	for _, row := range response.Targets[0].Coverage {
		pollMet = pollMet || row.Met(source.Poll)
		eventMet = eventMet || row.Met(source.Event)
	}
	if !pollMet || eventMet {
		t.Fatal("snapshot coverage missing or promoted into event coverage")
	}
	// Stopping the scheduler immediately removes active coverage, even when
	// the last report was fresh and successful.
	s.pollRunning = false
	for _, row := range s.status("mine", uint32(os.Getuid())).Targets[0].Coverage {
		if row.Met(source.Poll) {
			t.Fatal("stopped scheduler still claimed coverage")
		}
	}
}
func TestFaultedJournalDoesNotPublishSuccessfulBaseline(t *testing.T) {
	s, inv, _ := persistentFixture(t)
	target, _ := bindForPolling(t, s, inv)
	s.verifier = verify.New().WithProber(&recordedTasks{})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	runPollDirect(t, s, target)
	slot := s.polls["mine:"+target.Key.ContainerID]
	if slot.status.Scan.Complete || slot.status.Reason == "" || slot.durable.Baseline != nil || !slot.status.Scan.LastSuccess.IsZero() {
		t.Fatal("failed baseline write published healthy capture")
	}
}

type blockedPIDScanner struct {
	entered chan struct{}
	fast    chan struct{}
	slowPID int
}

func (*blockedPIDScanner) Observe(int) verify.Host { panic("init fallback used") }
func (s *blockedPIDScanner) Scan(ctx context.Context, st engine.State) verify.TaskScan {
	if st.PID == s.slowPID {
		s.entered <- struct{}{}
		<-ctx.Done()
		return verify.TaskScan{Scope: "unknown", Reason: ctx.Err().Error()}
	}
	select {
	case s.fast <- struct{}{}:
	default:
	}
	return verify.TaskScan{Scope: "unknown", Reason: "recorded fast target"}
}
func TestSlowTargetDoesNotBlockOtherTargetOrStatus(t *testing.T) {
	s, inv := sourceService(t)
	target, st := bindForPolling(t, s, inv)
	key := "mine:" + target.Key.ContainerID
	other := target
	other.Key.ContainerID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	other.InitPID++
	ost := st
	ost.ID = other.Key.ContainerID
	ost.PID = other.InitPID
	inv.states[ost.ID] = ost
	s.targets["mine:"+ost.ID] = other
	s.policies["mine:"+ost.ID] = s.policies[key]
	scanner := &blockedPIDScanner{entered: make(chan struct{}, 8), fast: make(chan struct{}, 8), slowPID: st.PID}
	s.verifier = verify.New().WithProber(scanner)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	ready := make(chan struct{})
	go func() { s.runPolls(ctx, ready); close(done) }()
	<-ready
	t.Cleanup(func() { cancel(); <-done })
	select {
	case <-scanner.entered:
	case <-time.After(time.Second):
		t.Fatal("slow target not scanned")
	}
	select {
	case <-scanner.fast:
	case <-time.After(time.Second):
		t.Fatal("slow target stalled other target")
	}
	statusDone := make(chan struct{})
	go func() { s.status("mine", uint32(os.Getuid())); close(statusDone) }()
	select {
	case <-statusDone:
	case <-time.After(time.Second):
		t.Fatal("poll held registry lock over slow work")
	}
}
func sourceService(t *testing.T) (*Service, *fakeInventory) {
	t.Helper()
	inv := &fakeInventory{states: map[string]engine.State{}}
	return NewWithInventories(testConfig(uint32(os.Getuid())), map[string]engine.Inventory{"mine": inv}), inv
}
func TestPollStoreTimeoutMapsToUncertain(t *testing.T) {
	s, inv := sourceService(t)
	target, _ := bindForPolling(t, s, inv)
	s.storeTimeout = 10 * time.Millisecond
	s.inventories["mine"] = &silentInventory{entered: make(chan string, 8)}
	runPollDirect(t, s, target)
	slot := s.polls["mine:"+target.Key.ContainerID]
	if !slot.status.Scan.TimedOut || slot.status.Scan.Complete || s.targets["mine:"+target.Key.ContainerID].Phase != "uncertain" {
		t.Fatal("store timeout did not degrade scan and target")
	}
}

type batchedRecordedProber struct {
	recordedTasks
	captures atomic.Int64
}

func (p *batchedRecordedProber) CaptureCensus(context.Context) *verify.ProcCensus {
	p.captures.Add(1)
	now := time.Now()
	return &verify.ProcCensus{StartedAt: now, CapturedAt: now, ValidUntil: now.Add(verify.CensusMaxAge)}
}
func (p *batchedRecordedProber) WithCensus(c *verify.ProcCensus) verify.Prober {
	return censusBoundRecords{p, c}
}

type censusBoundRecords struct {
	parent *batchedRecordedProber
	census *verify.ProcCensus
}

func (p censusBoundRecords) Observe(pid int) verify.Host { return p.parent.Observe(pid) }
func (p censusBoundRecords) Scan(ctx context.Context, st engine.State) verify.TaskScan {
	scan := p.parent.Scan(ctx, st)
	scan.Census = p.census
	return scan
}
func TestSchedulerSharesOneCensusForDispatchedTargets(t *testing.T) {
	s, inv := sourceService(t)
	target, st := bindForPolling(t, s, inv)
	other := target
	other.Key.ContainerID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	other.InitPID++
	ost := st
	ost.ID = other.Key.ContainerID
	ost.PID = other.InitPID
	inv.states[ost.ID] = ost
	s.targets["mine:"+ost.ID] = other
	s.policies["mine:"+ost.ID] = s.policies["mine:"+target.Key.ContainerID]
	prober := &batchedRecordedProber{}
	s.verifier = verify.New().WithProber(prober)
	jobs := make(chan pollJob, 2)
	available := make(chan struct{}, 2)
	available <- struct{}{}
	available <- struct{}{}
	s.dispatchPollBatch(t.Context(), jobs, available, 0)
	if len(jobs) != 2 || prober.captures.Load() != 1 {
		t.Fatal("batch did not share one census")
	}
	var captured time.Time
	for range 2 {
		job := <-jobs
		s.pollTarget(t.Context(), job)
		at := job.slot.status.Scan.CensusCapturedAt
		if at.IsZero() {
			t.Fatal("shared census timestamp missing")
		}
		if !captured.IsZero() && !captured.Equal(at) {
			t.Fatal("targets used different census")
		}
		captured = at
	}
	// No free worker capacity must not trigger another full-host census.
	s.dispatchPollBatch(t.Context(), jobs, available, 0)
	if prober.captures.Load() != 1 {
		t.Fatal("busy scheduler amplified census work")
	}
}
