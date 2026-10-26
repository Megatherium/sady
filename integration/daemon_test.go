//go:build integration && linux

package integration

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/action"
	"github.com/sloth/sady/internal/daemon/client"
	"github.com/sloth/sady/internal/daemon/collector"
	"github.com/sloth/sady/internal/daemon/config"
	"github.com/sloth/sady/internal/daemon/protocol"
	"github.com/sloth/sady/internal/daemon/service"
	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/engine/podman"
	"github.com/sloth/sady/internal/hostproc"
	"github.com/sloth/sady/internal/spec"
	"gopkg.in/yaml.v3"
)

// This runs the production daemon executable, its real control protocol, a
// private Podman API service and a durable TLS collector. No fake inventory or
// observation injection is used. It creates only uniquely named containers;
// audit/nft management and host canaries remain disabled. Privileged boundary
// and packaged-systemd scenarios need their separate disposable-host run.
func TestLiveDaemonPodmanRecovery(t *testing.T) {
	if os.Getenv("SADY_TEST_DAEMON") != "1" {
		t.Skip("set SADY_TEST_DAEMON=1 to create real Podman containers and run the foreground daemon")
	}
	f := newLiveDaemon(t)
	f.startDaemon(t)
	f.waitStatus(t, func(s service.Status) bool { return s.Collector.Healthy })

	t.Run("version_and_operator_authorization", func(t *testing.T) {
		r := f.call(t, protocol.Request{Version: 1, Method: "status"})
		if r.Error == nil || r.Error.Code != "incompatible_version" {
			t.Fatalf("v1 request accepted: %+v", r)
		}
		if os.Geteuid() != 0 {
			for _, method := range []string{"reprobe", "reset", "unfreeze"} {
				r := f.call(t, protocol.Request{Method: method})
				if r.Error == nil || r.Error.Code != "unauthorized" {
					t.Fatalf("nonroot %s: %+v", method, r)
				}
			}
		}
	})

	var id string
	var key service.TargetKey
	if !t.Run("bind_real_create_command", func(t *testing.T) {
		s := f.workload(t, "bound")
		f.cleanupContainer(s.Name)
		s.Daemon.Required = true
		args, err := f.engine.RenderArgs(s)
		if err != nil {
			t.Fatal(err)
		}
		result, err := client.Start(t.Context(), f.engine, engine.RunRequest{Spec: s, Args: args}, client.Options{
			Socket: f.config.Socket, StoreID: "live", OnDaemonAbsent: "refuse", Invocation: service.Invocation{Binary: "podman"},
		})
		if err != nil || !result.Bound {
			t.Fatalf("real prepare/run/bind: %+v %v", result, err)
		}
		id = result.ID
		status := f.waitStatus(t, func(s service.Status) bool { return len(s.Targets) == 1 && s.Targets[0].Phase == "monitoring" })
		key = status.Targets[0].Key
		if key.ContainerID != id || status.Targets[0].InitPID <= 1 || status.Targets[0].CgroupPath == "" || status.Journal.State != "ok" {
			t.Fatalf("incomplete real binding: %+v", status)
		}
		t.Logf("bound full ID, recorded argv, PID and cgroup; start-to-bind gap %s", status.Targets[0].StartToBindGap)
	}) {
		t.FailNow()
	}

	t.Run("strict_missing_coverage_refuses_before_run", func(t *testing.T) {
		s := f.workload(t, "strict")
		// Continuous events have no pre-execution identity hook on any host.
		s.Daemon.ContinuousEvents = true
		f.refusePrepare(t, s, "continuous_events")
		if _, err := f.engine.Inspect(t.Context(), s.Name); !errors.Is(err, engine.ErrNotFound) {
			t.Fatalf("refused launch unexpectedly exists or inspect failed: %v", err)
		}
	})

	t.Run("sigterm_restart_and_sigkill_replay", func(t *testing.T) {
		f.daemon.stop(t, syscall.SIGTERM)
		if _, err := os.Lstat(f.config.Socket); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("graceful stop left socket: %v", err)
		}
		f.startDaemon(t)
		f.assertTarget(t, key, "monitoring")
		before := f.status(t).Collector
		f.daemon.stop(t, syscall.SIGKILL)
		// The unclean exit leaves a stale control socket. Startup must safely
		// replace it while recovering the same target and outbox host identity.
		f.startDaemon(t)
		f.assertTarget(t, key, "monitoring")
		after := f.waitStatus(t, func(s service.Status) bool { return s.Collector.Healthy }).Collector
		if after.HostID != before.HostID || after.RecoveryLoss <= before.RecoveryLoss || after.LastSequence < before.LastSequence {
			t.Fatalf("outbox crash recovery lost identity/cursor/loss: before=%+v after=%+v", before, after)
		}
	})

	t.Run("collector_outage_exhaustion_and_recovery", func(t *testing.T) {
		f.outage.Store(true)
		f.waitStatus(t, func(s service.Status) bool { return !s.Collector.Healthy && s.Collector.Error != "" })
		deadline := time.Now().Add(10 * time.Second)
		for i := 0; ; i++ {
			s := f.status(t)
			if s.Collector.Full && s.Collector.Dropped > 0 {
				break
			}
			if i >= 64 || time.Now().After(deadline) {
				t.Fatalf("outage did not expose bounded spool exhaustion: %+v", s.Collector)
			}
			// Prepare records are genuine durable registry evidence; no
			// container or fabricated sensor observation is needed to fill it.
			f.prepare(t, f.workload(t, fmt.Sprintf("spool-%d", i)))
		}
		s := f.workload(t, "remote-required")
		s.Daemon.RemoteDelivery = true
		f.refusePrepare(t, s, "remote_delivery")
		f.assertTarget(t, key, "monitoring")
		full := f.status(t).Collector
		if full.SpoolBytes > full.MaxSpoolBytes || full.Healthy {
			t.Fatalf("spool bound/health violated: %+v", full)
		}
		f.waitDeadman(t)
		f.outage.Store(false)
		recovered := f.waitStatus(t, func(s service.Status) bool {
			return s.Collector.Healthy && s.Collector.AcknowledgedLoss == s.Collector.LossGeneration
		}).Collector
		if recovered.Dropped < full.Dropped || recovered.Acknowledged < full.Acknowledged {
			t.Fatalf("recovery erased loss/cursor: full=%+v recovered=%+v", full, recovered)
		}
		t.Logf("spool exhaustion reported %d drops; recovered after acknowledging loss generation %d", recovered.Dropped, recovered.AcknowledgedLoss)
	})

	t.Run("paused_target_survives_daemon_stop_and_start", func(t *testing.T) {
		before, err := f.engine.InspectID(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		reader := hostproc.Reader{}
		init, err := reader.Identity(before.PID)
		if err != nil {
			t.Fatal(err)
		}
		target := action.Target{ID: id, Init: init, CgroupPath: before.CgroupPath, Matches: func(st engine.State) bool {
			return st.StartedAt.Equal(key.StartedAt) && st.PID == before.PID && st.CgroupPath == before.CgroupPath
		}}
		f.podman(t, "pause", id)
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if st, err := f.engine.InspectID(ctx, id); err == nil && st.Paused {
				if err := f.engine.Action(ctx, id, "unfreeze"); err != nil {
					t.Errorf("release fixture pause: %v", err)
				}
			}
		}()
		f.daemon.stop(t, syscall.SIGTERM)
		if paused := f.podman(t, "inspect", "--format", "{{.State.Paused}}", id); paused != "true" {
			t.Fatalf("daemon exit released engine pause: %s", paused)
		}
		f.startDaemon(t)
		f.assertTarget(t, key, "monitoring")
		if paused := f.podman(t, "inspect", "--format", "{{.State.Paused}}", id); paused != "true" {
			t.Fatalf("daemon startup released engine pause: %s", paused)
		}
		t.Run("verified_action_readback", func(t *testing.T) {
			cgroup, err := reader.Cgroup(before.PID)
			if err != nil {
				t.Fatal(err)
			}
			exact, child := false, false
			for _, line := range strings.Split(cgroup, "\n") {
				fields := strings.SplitN(line, ":", 3)
				if len(fields) == 3 && fields[2] == before.CgroupPath {
					exact = true
				}
				if len(fields) == 3 && strings.HasPrefix(fields[2], before.CgroupPath+"/") {
					child = true
				}
			}
			if !exact && child {
				t.Skipf("action requires exact init cgroup; engine scope=%q host membership=%q; delegated child topology is unsupported", before.CgroupPath, cgroup)
			}
			result := action.Execute(t.Context(), target, "freeze", f.engine.InspectID, f.engine, reader)
			if !result.Verified || !result.AlreadyApplied {
				t.Fatalf("paused readback failed to suppress duplicate freeze: %+v", result)
			}
			result = action.Execute(t.Context(), target, "unfreeze", f.engine.InspectID, f.engine, reader)
			if !result.Verified || result.AlreadyApplied {
				t.Fatalf("verified exact-ID unfreeze failed: %+v", result)
			}
		})
		// This verifies an operator-applied pause and lifecycle readback. It
		// does not claim critical nomination or independent host freezer proof.
	})

	t.Run("downtime_deadman_and_name_reuse", func(t *testing.T) {
		f.daemon.stop(t, syscall.SIGTERM)
		f.waitDeadman(t)
		f.podman(t, "rm", "--force", id)
		// Reuse the old name while the daemon cannot see the remove event.
		// Copy the old labels as a store owner could; identity must still
		// remain tied to the missing immutable ID.
		s := f.workload(t, "bound")
		f.cleanupContainer(s.Name)
		f.podman(t, "run", "--detach", "--name="+s.Name, "--label=sady.managed=true", f.image, "sleep", "300")
		f.startDaemon(t)
		f.assertTarget(t, key, "uncertain")
		status := f.status(t)
		if !strings.Contains(status.Targets[0].Reason, "name reused") || status.Targets[0].Key.ContainerID != id {
			t.Fatalf("name reuse redirected binding: %+v", status.Targets)
		}
		f.waitStatus(t, func(s service.Status) bool {
			for _, sensor := range s.Sources {
				if sensor.Name == "collector" && sensor.Healthy && s.Collector.Healthy {
					return true
				}
			}
			return false
		})
	})

	t.Run("host_sensor_matrix", func(t *testing.T) {
		for _, sensor := range f.status(t).Sources {
			t.Run(sensor.Name, func(t *testing.T) {
				if !sensor.Healthy {
					t.Skipf("live mechanism unavailable/degraded: state=%s reason=%s", sensor.State, sensor.Reason)
				}
				t.Logf("healthy source scope=%+v capabilities=%+v; health alone does not validate boundary scenarios", sensor.Scope, sensor.Capabilities)
			})
		}
	})
}

type liveProcess struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error // read only after done closes
}

func startLiveProcess(t *testing.T, logPath, binary string, args ...string) *liveProcess {
	t.Helper()
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	p := &liveProcess{cmd: exec.Command(binary, args...), done: make(chan struct{})}
	p.cmd.Stdout, p.cmd.Stderr = log, log
	if err := p.cmd.Start(); err != nil {
		log.Close()
		t.Fatal(err)
	}
	go func() { p.err = p.cmd.Wait(); log.Close(); close(p.done) }()
	return p
}

func (p *liveProcess) stop(t *testing.T, signal syscall.Signal) {
	t.Helper()
	select {
	case <-p.done:
		return
	default:
	}
	if err := p.cmd.Process.Signal(signal); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Error(err)
	}
	select {
	case <-p.done:
		if signal == syscall.SIGTERM && p.err != nil {
			t.Errorf("process did not stop cleanly: %v", p.err)
		}
	case <-time.After(15 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.done
		t.Error("process shutdown exceeded 15 seconds")
	}
}

type liveDaemon struct {
	owner                    *testing.T
	dir, binary, image, name string
	config                   config.Config
	engine                   *podman.Engine
	daemon                   *liveProcess
	receiver                 *collector.Receiver
	outage                   atomic.Bool
}

func newLiveDaemon(t *testing.T) *liveDaemon {
	t.Helper()
	if _, err := exec.LookPath("podman"); err != nil {
		t.Skipf("Podman unavailable: %v", err)
	}
	// Keep Unix socket paths below sockaddr_un's limit even with long test names.
	dir, err := os.MkdirTemp("", "sady-live-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	f := &liveDaemon{owner: t, dir: dir, name: filepath.Base(dir), image: os.Getenv("SADY_TEST_IMAGE"), engine: podman.New(podman.Options{})}
	if f.image == "" {
		f.image = "docker.io/library/alpine:3.20"
	}
	t.Log(f.podman(t, "info", "--format", "{{.Version.Version}} rootless={{.Host.Security.Rootless}} cgroups={{.Host.CgroupsVersion}}"))
	// Require an existing image. An explicit pull can be done before this test.
	f.podman(t, "image", "inspect", f.image, "--format", "{{.Id}}")
	t.Logf("host=%s arch=%s uid=%d", commandLive(t, "uname", "-sr"), commandLive(t, "uname", "-m"), os.Geteuid())
	f.binary = filepath.Join(dir, "sady")
	commandLive(t, "go", "build", "-o", f.binary, "../cmd/sady")
	t.Cleanup(func() {
		for _, log := range []string{"daemon.log", "podman.log"} {
			if t.Failed() {
				raw, _ := os.ReadFile(filepath.Join(dir, log))
				t.Logf("%s:\n%s", log, raw)
			}
		}
	})
	api := filepath.Join(dir, "podman.sock")
	apiProcess := startLiveProcess(t, filepath.Join(dir, "podman.log"), "podman", "system", "service", "--time=0", "unix://"+api)
	t.Cleanup(func() { apiProcess.stop(t, syscall.SIGTERM) })
	waitLive(t, "private Podman service", func() bool { _, err := os.Stat(api); return err == nil })
	kind := "rootless"
	if os.Geteuid() == 0 {
		kind = "rootful"
	}
	f.config = config.Config{
		Socket: filepath.Join(dir, "daemon.sock"), StateDir: filepath.Join(dir, "state"), AllowedUsers: []uint32{uint32(os.Geteuid())},
		Stores:    []config.Store{{ID: "live", OwnerUID: uint32(os.Geteuid()), Kind: kind, Socket: api}},
		Launch:    config.Launch{OnDaemonAbsent: "refuse"},
		Interdict: config.Interdict{Action: "log", RequireConfirmedIdentity: true},
	}
	f.setupCollector(t)
	return f
}

func (f *liveDaemon) setupCollector(t *testing.T) {
	t.Helper()
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	o, err := collector.Open(filepath.Join(f.config.StateDir, "collector"), strings.TrimSpace(string(boot)), 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	host := o.Status().HostID
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	// A private per-test token is sufficient; it is never installed on the host.
	token := "sady-live-test-token-" + f.name + "-credential"
	f.receiver, err = collector.OpenReceiver(filepath.Join(f.dir, "receiver"), 3*time.Second, collector.BearerHosts(map[string]string{token: host}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.receiver.Close() })
	if err := f.receiver.Enroll(host); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.outage.Load() {
			http.Error(w, "injected outage", http.StatusServiceUnavailable)
			return
		}
		f.receiver.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	ca, credential := filepath.Join(f.dir, "collector.pem"), filepath.Join(f.dir, "collector.token")
	for path, raw := range map[string][]byte{ca: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), credential: []byte(token)} {
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	f.config.Collector = config.Collector{URL: server.URL, CAFile: ca, TokenFile: credential, Heartbeat: spec.Duration{Duration: time.Second}, MaxSpoolBytes: 64 << 10}
}

func (f *liveDaemon) startDaemon(t *testing.T) {
	t.Helper()
	if err := f.config.Validate(); err != nil {
		t.Fatal(err)
	}
	// Duration supports YAML input as a scalar. Build the operator-facing
	// document explicitly rather than serializing its internal wrapper struct.
	raw, err := yaml.Marshal(map[string]any{
		"socket": f.config.Socket, "state_dir": f.config.StateDir, "allowed_users": f.config.AllowedUsers,
		"stores": f.config.Stores, "launch": f.config.Launch, "interdict": f.config.Interdict,
		"collector": map[string]any{"url": f.config.Collector.URL, "ca_file": f.config.Collector.CAFile,
			"token_file": f.config.Collector.TokenFile, "heartbeat": "1s", "max_spool_bytes": f.config.Collector.MaxSpoolBytes},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.dir, "daemon.yaml")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	f.daemon = startLiveProcess(t, filepath.Join(f.dir, "daemon.log"), f.binary, "daemon", "-f", path)
	process := f.daemon
	f.owner.Cleanup(func() { process.stop(f.owner, syscall.SIGTERM) })
	waitLive(t, "foreground daemon startup", func() bool {
		select {
		case <-f.daemon.done:
			t.Fatalf("daemon exited: %v", f.daemon.err)
		default:
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		r, err := protocol.Call(ctx, f.config.Socket, protocol.Request{Method: "status", StoreID: "live"})
		return err == nil && r.Error == nil
	})
}

func (f *liveDaemon) workload(t *testing.T, suffix string) spec.Spec {
	t.Helper()
	s := spec.Default()
	s.Name, s.Image, s.User, s.Command = f.name+"-"+suffix, f.image, "1000:1000", []string{"sleep", "300"}
	s.Monitor.Interval = spec.Duration{Duration: time.Second}
	s, err := s.ApplyDefaults()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (f *liveDaemon) cleanupContainer(name string) {
	// Register on the fixture owner so a subtest can leave its workload alive
	// for subsequent real crash/restart scenarios. Register before launching.
	f.owner.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := f.engine.Remove(ctx, name); err != nil && !errors.Is(err, engine.ErrNotFound) {
			if !strings.Contains(err.Error(), "no container") && !strings.Contains(err.Error(), "no such") {
				f.owner.Errorf("remove test container %s: %v", name, err)
			}
		}
	})
}

func (f *liveDaemon) prepareRequest(t *testing.T, s spec.Spec) protocol.Request {
	t.Helper()
	args, err := f.engine.RenderArgs(s)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(service.PrepareRequest{Spec: s, RenderedArgs: args, RendererVersion: service.RendererVersion, Invocation: service.Invocation{Binary: "podman"}})
	if err != nil {
		t.Fatal(err)
	}
	return protocol.Request{Method: "prepare", StoreID: "live", Payload: raw}
}

func (f *liveDaemon) prepare(t *testing.T, s spec.Spec) {
	t.Helper()
	r := f.call(t, f.prepareRequest(t, s))
	if r.Error != nil {
		t.Fatalf("prepare: %+v", r.Error)
	}
}

func (f *liveDaemon) refusePrepare(t *testing.T, s spec.Spec, missing string) {
	t.Helper()
	r := f.call(t, f.prepareRequest(t, s))
	var result service.PrepareResult
	decodeLive(t, r.Data, &result)
	if r.Error == nil || r.Error.Code != "coverage_unavailable" || result.Disposition != "refused" {
		t.Fatalf("strict prepare not refused: %+v", r)
	}
	for _, name := range result.Missing {
		if name == missing {
			return
		}
	}
	t.Fatalf("refusal omitted missing %s: %+v", missing, result)
}

func (f *liveDaemon) call(t *testing.T, req protocol.Request) protocol.Response {
	t.Helper()
	r, err := protocol.Call(t.Context(), f.config.Socket, req)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (f *liveDaemon) status(t *testing.T) service.Status {
	t.Helper()
	r := f.call(t, protocol.Request{Method: "status", StoreID: "live"})
	if r.Error != nil {
		t.Fatalf("status: %+v", r.Error)
	}
	var s service.Status
	decodeLive(t, r.Data, &s)
	return s
}

func (f *liveDaemon) waitStatus(t *testing.T, ready func(service.Status) bool) service.Status {
	t.Helper()
	var s service.Status
	defer func() {
		if t.Failed() {
			for _, target := range s.Targets {
				t.Logf("last target phase=%s reason=%s id=%s", target.Phase, target.Reason, target.Key.ContainerID)
			}
			t.Logf("last collector status: %+v", s.Collector)
		}
	}()
	waitLive(t, "daemon status condition", func() bool { s = f.status(t); return ready(s) })
	return s
}

func (f *liveDaemon) waitDeadman(t *testing.T) {
	t.Helper()
	waitLive(t, "collector heartbeat expiry", func() bool {
		now := time.Now()
		for _, alert := range f.receiver.Alerts(now) {
			// Loss and backlog also produce alerts. Only an expired lease
			// demonstrates the collector's independent deadman behavior.
			if !alert.HeartbeatExpires.IsZero() && !now.Before(alert.HeartbeatExpires) {
				return true
			}
		}
		return false
	})
}

func (f *liveDaemon) assertTarget(t *testing.T, key service.TargetKey, phase string) {
	t.Helper()
	s := f.waitStatus(t, func(s service.Status) bool { return len(s.Targets) == 1 && s.Targets[0].Phase == phase })
	if s.Targets[0].Key != key || s.Journal.State != "ok" {
		t.Fatalf("target identity or journal changed: %+v", s)
	}
}

func (f *liveDaemon) podman(t *testing.T, args ...string) string {
	t.Helper()
	return commandLive(t, "podman", args...)
}

func commandLive(t *testing.T, binary string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", binary, args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func decodeLive(t *testing.T, data, into any) {
	t.Helper()
	raw, err := json.Marshal(data)
	if err == nil {
		err = json.Unmarshal(raw, into)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func waitLive(t *testing.T, label string, ready func() bool) {
	t.Helper()
	deadline := time.NewTimer(20 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for !ready() {
		select {
		case <-tick.C:
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s", label)
		}
	}
}
