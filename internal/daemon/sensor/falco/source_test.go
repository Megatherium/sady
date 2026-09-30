package falco

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
)

// Fields and envelope follow Falco's published JSON examples. This fixture is
// not a live Falco session: real activation additionally needs the safe rule.
func metricsFrame(t *testing.T, at time.Time, kernel, output uint64) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"hostname": "test-host", "rule": "Falco internal: metrics snapshot", "source": "internal", "time": at, "output_fields": map[string]any{"falco.version": "0.45.0", "scap.engine_name": "modern_ebpf", "falco.start_ts": 1748558559691326952, "falco.host_boot_ts": 1748555738000000000, "scap.n_drops": kernel, "falco.outputs_queue_num_drops": output}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func alertFrame(t *testing.T, rule, path string, pid int, at time.Time) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"hostname": "test-host", "rule": rule, "source": "syscall", "time": at, "output_fields": map[string]any{"proc.pid": pid, "proc.pid.ts": 1748558559691326952, "evt.type": "openat", "evt.dir": "<", "evt.rawres": 3, "fd.name": path}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestFalcoSchemaDoesNotInventIncarnationOrResolvedObjects(t *testing.T) {
	frame, err := Decode(alertFrame(t, "Access", "/etc/shadow", 123, time.Now()))
	o := frame.Observation
	if err != nil || o.PID != 123 || o.PIDStartTicks != 0 || o.CgroupID != 0 || len(o.NamespaceIDs) != 0 || o.ObjectInode != 0 || o.ObjectDevice != 0 || o.RawPath != "/etc/shadow" || o.Result != "succeeded" || o.Payload["process_start_epoch_ns"] != "1748558559691326952" {
		t.Fatalf("bad normalization: %+v %v", o, err)
	}
	p, err := New("").Probe(t.Context())
	if err != nil || p.Available || p.Scope.Host || len(p.Capabilities) != 0 {
		t.Fatal("unconfigured/filtered alert feed claimed coverage")
	}
	m, err := Decode(metricsFrame(t, time.Now(), 123, 456))
	if err != nil || m.Metrics.KernelDrops != 123 || m.Metrics.OutputDrops != 456 {
		t.Fatalf("wrong metrics fields: %+v %v", m, err)
	}
}
func TestFalcoRejectsWrongSchemaAndUnboundedEvidence(t *testing.T) {
	valid := alertFrame(t, "Access", "/safe", 123, time.Now())
	var v map[string]any
	json.Unmarshal(valid, &v)
	fields := v["output_fields"].(map[string]any)
	for _, key := range []string{"proc.pid", "proc.pid.ts", "evt.type", "evt.rawres"} {
		old := fields[key]
		delete(fields, key)
		b, _ := json.Marshal(v)
		if _, err := Decode(b); err == nil {
			t.Errorf("missing %s accepted", key)
		}
		fields[key] = old
	}
	for _, bad := range [][]byte{append(append([]byte{}, valid...), []byte("garbage")...), []byte(`{"process_exec":{}}`), []byte(strings.Repeat("x", MaxFrameBytes+1))} {
		if _, err := Decode(bad); err == nil {
			t.Fatal("wrong feed accepted")
		}
	}
	fields["fd.name"] = strings.Repeat("x", 4097)
	b, _ := json.Marshal(v)
	if _, err := Decode(b); err == nil {
		t.Fatal("oversized path accepted")
	}
}
func newTestRun(t *testing.T) *run {
	t.Helper()
	return &run{hostname: "test-host", witness: "/tmp/sady-falco-witness-test", witnessAt: time.Now().Add(-time.Second), ready: make(chan struct{}), emit: func(source.Observation) bool { return true }}
}
func TestFalcoActivationAndHealthRequireWitnessAndFreshMetrics(t *testing.T) {
	r := newTestRun(t)
	a := &Adapter{run: r}
	now := time.Now()
	r.accept(metricsFrame(t, now, 0, 0))
	select {
	case <-r.ready:
		t.Fatal("metrics alone activated source")
	default:
	}
	h, err := a.Health(t.Context())
	if err != nil || h.Healthy {
		t.Fatal("no safe event but healthy")
	}
	r.accept(alertFrame(t, WitnessRule, r.witness, os.Getpid(), now.Add(time.Millisecond)))
	select {
	case <-r.ready:
	default:
		t.Fatal("safe witness not admitted")
	}
	h, err = a.Health(t.Context())
	if err != nil || !h.Healthy {
		t.Fatalf("verified session not healthy: %+v %v", h, err)
	}
	r.mu.Lock()
	r.metricsReceived = time.Now().Add(-FreshFor)
	r.mu.Unlock()
	h, err = a.Health(t.Context())
	if err != nil || h.Healthy {
		t.Fatal("quiet/stale Falco kept coverage healthy")
	}
}
func TestFalcoKernelAndOutputLossOrRestartRemainDegraded(t *testing.T) {
	for _, kind := range []string{"kernel", "output", "reset", "restart", "timestamp replay", "missing metric"} {
		t.Run(kind, func(t *testing.T) {
			r := newTestRun(t)
			var reported uint64
			r.emit = func(o source.Observation) bool {
				if o.Kind == "source.loss" {
					reported = o.SensorLoss
				}
				return true
			}
			now := time.Now()
			r.accept(metricsFrame(t, now, 10, 20))
			r.accept(alertFrame(t, WitnessRule, r.witness, os.Getpid(), now.Add(time.Millisecond)))
			b := metricsFrame(t, now.Add(2*time.Millisecond), 10, 20)
			switch kind {
			case "kernel":
				b = metricsFrame(t, now.Add(2*time.Millisecond), 13, 20)
			case "output":
				b = metricsFrame(t, now.Add(2*time.Millisecond), 10, 23)
			case "reset":
				b = metricsFrame(t, now.Add(2*time.Millisecond), 0, 0)
			case "timestamp replay":
				b = metricsFrame(t, now, 10, 20)
			case "restart", "missing metric":
				var v map[string]any
				json.Unmarshal(b, &v)
				f := v["output_fields"].(map[string]any)
				if kind == "restart" {
					f["falco.start_ts"] = uint64(1748558559691326960)
				} else {
					delete(f, "scap.n_drops")
				}
				b, _ = json.Marshal(v)
			}
			r.accept(b)
			a := &Adapter{run: r}
			h, err := a.Health(t.Context())
			if err != nil || h.Healthy || h.SensorLoss == 0 || reported == 0 {
				t.Fatalf("lost source stayed healthy: %+v %v", h, err)
			}
			r.accept(metricsFrame(t, now.Add(3*time.Millisecond), 13, 23))
			h, _ = a.Health(t.Context())
			if h.Healthy {
				t.Fatal("fresh heartbeat erased gap")
			}
		})
	}
}
func TestFalcoTrustedPathRejectsRootlessFilesAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "events.jsonl")
	os.WriteFile(file, []byte("{}\n"), 0600)
	for _, path := range []string{file, filepath.Join(dir, "link"), "relative", "/tmp/../tmp/file"} {
		if path == filepath.Join(dir, "link") {
			os.Symlink(file, path)
		}
		f, err := openTrusted(path)
		if err == nil {
			f.Close()
			t.Fatal(fmt.Sprintf("untrusted path accepted: %s", path))
		}
	}
}

func TestFalcoCopytruncatePastPreviousOffsetIsDetected(t *testing.T) {
	name := filepath.Join(t.TempDir(), "output")
	old := []byte(strings.Repeat("old line\n", 50))
	if err := os.WriteFile(name, old, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tail := old[len(old)-256:]
	if err := checkBoundary(f, int64(len(old)), tail); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(strings.Repeat("new line\n", 100)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkBoundary(f, int64(len(old)), tail); err == nil {
		t.Fatal("copytruncate was hidden by a larger rewritten file")
	}
}

func TestFalcoCurrentSchemaDoesNotRequireDeprecatedDirection(t *testing.T) {
	b := alertFrame(t, "Access", "/safe", 123, time.Now())
	var v map[string]any
	json.Unmarshal(b, &v)
	delete(v["output_fields"].(map[string]any), "evt.dir")
	b, _ = json.Marshal(v)
	f, err := Decode(b)
	if err != nil || f.Observation.Result != "succeeded" || f.Observation.Payload["direction"] != "result" {
		t.Fatalf("current Falco schema rejected: %+v %v", f, err)
	}
	b = metricsFrame(t, time.Now(), 0, 0)
	json.Unmarshal(b, &v)
	v["output_fields"].(map[string]any)["falco.version"] = "0.99.0"
	b, _ = json.Marshal(v)
	if _, err := Decode(b); err == nil {
		t.Fatal("unverified future schema accepted")
	}
}
