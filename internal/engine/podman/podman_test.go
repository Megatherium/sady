package podman

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/spec"
)

// The fixture is a real `podman inspect` payload from podman 5.8, trimmed to
// the fields the adapter reads. Decoding against recorded output is the only
// way to notice that an engine upgrade renamed a field.
const inspectFixture = `[
  {
    "Id": "0376e97f0891e03d8dc6b4d1be9e2d88f17c73d9ab7eee9e66303c278f93c86d",
    "Created": "2026-09-27T19:26:46.41777415+02:00",
    "Name": "sady-agent",
    "ImageName": "docker.io/library/alpine:latest",
    "ProcessLabel": "system_u:system_r:container_t:s0:c498,c815",
    "AppArmorProfile": "",
    "EffectiveCaps": ["CAP_CHOWN", "CAP_FOWNER"],
    "BoundingCaps": ["CAP_CHOWN", "CAP_FOWNER", "CAP_SETUID"],
    "RestartCount": 0,
    "OCIRuntime": "crun",
    "State": {
      "Status": "running",
      "Running": true,
      "Paused": false,
      "Pid": 619998,
      "ExitCode": 0,
      "StartedAt": "2026-09-27T19:26:46.577314464+02:00",
      "CgroupPath": "/user.slice/user-1000.slice/libpod-0376e97f.scope"
    },
    "Config": {
      "User": "1000:1000",
      "Env": ["PATH=/usr/bin"],
      "Cmd": ["sleep", "30"]
    },
    "Mounts": [
      {
        "Type": "bind",
        "Source": "/var/sady/scratch",
        "Destination": "/scratch",
        "RW": true,
        "Options": ["nosuid", "nodev", "rbind"],
        "Propagation": "rprivate"
      }
    ],
    "HostConfig": {
      "Privileged": false,
      "ReadonlyRootfs": true,
      "CapAdd": ["CAP_CHOWN"],
      "CapDrop": ["CAP_SYS_ADMIN"],
      "SecurityOpt": ["no-new-privileges", "seccomp=/usr/share/containers/seccomp.json", "ambient-caps=CAP_CHOWN"],
      "Devices": [
        {"PathOnHost": "/dev/null", "PathInContainer": "/dev/null", "Permissions": "rwm"}
      ],
      "PidMode": "private",
      "IpcMode": "private",
      "UTSMode": "private",
      "NetworkMode": "pasta",
      "CgroupMode": "private",
      "UsernsMode": "keep-id",
      "Binds": ["/var/sady/scratch:/scratch:rw,rprivate,nosuid,nodev,rbind"],
      "Tmpfs": {"/run": "rw,nosuid,nodev,size=16m"},
      "PidsLimit": 512
    }
  }
]`

func TestDecodeInspectPausedRetainsLiveIdentity(t *testing.T) {
	// Podman 5.8.7 readback after `podman pause` reports this combination.
	paused := strings.Replace(inspectFixture, `"Status": "running"`, `"Status": "paused"`, 1)
	paused = strings.Replace(paused, `"Running": true`, `"Running": false`, 1)
	paused = strings.Replace(paused, `"Paused": false`, `"Paused": true`, 1)
	st, err := DecodeInspect([]byte(paused))
	if err != nil {
		t.Fatal(err)
	}
	if !st.Running || !st.Paused || st.Status != "paused" || st.PID != 619998 || st.CgroupPath != "/user.slice/user-1000.slice/libpod-0376e97f.scope" {
		t.Fatalf("paused container lost live identity: %+v", st)
	}
}

func TestDecodeInspectMapsSecurityFields(t *testing.T) {
	st, err := DecodeInspect([]byte(inspectFixture))
	if err != nil {
		t.Fatalf("DecodeInspect: %v", err)
	}

	if st.Name != "sady-agent" {
		t.Errorf("name: got %q", st.Name)
	}
	if !st.Running || st.Status != "running" || st.PID != 619998 {
		t.Errorf("liveness: running=%v status=%q pid=%d", st.Running, st.Status, st.PID)
	}
	if !st.ReadOnlyRoot {
		t.Error("read-only rootfs was not decoded")
	}
	if !st.NoNewPrivileges {
		t.Error("no-new-privileges was not decoded")
	}
	if st.SeccompProfile != "/usr/share/containers/seccomp.json" {
		t.Errorf("seccomp profile: got %q", st.SeccompProfile)
	}
	if len(st.AmbientCaps) != 1 || st.AmbientCaps[0] != "CAP_CHOWN" {
		t.Errorf("ambient caps: got %v", st.AmbientCaps)
	}
	if len(st.EffectiveCaps) != 2 {
		t.Errorf("effective caps: got %v", st.EffectiveCaps)
	}
	if st.UsernsIsHost {
		t.Error("keep-id must not be treated as a host user namespace")
	}
	if len(st.Mounts) != 1 || st.Mounts[0].Target != "/scratch" || !st.Mounts[0].IsWritable() {
		t.Errorf("mounts: got %+v", st.Mounts)
	}
	if !st.Mounts[0].HasOption("nosuid") {
		t.Errorf("mount options lost: %+v", st.Mounts[0])
	}
	if len(st.Devices) != 1 || st.Devices[0].PathOnHost != "/dev/null" {
		t.Errorf("devices: got %+v", st.Devices)
	}
	if st.PidsLimit != 512 {
		t.Errorf("pids limit: got %d", st.PidsLimit)
	}
	if st.SELinuxLabel == "" {
		t.Error("selinux label missing")
	}
}

func TestDecodeInspectEmptyArrayIsNotFound(t *testing.T) {
	if _, err := DecodeInspect([]byte("[]")); err != engine.ErrNotFound {
		t.Errorf("expected ErrNotFound, got %v", err)
	}
}

func TestRenderArgsDelegatesToHardener(t *testing.T) {
	e := New(Options{Binary: "podman"})
	if e.Name() != "podman" {
		t.Errorf("name: got %q", e.Name())
	}
	s := spec.Default()
	s.Name = "agent"
	s.Network.Mode = "host"
	if _, err := e.RenderArgs(s); err == nil {
		t.Error("expected the renderer to reject host networking under the default policy")
	}
}

func TestRunStreamsOutputAndReturnsID(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "podman")
	script := "#!/bin/sh\nprintf 'deadbeef\\n'\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	e := New(Options{Binary: fake})
	id, err := e.runForTest(t)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if id != "deadbeef" {
		t.Errorf("id: got %q", id)
	}
}

func (e *Engine) runForTest(t *testing.T) (string, error) {
	t.Helper()
	return e.Run(t.Context(), engine.RunRequest{Args: []string{"--name=x", "alpine", "true"}})
}

func TestActionRejectsUnknownAction(t *testing.T) {
	e := New(Options{Binary: "true"})
	if err := e.Action(t.Context(), "agent", "nuke"); err == nil {
		t.Error("expected an unsupported action to be refused")
	}
}

func TestLaunchUsesLabelsAndNeverReplacesName(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "podman")
	argsPath := filepath.Join(dir, "args")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsPath + "\nprintf '" + strings.Repeat("a", 64) + "\\n'\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	e := New(Options{Binary: fake})
	_, err := e.Run(t.Context(), engine.RunRequest{Args: []string{"--name=agent", "alpine"}, Labels: map[string]string{"sady.launch_id": "launch"}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSpace(string(raw)), "\n")
	want := []string{"run", "--detach", "--label=sady.launch_id=launch", "--name=agent", "alpine"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("run argv: got %q want %q", got, want)
	}
	if !CreateCommandMatches(append([]string{"/usr/bin/podman"}, got...), []string{"--name=agent", "alpine"}, map[string]string{"sady.launch_id": "launch"}) {
		t.Fatal("recorded exact command rejected")
	}
	if CreateCommandMatches(append([]string{"podman"}, got...), []string{"--name=agent", "alpine", "--privileged"}, map[string]string{"sady.launch_id": "launch"}) {
		t.Fatal("tampered command accepted")
	}
}

func TestConfiguredStoreInventoryAndEvents(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "podman")
	fixture := filepath.Join(dir, "inspect.json")
	withLabel := strings.Replace(inspectFixture, `"User": "1000:1000"`, `"Labels": {"sady.managed": "true"}, "User": "1000:1000"`, 1)
	if err := os.WriteFile(fixture, []byte(withLabel), 0o600); err != nil {
		t.Fatal(err)
	}
	id := "0376e97f0891e03d8dc6b4d1be9e2d88f17c73d9ab7eee9e66303c278f93c86d"
	script := "#!/bin/sh\nif [ \"$1\" != '--remote' ] || [ \"$2\" != '--url=unix:///run/operator/podman.sock' ]; then exit 19; fi\nshift 2\ncase \"$1\" in\n ps) printf '[{\"Id\":\"" + id + "\"}]\\n' ;;\n inspect) cat " + fixture + " ;;\n events) printf '{\"ID\":\"" + id + "\",\"Status\":\"start\",\"timeNano\":1780000000000000000}\\n' ;;\n *) exit 20 ;;\nesac\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	e := New(Options{Binary: fake, RemoteSocket: "/run/operator/podman.sock"})
	states, err := e.ListManaged(t.Context())
	if err != nil || len(states) != 1 || states[0].ID != id {
		t.Fatalf("inventory: %+v %v", states, err)
	}
	if _, err := e.InspectID(t.Context(), strings.Repeat("a", 64)); err == nil {
		t.Fatal("wrong full ID accepted")
	}
	if _, err := e.InspectID(t.Context(), id[:12]); err == nil {
		t.Fatal("short ID accepted")
	}
	var events []engine.Event
	if err := e.Events(t.Context(), time.Time{}, func(event engine.Event) error { events = append(events, event); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].ContainerID != id || events[0].Action != "start" || events[0].At.UnixNano() != 1780000000000000000 {
		t.Fatalf("events: %+v", events)
	}
}

func TestManagedListToleratesRemovalBetweenListAndInspect(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "podman")
	id := strings.Repeat("a", 64)
	script := "#!/bin/sh\ncase \"$1\" in\n ps) printf '[{\"Id\":\"" + id + "\"}]\\n' ;;\n inspect) echo 'no such container' >&2; exit 125 ;;\n esac\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	states, err := New(Options{Binary: fake}).ListManaged(t.Context())
	if err != nil || len(states) != 0 {
		t.Fatalf("removal race: %+v %v", states, err)
	}
}
