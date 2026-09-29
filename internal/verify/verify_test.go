package verify

import (
	"context"
	"testing"
	"time"

	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/finding"
	"github.com/sloth/sady/internal/hostproc"
	"github.com/sloth/sady/internal/spec"
)

func testSpec(t *testing.T) spec.Spec {
	t.Helper()
	s := spec.Default()
	s.Name = "agent"
	s.Image = "docker.io/library/alpine:latest"
	s.User = "1000:1000"
	s.Writable = []spec.HostMount{{Source: "/var/sady/scratch", Target: "/scratch", Reason: "agent workspace"}}
	out, err := s.ApplyDefaults()
	if err != nil {
		t.Fatalf("ApplyDefaults: %v", err)
	}
	return out
}

// hardenedState is what a correctly configured container looks like: the
// baseline every negative test deviates from.
func hardenedState() engine.State {
	return engine.State{
		ID:              "abc123",
		Name:            "agent",
		Image:           "docker.io/library/alpine:latest",
		Status:          "running",
		Running:         true,
		PID:             4242,
		User:            "1000:1000",
		ReadOnlyRoot:    true,
		CapAdd:          []string{"CAP_CHOWN", "CAP_FOWNER"},
		CapDrop:         []string{"CAP_SYS_ADMIN"},
		EffectiveCaps:   []string{"CAP_CHOWN", "CAP_FOWNER"},
		SecurityOptions: []string{"no-new-privileges", "seccomp=/usr/share/containers/seccomp.json"},
		NoNewPrivileges: true,
		SeccompProfile:  "/usr/share/containers/seccomp.json",
		AppArmorProfile: "sady-default",
		SELinuxLabel:    "system_u:system_r:container_t:s0:c498,c815",
		PidMode:         "private",
		IpcMode:         "private",
		UTSMode:         "private",
		NetworkMode:     "pasta",
		CgroupMode:      "private",
		UsernsMode:      "keep-id",
		PidsLimit:       512,
		Devices:         []engine.Device{{PathOnHost: "/dev/null", PathInCtr: "/dev/null", Permissions: "rwm"}},
		Mounts: []engine.Mount{{
			Type: "bind", Source: "/var/sady/scratch", Target: "/scratch",
			ReadOnly: false, Options: []string{"nosuid", "nodev", "rbind"}, Propagation: "rprivate",
		}},
		Tmpfs: map[string]string{"/run": "rw,nosuid,nodev,noexec,size=16m"},
	}
}

func hardenedHost() Host {
	return Host{
		Available: true,
		Namespaces: map[string]string{
			"mnt": "mnt:[4026532999]", "pid": "pid:[4026532998]", "net": "net:[4026533000]",
		},
		HostNamespaces: map[string]string{
			"mnt": "mnt:[4026531840]", "pid": "pid:[4026531836]", "net": "net:[4026531992]",
		},
		Credentials: &hostproc.Credentials{UIDs: [4]int{1000, 1000, 1000, 1000}, GIDs: [4]int{1000, 1000, 1000, 1000}},
		Mounts: []hostproc.MountEntry{
			{Source: "overlay", Target: "/", FSType: "overlay", Options: []string{"ro", "relatime"}},
			{Source: "/dev/sda1", Target: "/scratch", FSType: "ext4", Options: []string{"rw", "relatime"}},
			{Source: "proc", Target: "/proc", FSType: "proc", Options: []string{"rw", "nosuid"}},
			{Source: "tmpfs", Target: "/dev", FSType: "tmpfs", Options: []string{"rw", "nosuid"}},
		},
		Cgroup: "0::/user.slice/user-1000.slice/sady-agent.scope",
	}
}

func runCheck(t *testing.T, c Check, s spec.Spec, st engine.State, h Host) []finding.Finding {
	t.Helper()
	ctx := context.Background()
	return c.Run(ctx, Input{Spec: s, State: st, Host: h, Now: time.Unix(0, 0).UTC()})
}

func hasFinding(fs []finding.Finding, check string, min finding.Severity) bool {
	for _, f := range fs {
		if f.Check == check && f.Severity >= min {
			return true
		}
	}
	return false
}

func TestHardenedContainerProducesNoHighFindings(t *testing.T) {
	s := testSpec(t)
	st := hardenedState()
	h := hardenedHost()

	v := New().WithProber(StaticProber{H: h})
	rep := v.Verify(context.Background(), s, st, time.Unix(0, 0).UTC())

	for _, f := range rep.BySeverity(finding.High) {
		t.Errorf("unexpected %s finding on a hardened container: %s", f.Severity, f)
	}
}

func TestApprovedWritableMountIsRecordedAsInfo(t *testing.T) {
	s := testSpec(t)
	st := hardenedState()

	fs := runCheck(t, CheckMounts, s, st, Host{})
	if len(fs) != 1 {
		t.Fatalf("expected exactly one finding for the approved mount, got %d: %v", len(fs), fs)
	}
	f := fs[0]
	if f.Severity != finding.Info {
		t.Errorf("approved scratch mount should be info, got %s", f.Severity)
	}
	if f.Detail == "" || !contains(f.Detail, "agent workspace") {
		t.Errorf("the declared reason should be carried into the report, got %q", f.Detail)
	}
	if !contains(f.Title, "/var/sady/scratch") || !contains(f.Title, "writable") {
		t.Errorf("finding should name the host dir and the in-container target: %q", f.Title)
	}
}

func TestUndeclaredWritableMountIsReported(t *testing.T) {
	s := testSpec(t)
	st := hardenedState()
	st.Mounts = append(st.Mounts, engine.Mount{
		Type: "bind", Source: "/home/sloth/secrets", Target: "/mnt/secrets", Options: []string{"rbind"},
	})

	fs := runCheck(t, CheckMounts, s, st, Host{})
	if !hasFinding(fs, CheckMounts.Name(), finding.High) {
		t.Errorf("expected a high finding for the undeclared mount, got %v", fs)
	}
}

func TestRuntimeSocketIsCritical(t *testing.T) {
	s := testSpec(t)
	st := hardenedState()
	st.Mounts = append(st.Mounts, engine.Mount{
		Type: "bind", Source: "/run/user/1000/podman/podman.sock", Target: "/var/run/docker.sock", Options: []string{"rbind"},
	})

	fs := runCheck(t, CheckMounts, s, st, Host{})
	found := false
	for _, f := range fs {
		if f.Severity == finding.Critical && contains(f.Title, "socket") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a critical socket finding, got %v", fs)
	}
}

func TestHostRootMountIsCritical(t *testing.T) {
	s := testSpec(t)
	st := hardenedState()
	st.Mounts = append(st.Mounts, engine.Mount{
		Type: "bind", Source: "/", Target: "/host", Options: []string{"rw", "rbind"},
	})

	fs := runCheck(t, CheckMounts, s, st, Host{})
	if !hasFinding(fs, CheckMounts.Name(), finding.Critical) {
		t.Errorf("expected a critical finding for a host root mount, got %v", fs)
	}
}

func TestForbiddenCapabilitiesAreCritical(t *testing.T) {
	s := testSpec(t)
	st := hardenedState()
	st.EffectiveCaps = append(st.EffectiveCaps, "CAP_SYS_ADMIN", "CAP_MKNOD")

	fs := runCheck(t, CheckCapabilities, s, st, Host{})
	crit := 0
	for _, f := range fs {
		if f.Severity == finding.Critical {
			crit++
		}
	}
	if crit != 2 {
		t.Errorf("expected both forbidden capabilities to be critical, got %v", fs)
	}
}

func TestUnexpectedCapabilityIsMedium(t *testing.T) {
	s := testSpec(t)
	st := hardenedState()
	st.EffectiveCaps = append(st.EffectiveCaps, "CAP_NET_BIND_SERVICE")

	fs := runCheck(t, CheckCapabilities, s, st, Host{})
	if !hasFinding(fs, CheckCapabilities.Name(), finding.Medium) {
		t.Errorf("expected a medium finding for a non-allowlisted capability, got %v", fs)
	}
	if hasFinding(fs, CheckCapabilities.Name(), finding.High) {
		t.Errorf("a non-forbidden capability should not be high: %v", fs)
	}
}

func TestNamespaceLeakIsCritical(t *testing.T) {
	s := testSpec(t)
	st := hardenedState()
	h := hardenedHost()
	h.Namespaces["mnt"] = h.HostNamespaces["mnt"]

	fs := runCheck(t, CheckHostNamespaceLeak, s, st, h)
	if !hasFinding(fs, CheckHostNamespaceLeak.Name(), finding.Critical) {
		t.Errorf("expected a critical namespace-leak finding, got %v", fs)
	}
}

func TestHostRootCredentialsAreCritical(t *testing.T) {
	s := testSpec(t)
	st := hardenedState()
	h := hardenedHost()
	h.Credentials = &hostproc.Credentials{UIDs: [4]int{0, 0, 0, 0}, GIDs: [4]int{0, 0, 0, 0}}

	fs := runCheck(t, CheckHostCredentials, s, st, h)
	if !hasFinding(fs, CheckHostCredentials.Name(), finding.Critical) {
		t.Errorf("expected a critical credentials finding, got %v", fs)
	}
}

func TestMountDriftDetectsWorkloadCreatedMount(t *testing.T) {
	s := testSpec(t)
	st := hardenedState()
	h := hardenedHost()
	h.Mounts = append(h.Mounts, hostproc.MountEntry{
		Source: "tmpfs", Target: "/escape", FSType: "tmpfs", Options: []string{"rw"},
	})

	fs := runCheck(t, CheckMountDrift, s, st, h)
	if !hasFinding(fs, CheckMountDrift.Name(), finding.High) {
		t.Errorf("expected a high mount-drift finding, got %v", fs)
	}
}

func TestUnavailableHostProbeIsNotAPass(t *testing.T) {
	s := testSpec(t)
	st := hardenedState()
	h := Host{Available: false, Reason: "no host-side facts readable"}

	fs := runCheck(t, CheckHostNamespaceLeak, s, st, h)
	if len(fs) == 0 {
		t.Fatal("an unavailable probe must produce a finding, not silence")
	}
	if fs[0].Severity != finding.Info || !contains(fs[0].Title, "cannot verify") {
		t.Errorf("expected an explicit cannot-verify info finding, got %v", fs)
	}
}

func TestStoppedContainerIsReported(t *testing.T) {
	s := testSpec(t)
	st := hardenedState()
	st.Running = false
	st.Status = "exited"
	st.ExitCode = 137

	fs := runCheck(t, CheckLiveness, s, st, Host{})
	if !hasFinding(fs, CheckLiveness.Name(), finding.High) {
		t.Errorf("expected a high liveness finding for a non-zero exit, got %v", fs)
	}
}

func TestPrivilegedIsCritical(t *testing.T) {
	s := testSpec(t)
	st := hardenedState()
	st.Privileged = true

	fs := runCheck(t, CheckPrivileged, s, st, Host{})
	if !hasFinding(fs, CheckPrivileged.Name(), finding.Critical) {
		t.Errorf("expected a critical privileged finding, got %v", fs)
	}
}

func TestWritableRootfsIsHigh(t *testing.T) {
	s := testSpec(t)
	st := hardenedState()
	st.ReadOnlyRoot = false

	fs := runCheck(t, CheckRootfsReadOnly, s, st, Host{})
	if !hasFinding(fs, CheckRootfsReadOnly.Name(), finding.High) {
		t.Errorf("expected a high rootfs finding, got %v", fs)
	}
}

func contains(haystack, needle string) bool {
	return len(needle) == 0 || (len(haystack) >= len(needle) && indexOf(haystack, needle) >= 0)
}

func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}

func TestTmpfsWithNoexecIsNotFlaggedAsExec(t *testing.T) {
	s := testSpec(t)
	st := hardenedState()
	st.Tmpfs = map[string]string{"/tmp": "rw,nosuid,nodev,noexec,size=64m,rprivate,tmpcopyup"}

	fs := runCheck(t, CheckTmpfs, s, st, Host{})
	if len(fs) != 1 {
		t.Fatalf("expected one tmpfs finding, got %v", fs)
	}
	if fs[0].Severity != finding.Info {
		t.Errorf("noexec tmpfs should be plain info, got %s: %s", fs[0].Severity, fs[0].Title)
	}

	st.Tmpfs = map[string]string{"/tmp": "rw,exec,size=64m"}
	fs = runCheck(t, CheckTmpfs, s, st, Host{})
	if fs[0].Severity != finding.Low {
		t.Errorf("exec tmpfs should be low, got %s", fs[0].Severity)
	}
}

func TestMountDriftIgnoresInitialMountTable(t *testing.T) {
	s := testSpec(t)
	st := hardenedState()
	h := hardenedHost()
	// A bind mount is reported by the kernel under its real host path, so
	// the baseline is what tells it apart from a runtime mount.
	baseline := hostproc.Targets(h.Mounts)
	baseline["/etc/passwd"] = hostproc.MountEntry{Target: "/etc/passwd"}

	fs := CheckMountDrift.Run(context.Background(), Input{Spec: s, State: st, Host: h, BaselineMounts: baseline})
	for _, f := range fs {
		if f.Resource == "/etc/passwd" {
			t.Errorf("a mount that was present in the baseline must not be drift: %s", f)
		}
	}
}

func TestBoundaryChecksGoInactiveWhenContainerStops(t *testing.T) {
	s := testSpec(t)
	st := hardenedState()
	st.Running = false
	st.PID = 0

	fs := runCheck(t, CheckHostNamespaceLeak, s, st, Host{Available: false, Reason: "no pid"})
	if len(fs) != 1 || !contains(fs[0].Title, "inactive") {
		t.Errorf("expected an inactive-check note after exit, got %v", fs)
	}
	if fs[0].Severity != finding.Info {
		t.Errorf("inactive check should be info, got %s", fs[0].Severity)
	}
}
