package harden

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sloth/sady/internal/spec"
)

func baseSpec(t *testing.T) spec.Spec {
	t.Helper()
	s := spec.Default()
	s.Name = "agent"
	s.Image = "docker.io/library/alpine:latest"
	s.Command = []string{"sleep", "30"}
	s.User = "1000:1000"
	s.Writable = []spec.HostMount{{Source: "/var/sady/scratch", Reason: "agent workspace"}}
	s.Monitor.Interval = spec.Duration{Duration: time.Second}
	loaded, err := s.ApplyDefaults()
	if err != nil {
		t.Fatalf("ApplyDefaults: %v", err)
	}
	return loaded
}

func TestArgsHardensByDefault(t *testing.T) {
	args, err := Args(baseSpec(t), Options{})
	if err != nil {
		t.Fatalf("Args: %v", err)
	}
	joined := strings.Join(args, " ")

	want := []string{
		"--name=agent",
		"--read-only",
		"--user=1000:1000",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--security-opt=seccomp=" + DefaultSeccompProfile,
		"--pid=private",
		"--cgroupns=private",
		"--ipc=private",
		"--uts=private",
		"--volume=/var/sady/scratch:/var/sady/scratch:rw,nosuid,nodev",
		"--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=64m",
		"--tmpfs=/run:rw,nosuid,nodev,noexec,size=16m",
		"--label=sady.managed=true",
		"docker.io/library/alpine:latest",
		"sleep",
		"30",
	}
	for _, w := range want {
		if !slices.Contains(args, w) {
			t.Errorf("missing arg %q in:\n%s", w, joined)
		}
	}

	// A hardening flag that must never appear by accident.
	for _, forbidden := range []string{"--privileged", "--cap-add=CAP_SYS_ADMIN", "--cap-add=CAP_MKNOD", "--network=host", "--security-opt=label=disable"} {
		if slices.Contains(args, forbidden) {
			t.Errorf("unexpected weakening arg %q", forbidden)
		}
	}

	// Only the allowlisted capabilities may be added.
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--cap-add="); ok {
			allowed := spec.DefaultPolicy().AllowedCapabilities
			if !slices.Contains(allowed, v) {
				t.Errorf("capability %q is not in the default allowlist", v)
			}
		}
	}
}

func TestArgsRejectsContradictoryPolicy(t *testing.T) {
	s := baseSpec(t)
	s.Policy.UsernsMode = "host"
	if _, err := Args(s, Options{}); err == nil {
		t.Error("expected userns=host to be rejected with non_root_user set")
	}

	s = baseSpec(t)
	s.Policy.AllowedCapabilities = append(s.Policy.AllowedCapabilities, "CAP_SYS_ADMIN")
	if _, err := Args(s, Options{}); err == nil {
		t.Error("expected a capability that is both allowed and forbidden to be rejected")
	}

	s = baseSpec(t)
	s.Network.Mode = "host"
	if _, err := Args(s, Options{}); err == nil {
		t.Error("expected host networking to be rejected by policy")
	}
}

func TestArgsRejectsUndeclaredDevice(t *testing.T) {
	s := baseSpec(t)
	s.Devices = []string{"/dev/sda:/dev/sda"}
	if _, err := Args(s, Options{}); err == nil {
		t.Fatal("expected a raw block device to be refused before podman is invoked")
	}

	s.Devices = []string{"/dev/null:/dev/null"}
	args, err := Args(s, Options{})
	if err != nil {
		t.Fatalf("expected /dev/null to be accepted: %v", err)
	}
	if !slices.Contains(args, "--device=/dev/null:/dev/null") {
		t.Errorf("device arg missing: %v", args)
	}
}

func TestArgsReadOnlyMountIsNoexec(t *testing.T) {
	s := baseSpec(t)
	s.ReadOnly = []spec.HostMount{{Source: "/etc/sady/policy.json", Target: "/etc/sady/policy.json"}}
	s.Writable[0].ReadOnly = true
	args, err := Args(s, Options{})
	if err != nil {
		t.Fatalf("Args: %v", err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--volume=/etc/sady/policy.json:/etc/sady/policy.json:ro,nosuid,nodev,noexec") {
		t.Errorf("read-only mount should be noexec: %s", joined)
	}
	if !strings.Contains(joined, "--volume=/var/sady/scratch:/var/sady/scratch:ro,nosuid,nodev,noexec") {
		t.Errorf("downgraded writable mount should become ro: %s", joined)
	}
}

func TestArgsExtraMountUsesMountSyntax(t *testing.T) {
	s := baseSpec(t)
	s.ExtraMounts = []spec.ExtraMount{{Source: "/srv/data", Target: "/data", Reason: "fixtures"}}
	args, err := Args(s, Options{})
	if err != nil {
		t.Fatalf("Args: %v", err)
	}
	if !slices.Contains(args, "--mount=type=bind,source=/srv/data,target=/data,rw,nosuid,nodev") {
		t.Errorf("extra mount not rendered: %v", args)
	}
}
