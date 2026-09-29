package spec

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "spec.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadFillsDefaults(t *testing.T) {
	s, err := Load(write(t, "name: agent\nimage: docker.io/library/alpine:3.20\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !s.Policy.ReadOnly() || !s.Policy.DropAllCaps() || !s.Policy.NoNewPrivs() {
		t.Errorf("default policy was not applied: %+v", s.Policy)
	}
	if s.Monitor.Interval.Duration != 5*time.Second {
		t.Errorf("interval: got %s", s.Monitor.Interval.Duration)
	}
	if s.Network.Mode != "private" {
		t.Errorf("network mode: got %q", s.Network.Mode)
	}
}

func TestExplicitPolicyOptOutIsHonoured(t *testing.T) {
	s, err := Load(write(t, "name: agent\nimage: alpine\npolicy:\n  read_only_rootfs: false\n  drop_all_capabilities: false\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if s.Policy.ReadOnly() {
		t.Error("an explicit read_only_rootfs: false must not be overwritten by the default")
	}
	if s.Policy.DropAllCaps() {
		t.Error("an explicit drop_all_capabilities: false must not be overwritten")
	}
	// The capability lists still get their defaults so the checks have a
	// baseline to compare against.
	if len(s.Policy.ForbiddenCapabilities) == 0 {
		t.Error("forbidden capability defaults should still be filled in")
	}
}

func TestWritableTargetDefaultsToSource(t *testing.T) {
	s, err := Load(write(t, "name: agent\nimage: alpine\nwritable:\n  - source: /var/sady/scratch\n    reason: workspace\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := s.WritableTargets()["/var/sady/scratch"]; got.Reason != "workspace" {
		t.Errorf("writable targets: got %+v", got)
	}
}

func TestReadOnlyWritableMountIsNotApproved(t *testing.T) {
	s, err := Load(write(t, "name: agent\nimage: alpine\nwritable:\n  - source: /var/sady/scratch\n    read_only: true\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(s.WritableTargets()) != 0 {
		t.Error("a read-only mount must not be approved as a writable exception")
	}
}

func TestValidateRejectsBadSpecs(t *testing.T) {
	cases := map[string]string{
		"relative source":    "name: agent\nimage: alpine\nwritable:\n  - source: scratch\n",
		"bad name":           "name: \"bad name\"\nimage: alpine\n",
		"bad action":         "name: agent\nimage: alpine\nmonitor:\n  action_on_breach: explode\n",
		"relative read-only": "name: agent\nimage: alpine\nread_only_mounts:\n  - etc/passwd\n",
	}
	for name, body := range cases {
		if _, err := Load(write(t, body)); err == nil {
			t.Errorf("%s: expected validation to fail", name)
		}
	}
}

func TestUnknownFieldIsRejected(t *testing.T) {
	if _, err := Load(write(t, "name: agent\nimage: alpine\nwritables:\n  - source: /x\n")); err == nil {
		t.Error("a typo in a field name must be an error, not a silently ignored field")
	}
}

func TestParseDurationField(t *testing.T) {
	s, err := Load(write(t, "name: agent\nimage: alpine\nmonitor:\n  interval: 30s\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if s.Monitor.Interval.Duration != 30*time.Second {
		t.Errorf("interval: got %s", s.Monitor.Interval.Duration)
	}
}
