package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sloth/sady/internal/spec"
)

func validConfig() Config {
	return Config{
		Socket: "/run/sady/daemon.sock", StateDir: "/var/lib/sady",
		AllowedUsers: []uint32{1000},
		Stores:       []Store{{ID: "alice", OwnerUID: 1000, Kind: "rootless", Socket: "/run/user/1000/podman/podman.sock"}},
		Launch:       Launch{OnDaemonAbsent: "warn_local"}, Interdict: Interdict{Action: "log"},
	}
}

func TestLoadRejectsUnknownAndInvalidPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.yaml")
	base := `socket: /run/sady/daemon.sock
state_dir: /var/lib/sady
allowed_users: [1000]
stores:
  - id: alice
    owner_uid: 1000
    kind: rootless
    socket: /run/user/1000/podman/podman.sock
launch:
  on_daemon_absent: warn_local
interdict:
  action: log
`
	if err := os.WriteFile(path, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{base + "unexpected: true\n", strings.Replace(base, "owner_uid: 1000", "owner_uid: 1001", 1), strings.Replace(base, "action: log", "action: kill", 1)} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("accepted invalid config: %s", bad)
		}
	}
}

func TestEffectiveRequirementsOnlyStrengthen(t *testing.T) {
	c := validConfig()
	c.Launch.RequireContinuousEvents = true
	c.Launch.RequireRemoteDelivery = true
	r := c.EffectiveRequirements(spec.DaemonRequirements{CanaryAttribution: true})
	if !r.Required || !r.EventTime || !r.ContinuousEvents || !r.CanaryAttribution || !r.RemoteDelivery || !Strict(r) {
		t.Fatalf("requirements were weakened: %+v", r)
	}
}

func TestStoreAuthorizationConfiguration(t *testing.T) {
	c := validConfig()
	c.Stores[0].Socket = "../../arbitrary.sock"
	if err := c.Validate(); err == nil {
		t.Fatal("accepted relative store endpoint")
	}
}
