package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStrictRunRefusesBeforePodmanLaunch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spec.yaml")
	if err := os.WriteFile(path, []byte("name: strict-agent\nimage: alpine\ndaemon:\n  event_time: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := cmdRun([]string{"-f", path, "--podman", "/does/not/exist"})
	if err == nil || !strings.Contains(err.Error(), "strict daemon coverage") {
		t.Fatalf("strict run did not refuse: %v", err)
	}
}
