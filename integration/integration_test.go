//go:build integration

// Integration tests run a real container through the real engine. They are
// opt-in because they need podman and pull an image:
//
//	go test -tags integration ./...
package integration

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/engine/podman"
	"github.com/sloth/sady/internal/finding"
	"github.com/sloth/sady/internal/monitor"
	"github.com/sloth/sady/internal/spec"
	"github.com/sloth/sady/internal/verify"
)

func testSpec(t *testing.T) spec.Spec {
	t.Helper()
	scratch := t.TempDir()
	s := spec.Default()
	s.Name = "sady-integration"
	s.Image = "docker.io/library/alpine:3.20"
	s.User = "1000:1000"
	s.Command = []string{"sleep", "10"}
	s.Writable = []spec.HostMount{{Source: scratch, Target: "/scratch", Reason: "test scratch"}}
	s.Monitor.Interval = spec.Duration{Duration: 2 * time.Second}
	out, err := s.ApplyDefaults()
	if err != nil {
		t.Fatalf("ApplyDefaults: %v", err)
	}
	return out
}

func newEngine(t *testing.T) *podman.Engine {
	t.Helper()
	if _, err := os.Stat("/usr/bin/podman"); err != nil {
		if _, err := os.Stat("/usr/local/bin/podman"); err != nil {
			t.Skip("podman not found")
		}
	}
	return podman.New(podman.Options{Binary: "podman", Timeout: 60 * time.Second})
}

func TestRenderedContainerIsHardenedAndVerified(t *testing.T) {
	s := testSpec(t)
	eng := newEngine(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()

	m := monitor.New(monitor.Options{
		Spec:     s,
		Engine:   eng,
		Verifier: verify.New(),
		Once:     true,
	})
	res, err := m.Run(ctx)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	t.Cleanup(func() { _ = eng.Remove(context.Background(), s.Name) })

	for _, f := range res.LastReport.BySeverity(finding.High) {
		t.Errorf("a hardened container produced a high finding: %s", f)
	}

	// The approved scratch mount must be reported as an explicit exception.
	found := false
	for _, f := range res.LastReport.Findings {
		if f.Check == "filesystem.mounts" && f.Resource == "/scratch" {
			found = true
		}
	}
	if !found {
		t.Errorf("the approved scratch mount should appear in the report: %v", res.LastReport.Findings)
	}
}

func TestVerifyDetectsAnUndeclaredWritableMount(t *testing.T) {
	// A container started outside sady, with a writable host bind nobody
	// declared, must be reported.
	name := "sady-verify-drift"
	eng := newEngine(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()

	s := spec.Default()
	s.Name = name
	s.Image = "docker.io/library/alpine:3.20"
	s.Monitor.Interval = spec.Duration{Duration: time.Second}
	s, err := s.ApplyDefaults()
	if err != nil {
		t.Fatal(err)
	}

	hostDir := t.TempDir()
	if _, err := eng.Run(ctx, engine.RunRequest{Spec: s, Args: []string{
		"--name=" + name, "--detach", "--user=1000:1000",
		"--volume=" + hostDir + ":/data:rw",
		s.Image, "sleep", "30",
	}}); err != nil {
		t.Fatalf("start probe container: %v", err)
	}
	t.Cleanup(func() { _ = eng.Remove(context.Background(), name) })

	rep, err := monitor.VerifyOnce(ctx, eng, s, verify.New(), time.Now())
	if err != nil {
		t.Fatalf("VerifyOnce: %v", err)
	}
	found := false
	for _, f := range rep.Findings {
		if f.Resource == "/data" && f.Severity >= finding.High {
			found = true
		}
	}
	if !found {
		t.Errorf("undeclared writable mount /data was not reported: %v", rep.Findings)
	}
}

func TestPodmanInspectDecodesRealOutput(t *testing.T) {
	eng := newEngine(t)
	s := testSpec(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()

	if _, err := eng.Run(ctx, engine.RunRequest{Spec: s}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	t.Cleanup(func() { _ = eng.Remove(context.Background(), s.Name) })

	st, err := eng.Inspect(ctx, s.Name)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if !st.Running {
		t.Fatalf("container should be running, state=%q", st.Status)
	}
	if !st.ReadOnlyRoot {
		t.Error("inspect says the rootfs is writable even though --read-only was passed")
	}
	if !st.NoNewPrivileges {
		t.Error("inspect did not report no-new-privileges")
	}
	if st.SeccompProfile == "" {
		t.Error("inspect did not report the seccomp profile")
	}
	if len(st.Mounts) == 0 {
		t.Error("inspect did not report the scratch mount")
	}
	if !st.Mounts[0].IsWritable() {
		t.Errorf("scratch mount should be writable, got %+v", st.Mounts[0])
	}
}

func TestInspectMissingContainerIsNotFound(t *testing.T) {
	eng := newEngine(t)
	if _, err := eng.Inspect(t.Context(), filepath.Base(t.TempDir())+"-definitely-missing"); err == nil {
		t.Error("expected an error for a container that does not exist")
	}
}
