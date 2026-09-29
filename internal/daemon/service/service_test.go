package service

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sloth/sady/internal/daemon/config"
	"github.com/sloth/sady/internal/daemon/protocol"
	"github.com/sloth/sady/internal/harden"
	"github.com/sloth/sady/internal/spec"
)

func testConfig(uid uint32) config.Config {
	other := uid + 1
	return config.Config{
		Socket: "/run/sady/daemon.sock", StateDir: "/var/lib/sady", AllowedUsers: []uint32{uid, other},
		Stores: []config.Store{
			{ID: "mine", OwnerUID: uid, Kind: storeKind(uid), Socket: "/run/podman/mine.sock"},
			{ID: "other", OwnerUID: other, Kind: "rootless", Socket: "/run/podman/other.sock"},
		},
		Launch: config.Launch{OnDaemonAbsent: "warn_local"}, Interdict: config.Interdict{Action: "log"},
	}
}

func storeKind(uid uint32) string {
	if uid == 0 {
		return "rootful"
	}
	return "rootless"
}

func preparePayload(t *testing.T, workload spec.Spec) json.RawMessage {
	t.Helper()
	completed, err := workload.ApplyDefaults()
	if err != nil {
		t.Fatal(err)
	}
	args, err := harden.Args(completed, harden.Options{Binary: "podman"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(PrepareRequest{Spec: completed, RenderedArgs: args, RendererVersion: RendererVersion, Invocation: Invocation{Binary: "podman"}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPolicyAndPerMethodAuthorization(t *testing.T) {
	uid := uint32(os.Getuid())
	s := New(testConfig(uid))
	peer := protocol.Peer{UID: uid}
	payload := preparePayload(t, spec.Default())
	prep := s.Handle(context.Background(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: payload})
	if prep.Error != nil {
		t.Fatalf("prepare: %+v", prep.Error)
	}
	result := prep.Data.(PrepareResult)
	if result.Disposition != "local_only" || result.LaunchID == "" || len(result.Requirements) == 0 {
		t.Fatalf("unexpected coverage: %+v", result)
	}
	bindRaw, _ := json.Marshal(BindRequest{LaunchID: result.LaunchID, ContainerID: strings.Repeat("a", 64)})
	bind := s.Handle(context.Background(), peer, protocol.Request{Method: "bind", StoreID: "mine", Payload: bindRaw})
	if bind.Error == nil || bind.Error.Code != "binding_unavailable" {
		t.Fatalf("bind: %+v", bind)
	}
	for _, method := range []string{"prepare", "bind", "status"} {
		resp := s.Handle(context.Background(), peer, protocol.Request{Method: method, StoreID: "other", Payload: payload})
		if resp.Error == nil || resp.Error.Code != "unauthorized" {
			t.Fatalf("%s allowed cross-user store: %+v", method, resp)
		}
	}
	if uid != 0 {
		for _, method := range []string{"reprobe", "reset", "unfreeze"} {
			resp := s.Handle(context.Background(), peer, protocol.Request{Method: method})
			if resp.Error == nil || resp.Error.Code != "unauthorized" {
				t.Fatalf("%s allowed non-root peer: %+v", method, resp)
			}
		}
	} else {
		// Handler authorization is also checked for a synthetic non-root peer.
		resp := s.Handle(context.Background(), protocol.Peer{UID: 1}, protocol.Request{Method: "unfreeze"})
		if resp.Error == nil || resp.Error.Code != "unauthorized" {
			t.Fatalf("unfreeze allowed non-root peer: %+v", resp)
		}
	}
	strict := spec.Default()
	strict.Daemon.EventTime = true
	resp := s.Handle(context.Background(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, strict)})
	if resp.Error == nil || resp.Error.Code != "coverage_unavailable" {
		t.Fatalf("strict launch downgraded: %+v", resp)
	}
	denial := resp.Data.(PrepareResult)
	if denial.Disposition != "refused" || len(denial.Missing) == 0 || denial.LaunchID != "" {
		t.Fatalf("strict result: %+v", denial)
	}
	policy := testConfig(uid)
	policy.Launch.OnDaemonAbsent = "refuse"
	resp = New(policy).Handle(context.Background(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: payload})
	if resp.Error == nil || resp.Error.Code != "coverage_unavailable" {
		t.Fatalf("host strict policy downgraded: %+v", resp)
	}
}

func TestSocketRejectsCrossUserStoreAndTamperedArgs(t *testing.T) {
	uid := uint32(os.Getuid())
	c := testConfig(uid)
	path := filepath.Join(t.TempDir(), "sady.sock")
	l, err := protocol.Listen(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = protocol.Serve(ctx, l, New(c)) }()
	payload := preparePayload(t, spec.Default())
	resp, err := protocol.Call(ctx, path, protocol.Request{Method: "prepare", StoreID: "other", Payload: payload})
	if err != nil || resp.Error == nil || resp.Error.Code != "unauthorized" {
		t.Fatalf("cross-user socket request: %+v %v", resp, err)
	}
	var prep PrepareRequest
	if err := json.Unmarshal(payload, &prep); err != nil {
		t.Fatal(err)
	}
	prep.RenderedArgs = append(prep.RenderedArgs, "--privileged")
	tampered, _ := json.Marshal(prep)
	resp, err = protocol.Call(ctx, path, protocol.Request{Method: "prepare", StoreID: "mine", Payload: tampered})
	if err != nil || resp.Error == nil || resp.Error.Code != "render_mismatch" {
		t.Fatalf("tampered args: %+v %v", resp, err)
	}
}
