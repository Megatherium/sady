package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sloth/sady/internal/daemon/protocol"
)

type controlHandler struct{ requests chan protocol.Request }

func (h controlHandler) Handle(_ context.Context, _ protocol.Peer, req protocol.Request) protocol.Response {
	h.requests <- req
	return protocol.Response{Version: protocol.Version, Data: map[string]any{"coverage": []any{}}}
}

func TestCoverageUsesReadOnlyStatusMethod(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	l, err := protocol.Listen(socket, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	requests := make(chan protocol.Request, 1)
	go func() { done <- protocol.Serve(ctx, l, controlHandler{requests}) }()
	defer func() { cancel(); <-done }()
	if err := run([]string{"coverage", "--socket", socket, "--store", "mine"}); err != nil {
		t.Fatal(err)
	}
	if req := <-requests; req.Method != "status" || req.StoreID != "mine" || len(req.Payload) != 0 {
		t.Fatalf("coverage requested mutation or wrong store: %+v", req)
	}
}

func TestStrictRunRefusesBeforePodmanLaunch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spec.yaml")
	if err := os.WriteFile(path, []byte("name: strict-agent\nimage: alpine\ndaemon:\n  event_time: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := cmdRun([]string{"-f", path, "--podman", "/does/not/exist"})
	if err == nil || !strings.Contains(err.Error(), "launch refused") {
		t.Fatalf("strict run did not refuse: %v", err)
	}
}
