package service

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/protocol"
	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/spec"
)

func TestServiceStopStartAndRestartKeepBoundIdentityAndDecision(t *testing.T) {
	s, inv, reopen := persistentFixture(t)
	peer := protocol.Peer{UID: uint32(os.Getuid())}
	workload := spec.Default()
	prep := s.Handle(t.Context(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, workload)})
	if prep.Error != nil {
		t.Fatal(prep.Error)
	}
	p := prep.Data.(PrepareResult)
	st := managedState(t, p, workload)
	inv.states[st.ID] = st
	raw, _ := json.Marshal(BindRequest{LaunchID: p.LaunchID, ContainerID: st.ID})
	bound := s.Handle(t.Context(), peer, protocol.Request{Method: "bind", StoreID: "mine", Payload: raw})
	if bound.Error != nil {
		t.Fatal(bound.Error)
	}
	key := bound.Data.(BoundTarget).Key
	if err := s.RecordIncidentIntent(key, "latched", "freeze"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordActionResult("latched", "fixture freeze verified", true); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	for cycle := range 3 {
		if cycle > 0 {
			s = reopen()
		}
		// Lifecycle/control/journal integration, without privileged host sensors.
		s.sources = source.New(source.Options{})
		if err := s.sources.Register(source.Unavailable("fixture", "live sensor intentionally skipped")); err != nil {
			t.Fatal(err)
		}
		l, err := protocol.Listen(socket, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		stopped, served := make(chan struct{}), make(chan error, 1)
		go func() { s.Run(ctx); close(stopped) }()
		go func() { served <- protocol.Serve(ctx, l, s) }()
		func() {
			defer func() {
				cancel()
				select {
				case err := <-served:
					if err != nil {
						t.Error(err)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("control server did not stop")
				}
				select {
				case <-stopped:
				case <-time.After(3 * time.Second):
					t.Fatal("service workers did not stop")
				}
				if err := s.Close(); err != nil {
					t.Error(err)
				}
			}()
			waitForSources(t, func() bool { return s.sources.Status()[0].State == "absent" })
			response, err := protocol.Call(t.Context(), socket, protocol.Request{Method: "status", StoreID: "mine"})
			if err != nil || response.Error != nil {
				t.Fatalf("cycle %d status: %+v %v", cycle, response, err)
			}
			data, _ := json.Marshal(response.Data)
			var status Status
			if err := json.Unmarshal(data, &status); err != nil {
				t.Fatal(err)
			}
			if len(status.Targets) != 1 || !sameTargetKey(status.Targets[0].Key, key) || status.Targets[0].Phase != "monitoring" || !status.Targets[0].Untrusted {
				t.Fatalf("cycle %d lost identity/latch: %+v", cycle, status.Targets)
			}
			if len(status.Incidents) != 1 || status.Incidents[0].Phase != "verified" || status.Sources[0].Healthy || status.Sources[0].Reason == "" {
				t.Fatalf("cycle %d lost decision or claimed missing coverage: %+v", cycle, status)
			}
		}()
		if _, err := os.Stat(socket); !os.IsNotExist(err) {
			t.Fatalf("cycle %d socket left after stop: %v", cycle, err)
		}
	}
}
