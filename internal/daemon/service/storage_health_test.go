package service

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/sloth/sady/internal/daemon/protocol"
	"github.com/sloth/sady/internal/spec"
)

func TestStatusExposesJournalFailureDuringDegradedRequests(t *testing.T) {
	s, _, _ := persistentFixture(t)
	peer := protocol.Peer{UID: uint32(os.Getuid())}
	if health := s.status("mine", peer.UID).Journal; health.State != "ok" || health.Error != "" {
		t.Fatalf("healthy journal was not reported: %+v", health)
	}
	// Closing the writer provides a deterministic storage failure. The journal
	// package separately tests that actual write failures latch their error.
	_ = s.Close()
	for range 2 {
		resp := s.Handle(t.Context(), peer, protocol.Request{Method: "prepare", StoreID: "mine", Payload: preparePayload(t, spec.Default())})
		if resp.Error == nil || resp.Error.Code != "storage_unavailable" {
			t.Fatalf("state-changing request did not report storage fault: %+v", resp)
		}
		resp = s.Handle(t.Context(), peer, protocol.Request{Method: "status", StoreID: "mine"})
		if resp.Error != nil {
			t.Fatal(resp.Error)
		}
		health := resp.Data.(Status).Journal
		if health.State != "faulted" || !strings.Contains(health.Error, "closed") {
			t.Fatalf("operator status hid the journal fault: %+v", health)
		}
	}
}

func TestResetKnownTargetWithoutIncidentsIsExplicit(t *testing.T) {
	s, _, _ := persistentFixture(t)
	defer s.Close()
	key := TargetKey{BootID: s.bootID, StoreID: "mine", ContainerID: strings.Repeat("a", 64), LaunchID: strings.Repeat("b", 32)}
	s.targets["mine:"+key.ContainerID] = BoundTarget{Key: key, Phase: "monitoring"}
	raw, _ := json.Marshal(TargetRequest{TargetKey: key.String()})
	resp := s.Handle(t.Context(), protocol.Peer{UID: 0}, protocol.Request{Method: "reset", Payload: raw})
	if resp.Error != nil {
		t.Fatalf("known target without incidents was called unbound: %+v", resp)
	}
	data := resp.Data.(map[string]any)
	if data["reset_incidents"] != 0 || data["message"] != "no incidents to reset" {
		t.Fatalf("zero-incident reset was not explicit: %+v", data)
	}
	raw, _ = json.Marshal(TargetRequest{TargetKey: "unknown"})
	resp = s.Handle(t.Context(), protocol.Peer{UID: 0}, protocol.Request{Method: "reset", Payload: raw})
	if resp.Error == nil || resp.Error.Code != "target_unknown" {
		t.Fatalf("unknown reset target was not distinguished: %+v", resp)
	}
}
