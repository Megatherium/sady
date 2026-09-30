package collector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/store"
)

func receiverRequest(host string, sequence uint64) Request {
	return Request{Version: Version, Event: Event{HostID: host, BootID: "boot", Sequence: sequence, Kind: "intent", Payload: json.RawMessage(`{"action":"log"}`)}, Backlog: 1, LeaseMillis: 1000}
}

func checkReceiverBounds(t *testing.T, r *Receiver) {
	t.Helper()
	if len(r.seen) != r.history.order.Len() || len(r.seen) > ReceiverMaxReceipts || r.history.bytes > ReceiverReceiptBytes || len(r.frontiers) > ReceiverMaxHosts || len(r.hosts) > ReceiverMaxHosts {
		t.Fatalf("unbounded receiver: seen=%d history=%d bytes=%d hosts=%d frontiers=%d", len(r.seen), r.history.order.Len(), r.history.bytes, len(r.hosts), len(r.frontiers))
	}
	for host, window := range r.history.hosts {
		if window.order.Len() > ReceiverReceiptsPerHost || window.bytes > ReceiverHostReceiptBytes {
			t.Fatalf("unbounded host %s: count=%d bytes=%d", host, window.order.Len(), window.bytes)
		}
	}
	size, err := r.journal.Size()
	if err != nil || size > ReceiverMaxJournalBytes || size > r.compactAt {
		t.Fatalf("unbounded journal: size=%d compact_at=%d error=%v", size, r.compactAt, err)
	}
}

func TestReceiverCompactionRestartRetainsLatestStateAndReceiptWindow(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "receiver")
	r, err := OpenReceiver(dir, time.Second, BearerHosts(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	now := time.Now().UTC()
	r.clock = func() time.Time { return now }
	if err := r.Enroll("silent-host"); err != nil {
		t.Fatal(err)
	}
	silent := r.hosts["silent-host"]
	for seq := uint64(1); seq <= ReceiverReceiptsPerHost+10; seq++ {
		if _, err := r.accept(receiverRequest("active-host", seq)); err != nil {
			t.Fatal(err)
		}
	}
	latest := receiverRequest("active-host", ReceiverReceiptsPerHost+11)
	latest.Event.Kind = "heartbeat"
	latest.Event.Payload, _ = json.Marshal(Heartbeat{CapturedAt: now, ExpiresAt: now.Add(time.Second), LeaseMillis: 1000, Health: json.RawMessage(`{}`)})
	if _, err := r.accept(latest); err != nil {
		t.Fatal(err)
	}
	latest.Dropped, latest.RecoveryLoss, latest.LossGeneration = 4, 2, 6
	if _, err := r.accept(latest); err != nil {
		t.Fatal("duplicate loss update", err)
	}
	state := r.hosts["active-host"]
	if len(r.seen) != ReceiverReceiptsPerHost || state.Sequence != latest.Event.Sequence || state.Dropped != 4 {
		t.Fatal("receipt window or latest loss update missing")
	}
	before, _ := r.journal.Size()
	if err := r.compactLocked(); err != nil {
		t.Fatal(err)
	}
	after, _ := r.journal.Size()
	if after >= before {
		t.Fatal("compaction did not remove superseded receipts/state")
	}
	checkReceiverBounds(t, r)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenReceiver(dir, time.Second, BearerHosts(nil))
	if err != nil {
		t.Fatal(err)
	}
	checkReceiverBounds(t, r)
	if r.hosts["active-host"] != state || r.hosts["silent-host"] != silent || len(r.seen) != ReceiverReceiptsPerHost {
		t.Fatal("restart restored historical state over latest state or lost enrollment")
	}
	retained := receiverRequest("active-host", latest.Event.Sequence-1)
	if _, err := r.accept(retained); err != nil {
		t.Fatal("retained duplicate rejected after restart", err)
	}
	if _, err := r.accept(latest); err != nil || r.hosts["active-host"] != state {
		t.Fatal("latest duplicate changed deadline/state", err)
	}
	if _, err := r.accept(receiverRequest("active-host", 1)); err == nil {
		t.Fatal("pruned stale evidence accepted")
	}
	retained.Event.BootID = "another-boot"
	if _, err := r.accept(retained); err == nil {
		t.Fatal("pruning allowed sequence reuse under another boot")
	}
	latest.Event.Payload = json.RawMessage(`{}`)
	if _, err := r.accept(latest); err == nil {
		t.Fatal("compacted receipt digest allowed changed evidence")
	}
}

func TestReceiverGlobalReceiptCountPrunesSeenButPreservesLostACKFrontier(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "receiver")
	r, err := OpenReceiver(dir, time.Second, BearerHosts(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	for i := 0; i < ReceiverMaxHosts; i++ {
		if _, err := r.accept(receiverRequest(fmt.Sprintf("host-%d", i), 1)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.accept(receiverRequest("host-1", 2)); err != nil {
		t.Fatal(err)
	}
	first := receiverRequest("host-0", 1)
	if _, retained := r.seen[receiptKey(first.Event)]; retained || len(r.seen) != ReceiverMaxReceipts {
		t.Fatal("global count failed to evict oldest full receipt")
	}
	if _, err := r.accept(receiverRequest("one-host-too-many", 1)); err == nil {
		t.Fatal("host bound bypassed")
	}
	checkReceiverBounds(t, r)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenReceiver(dir, time.Second, BearerHosts(nil))
	if err != nil {
		t.Fatal(err)
	}
	checkReceiverBounds(t, r)
	if _, retained := r.seen[receiptKey(first.Event)]; retained {
		t.Fatal("restart restored pruned full receipt")
	}
	// A one-head-at-a-time sender cannot have advanced this host. Fleet
	// traffic may evict its full receipt, but must not strand its lost ACK.
	if ack, err := r.accept(first); err != nil || ack != ackFor(first) {
		t.Fatal("lost ACK frontier did not survive pruning/restart", err)
	}
	first.Dropped, first.LossGeneration = 1, 1
	if _, err := r.accept(first); err != nil || r.hosts["host-0"].Dropped != 1 {
		t.Fatal("frontier retry did not persist new loss metadata", err)
	}
	first.Event.Payload = json.RawMessage(`{"action":"changed"}`)
	if _, err := r.accept(first); err == nil {
		t.Fatal("evicted full receipt lost its current-head digest")
	}
}

func TestReceiverByteBoundsTriggerAutomaticCompactionAndSurviveRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "receiver")
	r, err := OpenReceiver(dir, time.Second, BearerHosts(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	payload, _ := json.Marshal(strings.Repeat("x", 512<<10))
	initialThreshold := r.compactAt
	for host := 0; host < 12; host++ {
		for seq := uint64(1); seq <= 9; seq++ {
			req := receiverRequest(fmt.Sprintf("host-%d", host), seq)
			req.Event.Payload = payload
			if _, err := r.accept(req); err != nil {
				t.Fatal(err)
			}
			checkReceiverBounds(t, r)
		}
	}
	if r.compactAt <= initialThreshold || r.history.order.Len() >= 12*9 {
		t.Fatal("byte growth did not compact and prune receipts")
	}
	last := receiverRequest("host-0", 9)
	last.Event.Payload = payload
	if _, ok := r.seen[receiptKey(last.Event)]; ok {
		t.Fatal("global byte fixture did not evict an inactive host's full receipt")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenReceiver(dir, time.Second, BearerHosts(nil))
	if err != nil {
		t.Fatal(err)
	}
	checkReceiverBounds(t, r)
	if _, err := r.accept(last); err != nil {
		t.Fatal("byte pruning lost last-head receipt", err)
	}
	last.Event.Sequence = 1
	if _, err := r.accept(last); err == nil {
		t.Fatal("byte pruning accepted stale sequence")
	}
}

func TestReceiverReplacementAndAppendFailureDoNotACKOrPublish(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "receiver")
	token := strings.Repeat("t", 32)
	r, err := OpenReceiver(dir, time.Second, BearerHosts(map[string]string{token: "host"}))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := r.accept(receiverRequest("host", 1)); err != nil {
		t.Fatal(err)
	}
	previous, count := r.hosts["host"], len(r.seen)
	r.compactAt, _ = r.journal.Size() // Force replacement on the next request.
	obstruction := filepath.Join(dir, "state.journal.next")
	if err := os.WriteFile(obstruction, nil, 0600); err != nil {
		t.Fatal(err)
	}
	req := receiverRequest("host", 2)
	call := func() int {
		raw, _ := json.Marshal(req)
		request := httptest.NewRequest("POST", "https://collector/receipt", strings.NewReader(string(raw)))
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		r.ServeHTTP(response, request)
		return response.Code
	}
	if call() != http.StatusServiceUnavailable || r.hosts["host"] != previous || len(r.seen) != count {
		t.Fatal("failed replacement acknowledged or published evidence")
	}
	if err := os.Remove(obstruction); err != nil {
		t.Fatal(err)
	}
	if call() != http.StatusOK {
		t.Fatal("request did not recover after replacement storage recovered")
	}
	previous, count = r.hosts["host"], len(r.seen)
	_ = r.journal.Close()
	req.Event.Sequence++
	if call() != http.StatusServiceUnavailable || r.hosts["host"] != previous || len(r.seen) != count {
		t.Fatal("failed append acknowledged or published evidence")
	}
}

func TestReceiverMigratesLegacyUnboundedReceiptHistory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "receiver")
	j, _, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for seq := uint64(1); seq <= ReceiverReceiptsPerHost+20; seq++ {
		req := receiverRequest("legacy-host", seq)
		state := HostState{HostID: req.Event.HostID, Sequence: seq, Dropped: 2, LossGeneration: 2}
		if err := j.Append("receipt", receipt{req, state}); err != nil {
			t.Fatal(err)
		}
	}
	oldSize, _ := j.Size()
	_ = j.Close()
	r, err := OpenReceiver(dir, time.Second, BearerHosts(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	newSize, _ := r.journal.Size()
	if newSize >= oldSize || len(r.seen) != ReceiverReceiptsPerHost || r.hosts["legacy-host"].Sequence != ReceiverReceiptsPerHost+20 || r.hosts["legacy-host"].Dropped != 2 {
		t.Fatal("legacy migration lost latest state or retained unbounded history")
	}
	checkReceiverBounds(t, r)
	if _, err := r.accept(receiverRequest("legacy-host", 1)); err == nil {
		t.Fatal("legacy pruning accepted stale evidence")
	}
}

func TestReceiverRejectsUnboundedIdentifiersPayloadAndHostSnapshot(t *testing.T) {
	r, err := OpenReceiver(filepath.Join(t.TempDir(), "receiver"), time.Second, BearerHosts(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, field := range []string{"host", "boot", "kind", "payload", "snapshot"} {
		req := receiverRequest("host", 1)
		switch field {
		case "host":
			req.Event.HostID = strings.Repeat("h", receiverMaxIdentifierBytes+1)
		case "boot":
			req.Event.BootID = strings.Repeat("b", receiverMaxIdentifierBytes+1)
		case "kind":
			req.Event.Kind = strings.Repeat("k", receiverMaxIdentifierBytes+1)
		case "payload":
			req.Event.Payload, _ = json.Marshal(strings.Repeat("x", MaxPayload))
		case "snapshot":
			req.Event.HostID = strings.Repeat("\x01", receiverMaxIdentifierBytes)
			req.Event.BootID = strings.Repeat("\x02", receiverMaxIdentifierBytes)
			req.Event.Kind = "heartbeat"
			now := time.Now()
			req.Event.Payload, _ = json.Marshal(Heartbeat{CapturedAt: now, ExpiresAt: now.Add(time.Second), LeaseMillis: 1000, Health: json.RawMessage(`{}`)})
		}
		if _, err := r.accept(req); err == nil || len(r.hosts) != 0 || len(r.seen) != 0 {
			t.Fatalf("unbounded %s admitted or published", field)
		}
	}
}

func TestReceiverHeartbeatClockSkewBoundary(t *testing.T) {
	r, err := OpenReceiver(filepath.Join(t.TempDir(), "receiver"), time.Second, BearerHosts(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	now := time.Now().UTC()
	r.clock = func() time.Time { return now }
	req := receiverRequest("host", 1)
	req.Event.Kind = "heartbeat"
	captured := now.Add(time.Second)
	req.Event.Payload, _ = json.Marshal(Heartbeat{CapturedAt: captured, ExpiresAt: captured.Add(time.Second), LeaseMillis: 1000, Health: json.RawMessage(`{}`)})
	if _, err := r.accept(req); err != nil || !r.hosts["host"].HeartbeatExpires.Equal(now.Add(2*time.Second)) {
		t.Fatal("one-second permitted clock offset changed the expiry contract", err)
	}
	previous := r.hosts["host"]
	req.Event.Sequence++
	captured = captured.Add(time.Nanosecond)
	req.Event.Payload, _ = json.Marshal(Heartbeat{CapturedAt: captured, ExpiresAt: captured.Add(time.Second), LeaseMillis: 1000, Health: json.RawMessage(`{}`)})
	if _, err := r.accept(req); err == nil || r.hosts["host"] != previous {
		t.Fatal("unbounded future clock offset was accepted or published")
	}
}
