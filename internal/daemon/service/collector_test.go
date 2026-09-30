package service

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/collector"
	"github.com/sloth/sady/internal/daemon/config"
	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/spec"
)

func collectorConfig(t *testing.T, server *httptest.Server) config.Config {
	t.Helper()
	c := testConfig(uint32(os.Getuid()))
	dir := t.TempDir()
	c.StateDir = filepath.Join(dir, "state")
	c.Collector.URL = server.URL
	c.Collector.TokenFile = filepath.Join(dir, "token")
	c.Collector.CAFile = filepath.Join(dir, "ca.pem")
	c.Collector.Heartbeat.Duration = 100 * time.Millisecond
	c.Collector.MaxSpoolBytes = 1 << 20
	if err := os.WriteFile(c.Collector.TokenFile, []byte(strings.Repeat("k", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.Collector.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return c
}
func TestCollectorDurableIdentityActionReplayAndCoverage(t *testing.T) {
	var receiver atomic.Pointer[collector.Receiver]
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handler := receiver.Load(); handler != nil {
			handler.ServeHTTP(w, r)
		} else {
			http.Error(w, "unavailable", 503)
		}
	}))
	defer server.Close()
	c := collectorConfig(t, server)
	inv := &fakeInventory{states: map[string]engine.State{}}
	s, err := OpenWithInventories(c, map[string]engine.Inventory{"mine": inv})
	if err != nil {
		t.Fatal(err)
	}
	target, _ := bindForPolling(t, s, inv)
	if err := s.RecordIncidentIntent(target.Key, "intent", "freeze"); err != nil {
		t.Fatal(err)
	}
	if s.outbox.Status().Backlog == 0 || s.outbox.Status().Healthy {
		t.Fatal("local spool pretended remote acknowledgement")
	}
	host := s.outbox.Status().HostID
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenWithInventories(c, map[string]engine.Inventory{"mine": inv})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.incidents["intent"].Phase != "pending" || s.outbox.Status().HostID != host || s.outbox.Status().Backlog == 0 {
		t.Fatal("restart lost intent or outbox identity/evidence")
	}
	r, err := collector.OpenReceiver(filepath.Join(t.TempDir(), "remote"), 300*time.Millisecond, collector.BearerHosts(map[string]string{strings.Repeat("k", 32): host}))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	receiver.Store(r)
	adapter := &collectorSource{s: s}
	probe, err := adapter.Probe(t.Context())
	if err != nil || !probe.Available {
		t.Fatal("collector probe unavailable", err)
	}
	s.sources = source.New(source.Options{HealthInterval: 10 * time.Millisecond, CallTimeout: time.Second})
	if err := s.sources.Register(adapter); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.sources.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	deadline := time.Now().Add(4 * time.Second)
	for !s.outbox.Status().Healthy || !s.sources.StatusFor("collector").Healthy {
		if time.Now().After(deadline) {
			t.Fatalf("remote never became healthy: %+v", s.outbox.Status())
		}
		time.Sleep(5 * time.Millisecond)
	}
	health, err := adapter.Health(t.Context())
	if err != nil || !health.Healthy || health.ResyncedAt.IsZero() {
		t.Fatalf("delivery health: %+v %v", health, err)
	}
	status := s.status("mine", uint32(os.Getuid()))
	if !status.Collector.Healthy || status.Collector.HostID != host || status.Collector.LastHeartbeatAck.IsZero() {
		t.Fatal("operator status hid acknowledged delivery")
	}
	// This source's declared objective is delivery, never process attribution.
	if len(probe.Capabilities) != 1 || probe.Capabilities[0].Mode != source.Delivery {
		t.Fatal("collector claimed event coverage")
	}
	_, missing := s.evaluate(spec.DaemonRequirements{RemoteDelivery: true}, true, "", source.Target{StoreID: "mine"})
	if len(missing) != 0 {
		t.Fatal("verified collector did not meet remote-delivery requirement", missing)
	}
	if err := s.RecordActionResult("intent", "verified stopped", true); err != nil {
		t.Fatal(err)
	}
	if s.outbox.Status().LastSequence == 0 {
		t.Fatal("action result bypassed durable sequence assignment")
	}
	_ = s.outbox.Append("too-large-for-spool", strings.Repeat("x", 750<<10))
	_, missing = s.evaluate(spec.DaemonRequirements{RemoteDelivery: true}, true, "", source.Target{StoreID: "mine"})
	if len(missing) == 0 {
		t.Fatal("spool exhaustion left stale remote coverage active")
	}
}
func TestFullRemoteSpoolPreservesLocalActionGateAndLoss(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	c := collectorConfig(t, server)
	c.Collector.MaxSpoolBytes = 64 << 10
	inv := &fakeInventory{states: map[string]engine.State{}}
	s, err := OpenWithInventories(c, map[string]engine.Inventory{"mine": inv})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	target, _ := bindForPolling(t, s, inv)
	for i := 0; i < 20; i++ {
		_ = s.outbox.Append("large", strings.Repeat("x", 4096))
	}
	for i := 0; i < 1000; i++ {
		if err := s.outbox.Append("fill", nil); err != nil {
			break
		}
	}
	before := s.outbox.Status().Dropped
	if err := s.RecordIncidentIntent(target.Key, "full-spool-intent", "freeze"); err != nil {
		t.Fatal("remote exhaustion blocked local durable gate", err)
	}
	if !s.outbox.Status().Full || s.outbox.Status().Dropped <= before {
		t.Fatal("rejected action evidence did not preserve explicit remote loss")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenWithInventories(c, map[string]engine.Inventory{"mine": inv})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.incidents["full-spool-intent"].Phase != "pending" || s.outbox.Status().Dropped == 0 {
		t.Fatal("restart lost durable local intent or hid remote evidence loss")
	}
	// Persisted metadata never contains transport credentials.
	raw, _ := json.Marshal(s.outbox.Status())
	if strings.Contains(string(raw), strings.Repeat("k", 32)) {
		t.Fatal("status exposed credential")
	}
}
