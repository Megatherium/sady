package collector

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func box(t *testing.T, size int64) (*Outbox, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "outbox")
	o, err := Open(dir, "boot-a", size)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = o.Close() })
	return o, dir
}
func ackFor(req Request) Ack {
	return Ack{Version: Version, HostID: req.Event.HostID, BootID: req.Event.BootID, Sequence: req.Event.Sequence, LossGeneration: req.LossGeneration, LeaseMillis: req.LeaseMillis}
}
func wait(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("collector condition did not converge")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestOutboxRestartOrderAcknowledgementAndBootIdentity(t *testing.T) {
	o, dir := box(t, 1<<20)
	for _, kind := range []string{"identity", "intent", "result"} {
		if err := o.Append(kind, map[string]string{"kind": kind}); err != nil {
			t.Fatal(err)
		}
	}
	first, _ := o.next(1000)
	bad := ackFor(first)
	bad.Sequence++
	if err := o.acknowledge(first, bad); err == nil {
		t.Fatal("accepted skipping ack")
	}
	if err := o.acknowledge(first, ackFor(first)); err != nil {
		t.Fatal(err)
	}
	if err := o.acknowledge(first, ackFor(first)); err != nil {
		t.Fatal("duplicate ack not idempotent", err)
	}
	host := o.Status().HostID
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	o, err := Open(dir, "boot-b", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	if o.Status().HostID != host || o.Status().Acknowledged != 1 || o.Status().RecoveryLoss != 0 {
		t.Fatal("restart changed durable cursor/identity or invented loss")
	}
	for _, kind := range []string{"intent", "result"} {
		req, ok := o.next(1000)
		if !ok || req.Event.Kind != kind || req.Event.BootID != "boot-a" {
			t.Fatal("old boot replay changed order/identity")
		}
		if err := o.acknowledge(req, ackFor(req)); err != nil {
			t.Fatal(err)
		}
	}
	if err := o.Append("new-identity", nil); err != nil {
		t.Fatal(err)
	}
	req, _ := o.next(1000)
	if req.Event.Sequence != 4 || req.Event.BootID != "boot-b" {
		t.Fatal("sequence was reused across boot")
	}
}

func TestFullSpoolAndQueueLossRemainDurable(t *testing.T) {
	o, dir := box(t, 64<<10)
	for i := 0; i < 100; i++ {
		_ = o.Append("event", strings.Repeat("x", 2000))
	}
	s := o.Status()
	if !s.Full || s.Dropped == 0 || s.SpoolBytes > s.MaxSpoolBytes || s.Backlog == 0 {
		t.Fatalf("bounded spool: %+v", s)
	}
	dropped := s.Dropped
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	o, err := Open(dir, "boot-a", 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	if o.Status().Dropped != dropped {
		t.Fatal("restart hid rejected evidence")
	}
	for {
		req, ok := o.next(1000)
		if !ok {
			break
		}
		if req.Dropped != dropped {
			t.Fatal("loss missing from remote receipt")
		}
		if err := o.acknowledge(req, ackFor(req)); err != nil {
			t.Fatal(err)
		}
	}
	if err := o.Append("recovery", nil); err != nil {
		t.Fatal("ack did not reclaim spool", err)
	}
	if o.Status().Dropped != dropped {
		t.Fatal("recovery erased historical loss")
	}
	for i := 0; i < MaxQueue+1; i++ {
		_ = o.Queue("queued", nil)
	}
	if o.Status().Queued != MaxQueue || o.Status().Dropped != dropped+1 {
		t.Fatal("ordinary queue overflow not counted")
	}
	_ = o.Flush()
	if o.Status().Queued != 0 {
		t.Fatal("flush left hidden ordinary backlog")
	}
}

func TestUncleanTornDataNeverReusesReservedSequence(t *testing.T) {
	o, dir := box(t, 1<<20)
	for i := 0; i < 3; i++ {
		if err := o.Append("evidence", i); err != nil {
			t.Fatal(err)
		}
	}
	_ = o.dataJournal.Close()
	_ = o.metaJournal.Close() // crash; no clean-close marker
	path := filepath.Join(dir, "events", "state.journal")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, info.Size()-3); err != nil {
		t.Fatal(err)
	}
	o.closed = true
	recovered, err := Open(dir, "boot-a", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.Close()
	if recovered.Status().RecoveryLoss != 1 || recovered.Status().Backlog != 2 {
		t.Fatalf("torn recovery: %+v", recovered.Status())
	}
	if err := recovered.Append("after-crash", nil); err != nil {
		t.Fatal(err)
	}
	if recovered.pending[2].event.Sequence != 4 {
		t.Fatal("torn sequence reused")
	}
}

func senderFixture(t *testing.T, o *Outbox, handler http.Handler, hb time.Duration) (*Sender, *httptest.Server) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(token, []byte(strings.Repeat("t", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := NewSender(o, server.URL, token, ca, hb, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s, server
}

func TestAuthenticatedOutageReplayRecoveryAndRemoteExpiry(t *testing.T) {
	o, dir := box(t, 1<<20)
	lease := 300 * time.Millisecond
	receiver, err := OpenReceiver(filepath.Join(t.TempDir(), "receiver"), lease, BearerHosts(map[string]string{strings.Repeat("t", 32): o.Status().HostID}))
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	var outage atomic.Bool
	outage.Store(true)
	s, _ := senderFixture(t, o, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if outage.Load() {
			http.Error(w, "outage", 503)
			return
		}
		receiver.ServeHTTP(w, r)
	}), lease/3)
	if err := o.Append("identity", map[string]string{"target": "immutable"}); err != nil {
		t.Fatal(err)
	}
	req, _ := o.next(lease.Milliseconds())
	if err := s.send(t.Context(), req); err == nil || o.Status().Acknowledged != 0 {
		t.Fatal("outage lost evidence")
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	o, err = Open(dir, "boot-a", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	s.outbox = o
	outage.Store(false)
	replayed, _ := o.next(lease.Milliseconds())
	if replayed.Event.Sequence != req.Event.Sequence {
		t.Fatal("outage restart lost sequence")
	}
	if err := s.send(t.Context(), replayed); err != nil {
		t.Fatal(err)
	}
	// Delivery of ordinary evidence does not claim a heartbeat lease.
	if o.Status().Healthy || len(receiver.Alerts(time.Now())) != 1 {
		t.Fatal("ordinary evidence erased deadman gap")
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	ready := make(chan struct{})
	go func() { s.Run(ctx, ready); close(done) }()
	<-ready
	wait(t, func() bool { return o.Status().Healthy })
	expiry := o.Status().HeartbeatExpires
	cancel()
	<-done
	if len(receiver.Alerts(expiry.Add(time.Millisecond))) != 1 {
		t.Fatal("independent collector did not expire silent daemon")
	}
}

func TestReceiverDuplicateChangedEvidenceAndOldHeartbeat(t *testing.T) {
	r, err := OpenReceiver(filepath.Join(t.TempDir(), "receiver"), time.Second, BearerHosts(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	now := time.Now()
	r.clock = func() time.Time { return now }
	hb, _ := json.Marshal(Heartbeat{CapturedAt: now, ExpiresAt: now.Add(time.Second), LeaseMillis: 1000, Health: json.RawMessage(`{}`)})
	req := Request{Version: Version, Event: Event{HostID: "host", BootID: "boot", Sequence: 1, Kind: "heartbeat", At: now, Payload: hb}, LeaseMillis: 1000}
	if _, err := r.accept(req); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	if _, err := r.accept(req); err != nil {
		t.Fatal("duplicate receipt rejected", err)
	}
	if len(r.Alerts(now)) != 1 {
		t.Fatal("duplicate renewed expired heartbeat")
	}
	changed := req
	changed.Event.Payload = json.RawMessage(`{}`)
	if _, err := r.accept(changed); err == nil {
		t.Fatal("duplicate silently changed evidence")
	}
	changed = req
	changed.Event.BootID = "another"
	if _, err := r.accept(changed); err == nil {
		t.Fatal("another boot reused host sequence")
	}
	req.Event.Sequence = 2
	if _, err := r.accept(req); err != nil {
		t.Fatal(err)
	}
	if len(r.Alerts(now)) != 1 {
		t.Fatal("old backlog heartbeat renewed lease")
	}
}

func TestCredentialsWrongAckRedirectAndCancellation(t *testing.T) {
	o, _ := box(t, 1<<20)
	if err := o.Append("evidence", nil); err != nil {
		t.Fatal(err)
	}
	req, _ := o.next(1000)
	for _, mode := range []string{"wrong-ack", "redirect", "unauthorized", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			s, _ := senderFixture(t, o, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch mode {
				case "wrong-ack":
					ack := ackFor(req)
					ack.BootID = "wrong"
					_ = json.NewEncoder(w).Encode(ack)
				case "redirect":
					http.Redirect(w, r, "/redirected", 307)
				case "unauthorized":
					http.Error(w, "no", 401)
				case "cancel":
					select {
					case <-r.Context().Done():
					case <-time.After(100 * time.Millisecond):
					}
				}
			}), time.Second/3)
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel()
			if err := s.send(ctx, req); err == nil {
				t.Fatal("invalid remote accepted")
			}
			if o.Status().Acknowledged != 0 {
				t.Fatal("invalid response advanced cursor")
			}
		})
	}
	file := filepath.Join(t.TempDir(), "world-readable")
	_ = os.WriteFile(file, []byte(strings.Repeat("x", 32)), 0644)
	if _, err := NewSender(o, "https://localhost", file, "", time.Second, nil); err == nil {
		t.Fatal("accepted exposed credential")
	}
	if err := o.Queue("bad", func() {}); err == nil || errors.Is(err, ErrFull) {
		t.Fatal("unsupported evidence not rejected")
	}
}

func TestCollectorEnrollmentDeadlineSurvivesRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "remote")
	r, err := OpenReceiver(dir, 40*time.Millisecond, BearerHosts(nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Enroll("silent-host"); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenReceiver(dir, 40*time.Millisecond, BearerHosts(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	alerts := make(chan HostState, 4)
	done := make(chan struct{})
	go func() { r.Watch(ctx, 5*time.Millisecond, func(s HostState) { alerts <- s }); close(done) }()
	select {
	case alert := <-alerts:
		if alert.HostID != "silent-host" {
			t.Fatal("wrong expired host")
		}
	case <-time.After(time.Second):
		t.Fatal("remote timer missed never-connected host")
	}
	select {
	case <-alerts:
		t.Fatal("steady deadman alert repeated")
	case <-time.After(20 * time.Millisecond):
	}
	cancel()
	<-done
}

func TestQueueAdmissionDoesNotWaitForDiskWriter(t *testing.T) {
	o, _ := box(t, 1<<20)
	o.mu.Lock() // A writer stalled in fsync must not stall source consumption.
	done := make(chan error, 1)
	go func() { done <- o.Queue("observation", map[string]string{"fact": "independent"}) }()
	select {
	case err := <-done:
		o.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		o.mu.Unlock()
		<-done
		t.Fatal("ordinary admission waited for disk writer")
	}
}

func TestTransientCompactionFailurePreservesLossOnCleanRestart(t *testing.T) {
	o, dir := box(t, 64<<10)
	for i := 0; i < 3; i++ {
		if err := o.Append("evidence", strings.Repeat("x", 8000)); err != nil {
			t.Fatal(err)
		}
	}
	req, _ := o.next(1000)
	if err := o.acknowledge(req, ackFor(req)); err != nil {
		t.Fatal(err)
	}
	// Fail replacement before rename, where the generic journal remains
	// usable. The rejected batch must still leave a durable loss marker.
	obstruction := filepath.Join(dir, "events", "state.journal.next")
	if err := os.WriteFile(obstruction, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := o.Append("lost-batch", strings.Repeat("x", 8000)); err == nil || errors.Is(err, ErrFull) {
		t.Fatal("fixture did not fail compaction")
	}
	if err := os.Remove(obstruction); err != nil {
		t.Fatal(err)
	}
	if o.Status().RecoveryLoss != 1 || o.Status().LossGeneration != 1 {
		t.Fatal("failed batch did not record loss")
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	o, err := Open(dir, "boot-a", 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	if o.Status().RecoveryLoss != 1 || o.Status().Backlog != 2 {
		t.Fatal("clean restart hid transient storage loss")
	}
	if err := o.Append("recovered", nil); err != nil {
		t.Fatal(err)
	}
	if o.pending[2].event.Sequence != 5 {
		t.Fatal("failed batch sequence was reused")
	}
}

func TestOversizedHealthReportsLossAndPreservesDeadman(t *testing.T) {
	o, _ := box(t, 2<<20)
	s := &Sender{outbox: o, heartbeat: time.Second, health: func() any { return strings.Repeat("x", MaxPayload) }}
	s.heartbeatRecord()
	req, ok := o.next(3000)
	var heartbeat Heartbeat
	if !ok || req.Dropped != 1 || json.Unmarshal(req.Event.Payload, &heartbeat) != nil || !strings.Contains(string(heartbeat.Health), "omitted") || !heartbeat.ExpiresAt.After(time.Now()) {
		t.Fatal("oversized source health hid loss or disabled heartbeat capture")
	}
}

func TestReceiverAuthenticationAndDurableDuplicateReceipt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "remote")
	token := strings.Repeat("k", 32)
	r, err := OpenReceiver(dir, time.Second, BearerHosts(map[string]string{token: "host"}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	req := Request{Version: Version, Event: Event{HostID: "host", BootID: "boot", Sequence: 1, Kind: "intent", Payload: json.RawMessage(`{"action":"log"}`)}, Backlog: 1, LeaseMillis: 1000}
	for _, mode := range []string{"wrong-token", "missing-scheme", "spoofed-host", "wrong-lease", "cleartext", "get", "valid"} {
		t.Run(mode, func(t *testing.T) {
			value := req
			header, method, want := "Bearer "+token, "POST", http.StatusOK
			switch mode {
			case "wrong-token":
				header, want = "Bearer wrong", http.StatusUnauthorized
			case "missing-scheme":
				header, want = token, http.StatusUnauthorized
			case "spoofed-host":
				value.Event.HostID, want = "other-host", http.StatusBadRequest
			case "wrong-lease":
				value.LeaseMillis, want = 2000, http.StatusBadRequest
			case "cleartext":
				want = http.StatusForbidden
			case "get":
				method, want = "GET", http.StatusMethodNotAllowed
			}
			raw, _ := json.Marshal(value)
			request := httptest.NewRequest(method, "https://collector/receipt", strings.NewReader(string(raw)))
			request.Header.Set("Authorization", header)
			if mode == "cleartext" {
				request.TLS = nil
			}
			response := httptest.NewRecorder()
			r.ServeHTTP(response, request)
			if response.Code != want {
				t.Fatalf("response=%d want=%d", response.Code, want)
			}
			if want != http.StatusOK && len(r.hosts) != 0 {
				t.Fatal("invalid request changed durable host state")
			}
		})
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenReceiver(dir, time.Second, BearerHosts(map[string]string{token: "host"}))
	if err != nil {
		t.Fatal(err)
	}
	// The collector fsynced its receipt, but the daemon lost the ACK. A retry
	// after collector restart must acknowledge once without changing evidence.
	ack, err := r.accept(req)
	if err != nil || ack != ackFor(req) || len(r.seen) != 1 {
		t.Fatal("collector restart lost durable dedup receipt", err)
	}
	req.Dropped, req.LossGeneration = 2, 2
	if _, err := r.accept(req); err != nil || r.hosts["host"].Dropped != 2 {
		t.Fatal("duplicate receipt hid new loss metadata", err)
	}
}
