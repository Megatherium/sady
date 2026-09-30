package collector

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sloth/sady/internal/daemon/store"
)

// Receiver is an independent collector service component with bounded journal
// and receipt retention. The operator owns TLS termination, host authorization
// and alert dispatch. Its one writer serializes hosts across fsync/compaction.
type Receiver struct {
	mu        sync.Mutex
	journal   *store.Journal
	hosts     map[string]HostState
	seen      map[string][32]byte
	frontiers map[string]receiptIdentity
	history   receiverHistory
	compactAt int64
	authorize func(*http.Request) (string, error)
	lease     time.Duration
	clock     func() time.Time
}
type HostState struct {
	HostID           string    `json:"host_id"`
	BootID           string    `json:"boot_id"`
	Sequence         uint64    `json:"sequence"`
	HeartbeatExpires time.Time `json:"heartbeat_expires"`
	Dropped          uint64    `json:"dropped"`
	RecoveryLoss     uint64    `json:"recovery_loss"`
	LossGeneration   uint64    `json:"loss_generation"`
	Backlog          int       `json:"backlog"`
}
type receipt struct {
	Request Request   `json:"request"`
	State   HostState `json:"state"`
}

func OpenReceiver(dir string, lease time.Duration, authorize func(*http.Request) (string, error)) (*Receiver, error) {
	if lease < time.Millisecond || authorize == nil {
		return nil, errors.New("collector requires host authorization and a heartbeat expiry policy")
	}
	j, recovery, err := store.Open(dir)
	if err != nil {
		return nil, err
	}
	r := &Receiver{journal: j, hosts: map[string]HostState{}, seen: map[string][32]byte{}, frontiers: map[string]receiptIdentity{}, authorize: authorize, lease: lease, clock: time.Now}
	r.history.init()
	for _, record := range recovery.Records {
		switch record.Kind {
		case "enrollment": // Migrate journals written before retention existed.
			var state HostState
			if json.Unmarshal(record.Data, &state) != nil || !validHostState(state) || state.Sequence != 0 {
				_ = j.Close()
				return nil, errors.New("invalid collector enrollment")
			}
			r.hosts[state.HostID] = state
		case "host_state":
			var value receiverHost
			if json.Unmarshal(record.Data, &value) != nil || !validReceiverHost(value) {
				_ = j.Close()
				return nil, errors.New("invalid collector host state")
			}
			r.hosts[value.State.HostID] = value.State
			if value.LastReceipt != nil {
				r.frontiers[value.State.HostID] = *value.LastReceipt
			}
		case "receipt":
			var value receipt
			if json.Unmarshal(record.Data, &value) != nil || !validEvent(value.Request.Event) || !validHostState(value.State) || value.State.HostID != value.Request.Event.HostID || value.State.Sequence < value.Request.Event.Sequence {
				_ = j.Close()
				return nil, errors.New("invalid collector receipt journal")
			}
			n, err := store.FrameSize(record)
			if err != nil {
				_ = j.Close()
				return nil, err
			}
			r.publishReceipt(value, record, n)
		default:
			_ = j.Close()
			return nil, errors.New("invalid collector journal record")
		}
		if len(r.hosts) > ReceiverMaxHosts {
			_ = j.Close()
			return nil, errors.New("collector host capacity exceeded on replay")
		}
	}
	// Bound legacy history and replay memory before accepting new work. The
	// atomic replacement also persists pruned history across the next restart.
	if err := r.compactLocked(); err != nil {
		_ = j.Close()
		return nil, err
	}
	return r, nil
}

// Enroll starts a collector-owned deadline even if the daemon never connects.
// Authorization remains separately bound to this host by the operator.
func (r *Receiver) Enroll(host string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !validReceiverID(host) {
		return errors.New("host identity is required")
	}
	if _, exists := r.hosts[host]; exists {
		return nil
	}
	if len(r.hosts) >= ReceiverMaxHosts {
		return errors.New("collector host capacity reached")
	}
	state := HostState{HostID: host, HeartbeatExpires: r.clock().Add(r.lease)}
	if err := r.appendHostLocked(state); err != nil {
		return err
	}
	r.hosts[host] = state
	return nil
}

// BearerHosts binds each private operator-issued credential to one immutable
// outbox host ID. A shared token is not authority to invent another host.
func BearerHosts(credentials map[string]string) func(*http.Request) (string, error) {
	owned := map[string]string{}
	for token, host := range credentials {
		owned[token] = host
	}
	return func(r *http.Request) (string, error) {
		header := r.Header.Get("Authorization")
		if !strings.HasPrefix(header, "Bearer ") {
			return "", errors.New("unauthorized collector host")
		}
		token := strings.TrimPrefix(header, "Bearer ")
		for expected, host := range owned {
			if len(expected) >= 32 && subtle.ConstantTimeCompare([]byte(token), []byte(expected)) == 1 {
				return host, nil
			}
		}
		return "", errors.New("unauthorized collector host")
	}
}
func (r *Receiver) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	if request.TLS == nil {
		http.Error(w, "TLS required", http.StatusForbidden)
		return
	}
	host, err := r.authorize(request)
	if err != nil || host == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, 1<<20+1))
	if err != nil || len(raw) > 1<<20 {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	var req Request
	if json.Unmarshal(raw, &req) != nil || req.Version != Version || req.Event.HostID != host || !validEvent(req.Event) || req.LeaseMillis != r.lease.Milliseconds() {
		http.Error(w, "invalid host/event/deadman contract", http.StatusBadRequest)
		return
	}
	ack, err := r.accept(req)
	if err != nil {
		http.Error(w, "receipt storage unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(ack)
}
func (r *Receiver) accept(req Request) (Ack, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := req.Event
	if !validEvent(e) {
		return Ack{}, errors.New("invalid collector event")
	}
	previous := r.hosts[e.HostID]
	ack := Ack{Version: Version, HostID: e.HostID, BootID: e.BootID, Sequence: e.Sequence, LossGeneration: req.LossGeneration, LeaseMillis: r.lease.Milliseconds()}
	key, digest := receiptKey(e), eventDigest(e)
	prior, exists := r.seen[key]
	// The sender sends one head at a time. Preserve its last receipt digest
	// independently of fleet/window eviction, so ACK loss cannot strand an
	// inactive host after other hosts fill the recent receipt window.
	if frontier, ok := r.frontiers[e.HostID]; ok && frontier.Sequence == e.Sequence && frontier.BootID == e.BootID {
		prior, exists = frontier.Digest, true
	}
	if exists {
		if prior != digest {
			return Ack{}, errors.New("duplicate sequence has changed evidence")
		}
		// A retry cannot renew the heartbeat lease. New loss metadata on a
		// duplicate still needs its own durable receipt before acknowledgement.
		if req.LossGeneration <= previous.LossGeneration {
			return ack, nil
		}
		previous.Dropped, previous.RecoveryLoss, previous.LossGeneration = req.Dropped, req.RecoveryLoss, req.LossGeneration
		if err := r.appendHostLocked(previous); err != nil {
			return Ack{}, err
		}
		r.hosts[e.HostID] = previous
		return ack, nil
	}
	if e.Sequence <= previous.Sequence {
		return Ack{}, errors.New("new event reuses a per-host sequence")
	}
	if len(r.hosts) >= ReceiverMaxHosts && previous.HostID == "" {
		return Ack{}, fmt.Errorf("collector host capacity reached")
	}
	state := previous
	state.HostID = e.HostID
	state.Sequence = e.Sequence
	state.Dropped = req.Dropped
	state.RecoveryLoss = req.RecoveryLoss
	state.LossGeneration = req.LossGeneration
	state.Backlog = req.Backlog
	if e.Kind == "heartbeat" {
		var hb Heartbeat
		now := r.clock()
		if json.Unmarshal(e.Payload, &hb) != nil || hb.LeaseMillis != r.lease.Milliseconds() || hb.CapturedAt.After(now.Add(time.Second)) || !hb.ExpiresAt.Equal(hb.CapturedAt.Add(r.lease)) {
			return Ack{}, errors.New("invalid heartbeat")
		}
		// Replayed old heartbeats remain evidence, but never renew a lease.
		if hb.ExpiresAt.After(now) {
			state.BootID = e.BootID
			state.HeartbeatExpires = hb.ExpiresAt
		}
	}
	frontier := receiptIdentity{BootID: e.BootID, Sequence: e.Sequence, Digest: digest}
	if _, err := receiverHostRecord(receiverHost{State: state, LastReceipt: &frontier}); err != nil {
		return Ack{}, err
	}
	value := receipt{req, state}
	record, n, err := r.appendLocked("receipt", value)
	if err != nil {
		return Ack{}, err
	}
	r.publishReceipt(value, record, n)
	return ack, nil
}

func receiptKey(e Event) string    { return fmt.Sprintf("%s\x00%s\x00%d", e.HostID, e.BootID, e.Sequence) }
func eventDigest(e Event) [32]byte { raw, _ := json.Marshal(e); return sha256.Sum256(raw) }

// Alerts is evaluated by the independently scheduled collector, even when the
// daemon is dead. Repeated expiry alerts remain the operator's dispatch policy.
func (r *Receiver) Alerts(now time.Time) []HostState {
	r.mu.Lock()
	defer r.mu.Unlock()
	var result []HostState
	for _, state := range r.hosts {
		if state.HeartbeatExpires.IsZero() || !now.Before(state.HeartbeatExpires) || state.Dropped > 0 || state.RecoveryLoss > 0 || state.Backlog > 1 {
			result = append(result, state)
		}
	}
	return result
}

// Watch runs in the independent collector process. The operator's callback
// dispatches alerts; unchanged expiry/loss/backlog states do not repeat.
func (r *Receiver) Watch(ctx context.Context, interval time.Duration, notify func(HostState)) {
	if interval <= 0 || notify == nil {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	previous := map[string]string{}
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			active := map[string]string{}
			for _, state := range r.Alerts(now) {
				fingerprint := fmt.Sprintf("%s/%t/%d/%d/%t", state.BootID, !now.Before(state.HeartbeatExpires), state.Dropped, state.RecoveryLoss, state.Backlog > 1)
				active[state.HostID] = fingerprint
				if previous[state.HostID] != fingerprint {
					notify(state)
				}
			}
			previous = active
		}
	}
}
func (r *Receiver) Close() error { return r.journal.Close() }
