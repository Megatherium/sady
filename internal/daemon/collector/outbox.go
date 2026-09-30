package collector

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sloth/sady/internal/daemon/store"
)

var ErrFull = errors.New("collector spool is full")

const metadataReserve = 4096

type metadata struct {
	HostID         string `json:"host_id"`
	Next           uint64 `json:"next"`
	Ack            uint64 `json:"ack"`
	Dropped        uint64 `json:"dropped"`
	RecoveryLoss   uint64 `json:"recovery_loss"`
	LossGeneration uint64 `json:"loss_generation"`
	Clean          bool   `json:"clean"`
}
type storedEvent struct {
	event Event
	bytes int64
}
type Outbox struct {
	mu                       sync.Mutex
	queueMu                  sync.Mutex
	queueClosed              bool
	queueDrops               atomic.Uint64
	metaJournal, dataJournal *store.Journal
	meta                     metadata
	boot                     string
	maxBytes, dataBudget     int64
	pending                  []storedEvent
	pendingBytes             int64
	queue                    []Event
	queueBytes               int
	dirty, closed            bool
	status                   Status
}

func Open(dir, boot string, maxBytes int64) (*Outbox, error) {
	if boot == "" || maxBytes < 64<<10 {
		return nil, fmt.Errorf("outbox requires boot identity and at least 64 KiB spool")
	}
	mj, mr, err := store.Open(filepath.Join(dir, "metadata"))
	if err != nil {
		return nil, err
	}
	dj, dr, err := store.Open(filepath.Join(dir, "events"))
	if err != nil {
		_ = mj.Close()
		return nil, err
	}
	o := &Outbox{metaJournal: mj, dataJournal: dj, boot: boot, maxBytes: maxBytes, dataBudget: (maxBytes - 2*metadataReserve) / 2}
	fail := func(err error) (*Outbox, error) { _ = mj.Close(); _ = dj.Close(); return nil, err }
	for _, record := range mr.Records {
		if record.Kind != "cursor" {
			return fail(fmt.Errorf("invalid outbox metadata record"))
		}
		if err := json.Unmarshal(record.Data, &o.meta); err != nil {
			return fail(err)
		}
	}
	if o.meta.HostID == "" {
		if len(dr.Records) != 0 || mr.TornTail {
			return fail(fmt.Errorf("outbox events have no durable host identity"))
		}
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			return fail(err)
		}
		o.meta = metadata{HostID: hex.EncodeToString(id[:]), Next: 1, Clean: true}
	}
	if o.meta.Next == 0 || o.meta.Ack >= o.meta.Next {
		return fail(fmt.Errorf("invalid outbox cursor"))
	}
	var prior uint64
	for _, record := range dr.Records {
		var e Event
		if record.Kind != "event" || json.Unmarshal(record.Data, &e) != nil || e.HostID != o.meta.HostID || e.BootID == "" || e.Sequence <= prior || e.Sequence >= o.meta.Next || !json.Valid(e.Payload) {
			return fail(fmt.Errorf("invalid outbox event order or identity"))
		}
		prior = e.Sequence
		if e.Sequence <= o.meta.Ack {
			continue
		}
		n, err := store.FrameSize(record)
		if err != nil {
			return fail(err)
		}
		o.pending = append(o.pending, storedEvent{e, n})
		o.pendingBytes += n
	}
	size, err := dj.Size()
	if err != nil || size > o.dataBudget || len(o.pending) > MaxPending {
		return fail(fmt.Errorf("recovered outbox exceeds configured bound"))
	}
	if !o.meta.Clean || mr.TornTail || dr.TornTail {
		o.meta.RecoveryLoss++
		o.meta.LossGeneration++
	}
	o.meta.Clean = false
	if err := o.saveMeta(); err != nil {
		return fail(err)
	}
	return o, nil
}
func (o *Outbox) saveMeta() error {
	o.absorbDrops()
	r, err := store.NewRecord("cursor", o.meta)
	if err != nil {
		return err
	}
	n, err := store.FrameSize(r)
	if err != nil || n > metadataReserve {
		return fmt.Errorf("outbox metadata exceeds reserve")
	}
	if err := o.metaJournal.Compact([]store.Record{r}); err != nil {
		o.status.Error = err.Error()
		return err
	}
	o.dirty = false
	return nil
}
func (o *Outbox) drop() { o.meta.Dropped++; o.meta.LossGeneration++; o.dirty = true }
func (o *Outbox) absorbDrops() {
	n := o.queueDrops.Swap(0)
	if n != 0 {
		o.meta.Dropped += n
		o.meta.LossGeneration += n
		o.dirty = true
	}
}
func (o *Outbox) event(kind string, payload any) (Event, error) {
	raw, err := json.Marshal(payload)
	if err != nil || len(raw) > MaxPayload || kind == "" {
		return Event{}, fmt.Errorf("invalid or oversized collector evidence")
	}
	return Event{HostID: o.meta.HostID, BootID: o.boot, Kind: kind, At: time.Now(), Payload: raw}, nil
}

// Queue batches ordinary evidence on FlushInterval; its count/byte bounds
// also bound the unsynced crash window when disk work is delayed. Admission
// never waits on the network or fsync.
func (o *Outbox) Queue(kind string, payload any) error {
	o.queueMu.Lock()
	defer o.queueMu.Unlock()
	if o.queueClosed {
		return errors.New("outbox is closed")
	}
	e, err := o.event(kind, payload)
	if err != nil {
		o.queueDrops.Add(1)
		return err
	}
	if len(o.queue) >= MaxQueue || o.queueBytes+len(e.Payload) > MaxQueueBytes {
		o.queueDrops.Add(1)
		return ErrFull
	}
	o.queue = append(o.queue, e)
	o.queueBytes += len(e.Payload)
	return nil
}

// Append syncs critical evidence before returning. The registry journal
// remains the authoritative pre-action durability gate if remote spooling fails.
func (o *Outbox) Append(kind string, payload any) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return errors.New("outbox is closed")
	}
	if err := o.flushLocked(); err != nil && !errors.Is(err, ErrFull) {
		o.drop()
		_ = o.saveMeta()
		return err
	}
	e, err := o.event(kind, payload)
	if err != nil {
		o.drop()
		_ = o.saveMeta()
		return err
	}
	return o.appendLocked([]Event{e})
}
func (o *Outbox) Flush() error { o.mu.Lock(); defer o.mu.Unlock(); return o.flushLocked() }
func (o *Outbox) flushLocked() error {
	if o.closed {
		return errors.New("outbox is closed")
	}
	o.absorbDrops()
	o.queueMu.Lock()
	queue := o.queue
	o.queue = nil
	o.queueBytes = 0
	o.queueMu.Unlock()
	if len(queue) != 0 {
		return o.appendLocked(queue)
	}
	if o.dirty {
		return o.saveMeta()
	}
	return nil
}
func (o *Outbox) compactData() error {
	records := make([]store.Record, 0, len(o.pending))
	for _, e := range o.pending {
		r, err := store.NewRecord("event", e.event)
		if err != nil {
			return err
		}
		records = append(records, r)
	}
	return o.dataJournal.Compact(records)
}
func (o *Outbox) appendLocked(events []Event) (result error) {
	defer func() {
		if result != nil && !errors.Is(result, ErrFull) {
			// The queue has transferred ownership to this batch. Any failure
			// before publishing it can lose evidence, even if a later storage
			// operation succeeds and shutdown is otherwise clean.
			o.status.Error = result.Error()
			o.meta.RecoveryLoss++
			o.meta.LossGeneration++
			o.dirty = true
			_ = o.saveMeta()
		}
	}()
	var records []store.Record
	var admitted []storedEvent
	var bytes int64
	for _, e := range events {
		if o.meta.Next == math.MaxUint64 {
			return errors.New("collector sequence exhausted")
		}
		e.Sequence = o.meta.Next
		r, err := store.NewRecord("event", e)
		if err != nil {
			return err
		}
		n, err := store.FrameSize(r)
		if err != nil || o.pendingBytes+bytes+n > o.dataBudget || len(o.pending)+len(admitted) >= MaxPending {
			o.drop()
			o.status.Full = true
			continue
		}
		o.meta.Next++
		records = append(records, r)
		admitted = append(admitted, storedEvent{e, n})
		bytes += n
	}
	// Reserve sequence numbers durably before any event can be sent. A torn
	// data suffix therefore cannot reuse a remotely visible sequence.
	if err := o.saveMeta(); err != nil {
		return err
	}
	if len(records) == 0 {
		return ErrFull
	}
	size, err := o.dataJournal.Size()
	if err != nil {
		return err
	}
	if size+bytes > o.dataBudget {
		if err := o.compactData(); err != nil {
			o.status.Error = err.Error()
			return err
		}
	}
	if err := o.dataJournal.AppendBatch(records); err != nil {
		return err
	}
	o.pending = append(o.pending, admitted...)
	o.pendingBytes += bytes
	return nil
}
func (o *Outbox) next(leaseMillis int64) (Request, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.pending) == 0 || o.closed {
		return Request{}, false
	}
	e := o.pending[0].event
	e.Payload = append(json.RawMessage(nil), e.Payload...)
	return Request{Version: Version, Event: e, SentAt: time.Now(), Dropped: o.meta.Dropped, RecoveryLoss: o.meta.RecoveryLoss, LossGeneration: o.meta.LossGeneration, Backlog: len(o.pending), LeaseMillis: leaseMillis}, true
}
func (o *Outbox) acknowledge(req Request, ack Ack) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if ack.Version != Version || ack.HostID != req.Event.HostID || ack.BootID != req.Event.BootID || ack.Sequence != req.Event.Sequence || ack.LossGeneration != req.LossGeneration || ack.LeaseMillis != req.LeaseMillis {
		return errors.New("collector acknowledgement does not match receipt/deadman contract")
	}
	if ack.Sequence <= o.meta.Ack {
		return nil
	}
	if len(o.pending) == 0 || o.pending[0].event.Sequence != ack.Sequence {
		return errors.New("collector acknowledgement skips durable evidence")
	}
	previous := o.meta.Ack
	o.meta.Ack = ack.Sequence
	if err := o.saveMeta(); err != nil {
		o.meta.Ack = previous
		return err
	}
	o.pendingBytes -= o.pending[0].bytes
	o.pending[0] = storedEvent{}
	o.pending = o.pending[1:]
	o.status.Full = false
	o.status.Error = ""
	o.status.LastAck = time.Now()
	o.status.AcknowledgedLoss = ack.LossGeneration
	if req.Event.Kind == "heartbeat" {
		var hb Heartbeat
		if json.Unmarshal(req.Event.Payload, &hb) == nil && hb.ExpiresAt.After(time.Now()) {
			o.status.LastHeartbeatAck = o.status.LastAck
			o.status.HeartbeatExpires = hb.ExpiresAt
		}
	}
	size, err := o.dataJournal.Size()
	if err != nil {
		return err
	}
	if size-o.pendingBytes >= o.pendingBytes {
		if err := o.compactData(); err != nil {
			o.status.Error = err.Error()
			return err
		}
	}
	return nil
}
func (o *Outbox) Status() Status {
	o.mu.Lock()
	defer o.mu.Unlock()
	s := o.status
	s.Configured = true
	s.HostID = o.meta.HostID
	s.Backlog = len(o.pending)
	s.BacklogBytes = o.pendingBytes
	o.queueMu.Lock()
	s.Queued = len(o.queue)
	o.queueMu.Unlock()
	s.MaxSpoolBytes = o.maxBytes
	pendingDrops := o.queueDrops.Load()
	s.Dropped = o.meta.Dropped + pendingDrops
	s.RecoveryLoss = o.meta.RecoveryLoss
	s.LossGeneration = o.meta.LossGeneration + pendingDrops
	s.LastSequence = o.meta.Next - 1
	s.Acknowledged = o.meta.Ack
	if err := o.dataJournal.Err(); err != nil {
		s.Error = err.Error()
	}
	if err := o.metaJournal.Err(); err != nil {
		s.Error = err.Error()
	}
	a, _ := o.dataJournal.Size()
	b, _ := o.metaJournal.Size()
	s.SpoolBytes = a + b
	s.Healthy = s.Running && !s.Full && s.Error == "" && s.AcknowledgedLoss >= s.LossGeneration && time.Now().Before(s.HeartbeatExpires)
	return s
}
func (o *Outbox) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return nil
	}
	o.queueMu.Lock()
	o.queueClosed = true
	o.queueMu.Unlock()
	err := o.flushLocked()
	if errors.Is(err, ErrFull) {
		err = nil
	}
	err = errors.Join(err, o.dataJournal.Err(), o.metaJournal.Err())
	if err == nil {
		o.meta.Clean = true
		err = o.saveMeta()
	}
	o.closed = true
	return errors.Join(err, o.dataJournal.Close(), o.metaJournal.Close())
}
