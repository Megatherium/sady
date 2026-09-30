package collector

import (
	"container/list"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/sloth/sady/internal/daemon/store"
)

const (
	ReceiverMaxHosts           = 4096
	ReceiverReceiptsPerHost    = 64
	ReceiverMaxReceipts        = 4096
	ReceiverHostReceiptBytes   = 4 << 20
	ReceiverReceiptBytes       = 32 << 20
	ReceiverHostStateBytes     = 4 << 10
	ReceiverJournalGrowth      = 8 << 20
	ReceiverMaxSnapshotBytes   = ReceiverMaxHosts*ReceiverHostStateBytes + ReceiverReceiptBytes
	ReceiverMaxJournalBytes    = ReceiverMaxSnapshotBytes + ReceiverJournalGrowth
	ReceiverMaxDiskBytes       = ReceiverMaxJournalBytes + ReceiverMaxSnapshotBytes
	receiverMaxIdentifierBytes = 256
)

// The frontier is part of latest per-host state, not the recent audit window.
// Its digest permits a retry of the last accepted head without retaining the
// full evidence indefinitely. Older receipts require the bounded window.
type receiptIdentity struct {
	BootID   string   `json:"boot_id"`
	Sequence uint64   `json:"sequence"`
	Digest   [32]byte `json:"digest"`
}
type receiverHost struct {
	State       HostState        `json:"state"`
	LastReceipt *receiptIdentity `json:"last_receipt,omitempty"`
}
type retainedReceipt struct {
	key, host     string
	record        store.Record
	bytes         int64
	global, local *list.Element
}
type hostReceipts struct {
	order list.List
	bytes int64
}
type receiverHistory struct {
	order list.List
	hosts map[string]*hostReceipts
	byKey map[string]*retainedReceipt
	bytes int64
}

func validReceiverID(value string) bool {
	return value != "" && len(value) <= receiverMaxIdentifierBytes && !strings.ContainsRune(value, '\x00')
}
func validEvent(e Event) bool {
	return validReceiverID(e.HostID) && validReceiverID(e.BootID) && e.Sequence > 0 && validReceiverID(e.Kind) && len(e.Payload) <= MaxPayload && json.Valid(e.Payload)
}
func validHostState(state HostState) bool {
	return validReceiverID(state.HostID) && (state.BootID == "" || validReceiverID(state.BootID))
}
func validReceiverHost(value receiverHost) bool {
	if !validHostState(value.State) {
		return false
	}
	if value.State.Sequence == 0 {
		return value.LastReceipt == nil
	}
	return value.LastReceipt != nil && value.LastReceipt.Sequence == value.State.Sequence && validReceiverID(value.LastReceipt.BootID)
}
func (h *receiverHistory) init() {
	h.hosts = map[string]*hostReceipts{}
	h.byKey = map[string]*retainedReceipt{}
}

func (r *Receiver) forgetReceipt(entry *retainedReceipt) {
	h := &r.history
	local := h.hosts[entry.host]
	h.order.Remove(entry.global)
	local.order.Remove(entry.local)
	h.bytes -= entry.bytes
	local.bytes -= entry.bytes
	delete(h.byKey, entry.key)
	delete(r.seen, entry.key)
	if local.order.Len() == 0 {
		delete(h.hosts, entry.host)
	}
}

func (r *Receiver) publishReceipt(value receipt, record store.Record, n int64) {
	e := value.Request.Event
	r.hosts[e.HostID] = value.State
	digest := eventDigest(e)
	if e.Sequence >= r.frontiers[e.HostID].Sequence {
		r.frontiers[e.HostID] = receiptIdentity{BootID: e.BootID, Sequence: e.Sequence, Digest: digest}
	}
	h := &r.history
	key := receiptKey(e)
	if previous := h.byKey[key]; previous != nil {
		r.forgetReceipt(previous)
	}
	local := h.hosts[e.HostID]
	if local == nil {
		local = &hostReceipts{}
		h.hosts[e.HostID] = local
	}
	entry := &retainedReceipt{key: key, host: e.HostID, record: record, bytes: n}
	entry.global, entry.local = h.order.PushBack(entry), local.order.PushBack(entry)
	h.byKey[key] = entry
	h.bytes += n
	local.bytes += n
	r.seen[key] = digest
	for local.order.Len() > ReceiverReceiptsPerHost || local.bytes > ReceiverHostReceiptBytes {
		r.forgetReceipt(local.order.Front().Value.(*retainedReceipt))
	}
	for h.order.Len() > ReceiverMaxReceipts || h.bytes > ReceiverReceiptBytes {
		r.forgetReceipt(h.order.Front().Value.(*retainedReceipt))
	}
}

func (r *Receiver) hostRecord(state HostState) (store.Record, error) {
	value := receiverHost{State: state}
	if frontier, ok := r.frontiers[state.HostID]; ok {
		value.LastReceipt = &frontier
	}
	return receiverHostRecord(value)
}

func receiverHostRecord(value receiverHost) (store.Record, error) {
	record, err := store.NewRecord("host_state", value)
	if err != nil {
		return store.Record{}, err
	}
	n, err := store.FrameSize(record)
	if err != nil || n > ReceiverHostStateBytes {
		return store.Record{}, errors.New("collector host state exceeds retention bound")
	}
	return record, nil
}

// The receiver mutex spans journal fsync and compaction. Publication and ACK
// are serialized with durable state; throughput is limited by this one writer.
func (r *Receiver) appendLocked(kind string, value any) (store.Record, int64, error) {
	record, err := store.NewRecord(kind, value)
	if err != nil {
		return store.Record{}, 0, err
	}
	n, err := store.FrameSize(record)
	if err != nil {
		return store.Record{}, 0, err
	}
	if err := r.appendRecordLocked(record, n); err != nil {
		return store.Record{}, 0, err
	}
	return record, n, nil
}
func (r *Receiver) appendRecordLocked(record store.Record, n int64) error {
	size, err := r.journal.Size()
	if err != nil {
		return err
	}
	// Compact before the append crosses the growth allowance. Failed
	// replacement refuses this request without advancing its state or ACK.
	if size+n > r.compactAt {
		if err := r.compactLocked(); err != nil {
			return err
		}
	}
	return r.journal.AppendBatch([]store.Record{record})
}
func (r *Receiver) appendHostLocked(state HostState) error {
	record, err := r.hostRecord(state)
	if err != nil {
		return err
	}
	n, err := store.FrameSize(record)
	if err != nil {
		return err
	}
	return r.appendRecordLocked(record, n)
}

func (r *Receiver) compactLocked() error {
	records := make([]store.Record, 0, r.history.order.Len()+len(r.hosts))
	var bytes int64
	for entry := r.history.order.Front(); entry != nil; entry = entry.Next() {
		value := entry.Value.(*retainedReceipt)
		records = append(records, value.record)
		bytes += value.bytes
	}
	// Host snapshots come last: historical receipt state must never overwrite
	// the latest sequence, heartbeat deadline or duplicate loss update on replay.
	hosts := make([]string, 0, len(r.hosts))
	for host := range r.hosts {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	for _, host := range hosts {
		record, err := r.hostRecord(r.hosts[host])
		if err != nil {
			return err
		}
		n, err := store.FrameSize(record)
		if err != nil {
			return err
		}
		records = append(records, record)
		bytes += n
	}
	if bytes > ReceiverMaxSnapshotBytes {
		return errors.New("collector snapshot exceeds retention bound")
	}
	if err := r.journal.Compact(records); err != nil {
		return err
	}
	r.compactAt = bytes + ReceiverJournalGrowth
	return nil
}
