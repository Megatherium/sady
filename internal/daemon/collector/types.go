// Package collector owns durable delivery and the collector receipt/deadman
// contract. It has no target attribution or containment action APIs.
package collector

import (
	"encoding/json"
	"time"
)

const Version = 1
const MaxPayload = 768 << 10
const MaxPending = 4096
const MaxQueue = 128
const MaxQueueBytes = 4 << 20
const FlushInterval = 250 * time.Millisecond
const CallTimeout = 5 * time.Second

type Event struct {
	HostID   string          `json:"host_id"`
	BootID   string          `json:"boot_id"`
	Sequence uint64          `json:"sequence"`
	Kind     string          `json:"kind"`
	At       time.Time       `json:"at"`
	Payload  json.RawMessage `json:"payload"`
}
type Heartbeat struct {
	CapturedAt  time.Time       `json:"captured_at"`
	ExpiresAt   time.Time       `json:"expires_at"`
	LeaseMillis int64           `json:"lease_millis"`
	Health      json.RawMessage `json:"health"`
}
type Request struct {
	Version        int       `json:"version"`
	Event          Event     `json:"event"`
	SentAt         time.Time `json:"sent_at"`
	Dropped        uint64    `json:"dropped"`
	RecoveryLoss   uint64    `json:"recovery_loss"`
	LossGeneration uint64    `json:"loss_generation"`
	Backlog        int       `json:"backlog"`
	LeaseMillis    int64     `json:"lease_millis"`
}
type Ack struct {
	Version        int    `json:"version"`
	HostID         string `json:"host_id"`
	BootID         string `json:"boot_id"`
	Sequence       uint64 `json:"sequence"`
	LossGeneration uint64 `json:"loss_generation"`
	LeaseMillis    int64  `json:"lease_millis"`
}
type Status struct {
	Configured       bool      `json:"configured"`
	HostID           string    `json:"host_id,omitempty"`
	Running          bool      `json:"running"`
	Healthy          bool      `json:"healthy"`
	Backlog          int       `json:"backlog"`
	BacklogBytes     int64     `json:"backlog_bytes"`
	Queued           int       `json:"queued"`
	SpoolBytes       int64     `json:"spool_bytes"`
	MaxSpoolBytes    int64     `json:"max_spool_bytes"`
	Full             bool      `json:"full"`
	Dropped          uint64    `json:"dropped"`
	RecoveryLoss     uint64    `json:"recovery_loss"`
	LossGeneration   uint64    `json:"loss_generation"`
	AcknowledgedLoss uint64    `json:"acknowledged_loss"`
	LastSequence     uint64    `json:"last_sequence"`
	Acknowledged     uint64    `json:"acknowledged"`
	LastAck          time.Time `json:"last_ack,omitempty"`
	LastHeartbeatAck time.Time `json:"last_heartbeat_ack,omitempty"`
	HeartbeatExpires time.Time `json:"heartbeat_expires,omitempty"`
	Error            string    `json:"error,omitempty"`
}
