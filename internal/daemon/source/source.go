// Package source supervises host mechanisms and their bounded observation
// ingress. It provides coverage evidence, never target attribution or actions.
package source

import (
	"context"
	"time"
)

type Mode string

const (
	Poll     Mode = "poll"
	Event    Mode = "event"
	Delivery Mode = "delivery"
)

const (
	EventTime      = "event_time"
	Namespaces     = "namespace_changes"
	Credentials    = "credentials"
	Mounts         = "mounts"
	Processes      = "process_identity"
	Denials        = "denial_attempts"
	Canary         = "canary_attribution"
	Egress         = "egress_attempts"
	RemoteDelivery = "remote_delivery"
)

var objectives = []string{EventTime, Namespaces, Credentials, Mounts, Processes, Denials, Canary, Egress, RemoteDelivery}

type Capability struct {
	Objective        string `json:"objective"`
	Mode             Mode   `json:"mode"`
	NeedsAttribution bool   `json:"needs_attribution"`
}

// Scope is an adapter's measured visibility, rather than a workload's intent.
// Host means all authorized stores. Otherwise Stores must name the stores
// whose mechanisms have actually been tested; an empty scope covers nothing.
type Scope struct {
	Host   bool     `json:"host"`
	Stores []string `json:"stores,omitempty"`
}

type Probe struct {
	Available    bool
	Reason       string
	Scope        Scope
	Capabilities []Capability
}

// Activation requires a successful attach/subscription or safe test event.
// A probe, executable, configuration flag or kernel version cannot supply it.
// Done must signal actual worker exit, even when no observations are emitted.
type Activation struct {
	Evidence string
	Done     <-chan error
}

type Health struct {
	Healthy bool
	Reason  string
	// CheckedAt timestamps a real liveness/health check, not the last event.
	CheckedAt time.Time
	// SensorLoss is cumulative within an attachment session.
	SensorLoss uint64
	// ResyncedAt acknowledges a completed resubscription/full reconciliation
	// after a loss. A healthy heartbeat alone cannot erase a coverage gap.
	ResyncedAt time.Time
}

type Emit func(Observation) bool

// Source methods honor cancellation. Start's context bounds attachment only;
// the adapter owns its worker lifetime and Stop must cancel and join it.
// Emit never blocks. A false return requires the adapter to account for loss
// or perform a verified resynchronization before asserting recovered health.
type Source interface {
	Name() string
	Probe(context.Context) (Probe, error)
	Start(context.Context, Emit) (Activation, error)
	Health(context.Context) (Health, error)
	Stop(context.Context) error
}

// Observation contains raw process/object evidence, deliberately no target ID
// or confidence field. An independent identity resolver must attribute it.
// Payload strings (including a claimed target ID) remain untrusted evidence.
type Observation struct {
	ID          string `json:"id"`
	Source      string `json:"source"`
	SourceRunID string `json:"source_run_id"`
	Session     uint64 `json:"session"`
	Sequence    uint64 `json:"sequence"`
	// A source.loss observation reports the session's cumulative sensor loss
	// immediately; Health repeats the counter as a periodic backstop.
	SensorLoss uint64 `json:"sensor_loss,omitempty"`
	// LossReason is a bounded diagnostic from source.loss, never action proof.
	LossReason       string            `json:"loss_reason,omitempty"`
	SourceEventID    string            `json:"source_event_id,omitempty"`
	Kind             string            `json:"kind"`
	SeenAt           time.Time         `json:"seen_at"`
	SourceTime       time.Time         `json:"source_time,omitempty"`
	PID              int               `json:"pid,omitempty"`
	PIDStartTicks    uint64            `json:"pid_start_ticks,omitempty"`
	ParentPID        int               `json:"parent_pid,omitempty"`
	ParentStartTicks uint64            `json:"parent_start_ticks,omitempty"`
	CgroupID         uint64            `json:"cgroup_id,omitempty"`
	NamespaceIDs     map[string]uint64 `json:"namespace_ids,omitempty"`
	Result           string            `json:"result"` // attempted, denied, succeeded, observed
	RawPath          string            `json:"raw_path,omitempty"`
	ObjectDevice     uint64            `json:"object_device,omitempty"`
	ObjectInode      uint64            `json:"object_inode,omitempty"`
	Payload          map[string]string `json:"payload,omitempty"`
}

// MaxObservationEvidenceBytes bounds summed variable evidence strings; fixed
// fields, normalized supervisor provenance and capped map overhead are separate.
const MaxObservationEvidenceBytes = 16 << 10

type ReprobeStatus struct {
	State       string    `json:"state"` // queued, running, completed, failed
	RequestedAt time.Time `json:"requested_at"`
	StartedAt   time.Time `json:"started_at,omitempty"`
	CompletedAt time.Time `json:"completed_at,omitempty"`
	Error       string    `json:"error,omitempty"`
}

type Status struct {
	Name           string         `json:"name"`
	State          string         `json:"state"` // unprobed, absent, failed, active, degraded, stopped
	Available      bool           `json:"available"`
	Active         bool           `json:"active"`
	Healthy        bool           `json:"healthy"`
	Reason         string         `json:"reason,omitempty"`
	Scope          Scope          `json:"scope"`
	Capabilities   []Capability   `json:"capabilities,omitempty"`
	AttachEvidence string         `json:"attach_evidence,omitempty"`
	Session        uint64         `json:"session"`
	RunID          string         `json:"run_id"`
	LossCount      uint64         `json:"loss_count"`
	QueueDrops     uint64         `json:"queue_drops"`
	SensorLoss     uint64         `json:"sensor_loss"`
	Rejected       uint64         `json:"rejected"`
	LastProbe      time.Time      `json:"last_probe,omitempty"`
	LastCheck      time.Time      `json:"last_check,omitempty"`
	LastEvent      time.Time      `json:"last_event,omitempty"`
	LastLoss       time.Time      `json:"last_loss,omitempty"`
	Reprobe        *ReprobeStatus `json:"reprobe,omitempty"`
}
