// Package evaluate reduces attributed observations and verified snapshot
// reports into findings and incident candidates. It has no action or I/O API.
package evaluate

import (
	"time"

	"github.com/sloth/sady/internal/daemon/identity"
	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/finding"
)

const Window = 30 * time.Second
const SequenceWindow = 5 * time.Second
const MaxTargets = 256
const MaxRecords = 128
const MaxRecordBytes = 128 << 10
const MaxTargetBytes = 1 << 20
const MaxTotalBytes = 8 << 20
const MaxDedup = 65536
const MaxContributors = 4
const HostNamespaceReferenceFreshFor = 15 * time.Second

type Target struct {
	Ref, StoreID      string
	Monitoring        bool
	IdentityReady     bool
	AllowedNamespaces map[string]bool
}

// TaskProof and ObjectProof come from independent host/registry measurements,
// never Observation.Payload. Canary proof comes from the host registry's
// measured mount-view lease, which must precede the kernel event timestamp.
type TaskProof struct {
	PID            int
	StartTicks     uint64
	Namespaces     map[string]uint64
	At, ValidUntil time.Time
}
type ObjectProof struct {
	Device, Inode     uint64
	TargetRef, Source string
	Kind              string // canary, host_kernel, host_device, host_socket
	AbsentFromTarget  bool
	At, ValidUntil    time.Time
}
type NetworkProof struct {
	TargetRef, Source, Table string
	Interface                int
	Namespace                uint64
	At, ValidUntil           time.Time
}
type EventInput struct {
	Target                                     Target
	Observation                                source.Observation
	Attribution                                identity.Attribution
	Source                                     source.Status
	Task                                       *TaskProof
	HostNamespaces                             map[string]uint64
	HostNamespacesAt, HostNamespacesValidUntil time.Time
	Object                                     *ObjectProof
	Network                                    *NetworkProof
}
type SnapshotInput struct {
	Target Target
	Report finding.Report
}
type Evidence struct {
	ID                       string              `json:"id"`
	EventAt                  time.Time           `json:"event_at"`
	Observation              *source.Observation `json:"observation,omitempty"`
	Snapshot                 *finding.Finding    `json:"snapshot,omitempty"`
	Scan                     *finding.Scan       `json:"scan,omitempty"`
	Object                   *ObjectProof        `json:"object_proof,omitempty"`
	Network                  *NetworkProof       `json:"packet_proof,omitempty"`
	Task                     *TaskProof          `json:"task_proof,omitempty"`
	HostNamespaces           map[string]uint64   `json:"host_namespaces,omitempty"`
	HostNamespacesAt         time.Time           `json:"host_namespaces_at,omitempty"`
	HostNamespacesValidUntil time.Time           `json:"host_namespaces_valid_until,omitempty"`
	Source                   *source.Status      `json:"source_health,omitempty"`
}
type Finding struct {
	ID          string          `json:"id"`
	TargetRef   string          `json:"target_ref,omitempty"`
	Confidence  string          `json:"confidence"`
	Finding     finding.Finding `json:"finding"`
	EvidenceIDs []string        `json:"evidence_ids"`
	Evidence    []Evidence      `json:"evidence,omitempty"`
}
type Candidate struct {
	ID          string     `json:"id"`
	TargetRef   string     `json:"target_ref"`
	RuleID      string     `json:"rule_id"`
	FindingID   string     `json:"finding_id"`
	EvidenceIDs []string   `json:"evidence_ids"`
	Evidence    []Evidence `json:"evidence"`
	At          time.Time  `json:"at"`
}
type Result struct {
	Findings   []Finding
	Candidates []Candidate
}
type Status struct {
	LastEvaluation time.Time `json:"last_evaluation,omitempty"`
	Findings       uint64    `json:"findings"`
	Gaps           uint64    `json:"gaps"`
	Duplicates     uint64    `json:"duplicates"`
	Retained       int       `json:"retained"`
	Dropped        uint64    `json:"dropped"`
	Recent         []Finding `json:"recent,omitempty"` // summaries only
	ActiveGaps     []Gap     `json:"active_gaps,omitempty"`
}

type Gap struct {
	RuleID       string    `json:"rule_id"`
	Detail       string    `json:"detail"`
	Since        time.Time `json:"since"`
	LastObserved time.Time `json:"last_observed"`
}
