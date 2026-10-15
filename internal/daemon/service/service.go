// Package service implements the initial control plane. Sensor and binding
// implementations plug into this boundary in later delivery slices.
package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/sloth/sady/internal/daemon/action"
	"github.com/sloth/sady/internal/daemon/collector"
	"github.com/sloth/sady/internal/daemon/config"
	ruleeval "github.com/sloth/sady/internal/daemon/evaluate"
	"github.com/sloth/sady/internal/daemon/identity"
	"github.com/sloth/sady/internal/daemon/protocol"
	"github.com/sloth/sady/internal/daemon/sensor/canary"
	"github.com/sloth/sady/internal/daemon/sensor/network"
	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/daemon/store"
	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/engine/podman"
	"github.com/sloth/sady/internal/harden"
	"github.com/sloth/sady/internal/hostproc"
	"github.com/sloth/sady/internal/spec"
	"github.com/sloth/sady/internal/verify"
)

const RendererVersion = "sady/harden-v1"
const maxPrepared = 4096
const defaultPrepareTTL = 5 * time.Minute
const reconcileInterval = 5 * time.Second
const storeCallTimeout = 10 * time.Second
const (
	LabelLaunchID     = "sady.launch_id"
	LabelPolicyDigest = "sady.policy_digest"
	LabelArgsDigest   = "sady.argv_digest"
	LabelRenderer     = "sady.renderer"
)

type Invocation struct {
	Binary                 string   `json:"binary"`
	GlobalArgs             []string `json:"global_args,omitempty"`
	ExtraArgs              []string `json:"extra_args,omitempty"`
	DisableSeccomp         bool     `json:"disable_seccomp,omitempty"`
	SeccompProfileOverride string   `json:"seccomp_profile_override,omitempty"`
}

type PrepareRequest struct {
	Spec            spec.Spec  `json:"spec"`
	RenderedArgs    []string   `json:"rendered_args"`
	RendererVersion string     `json:"renderer_version"`
	Invocation      Invocation `json:"invocation"`
}

type BindRequest struct {
	LaunchID    string `json:"launch_id"`
	ContainerID string `json:"container_id"`
}

type TargetRequest struct {
	TargetKey string `json:"target_key"`
}

type Requirement struct {
	Name      string `json:"name"`
	Met       bool   `json:"met"`
	Mechanism string `json:"mechanism,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

type PrepareResult struct {
	LaunchID              string                  `json:"launch_id,omitempty"`
	StoreID               string                  `json:"store_id,omitempty"`
	ExpiresAt             time.Time               `json:"expires_at,omitempty"`
	PolicyDigest          string                  `json:"policy_digest,omitempty"`
	ArgsDigest            string                  `json:"args_digest,omitempty"`
	Disposition           string                  `json:"disposition"` // refused, local_only, prepared
	EffectiveRequirements spec.DaemonRequirements `json:"effective_requirements"`
	Requirements          []Requirement           `json:"requirements"`
	Missing               []string                `json:"missing"`
}

func LaunchLabels(p PrepareResult) map[string]string {
	return map[string]string{LabelLaunchID: p.LaunchID, LabelPolicyDigest: p.PolicyDigest, LabelArgsDigest: p.ArgsDigest, LabelRenderer: RendererVersion}
}

type TargetKey struct {
	BootID      string    `json:"boot_id"`
	StoreID     string    `json:"store_id"`
	ContainerID string    `json:"container_id"`
	LaunchID    string    `json:"launch_id"`
	StartedAt   time.Time `json:"started_at"`
}

type BoundTarget struct {
	Key            TargetKey     `json:"key"`
	TargetRef      string        `json:"target_ref,omitempty"`
	PolicyDigest   string        `json:"policy_digest"`
	ArgsDigest     string        `json:"args_digest"`
	CommandDigest  string        `json:"command_digest"`
	Renderer       string        `json:"renderer"`
	Name           string        `json:"name"`
	InitPID        int           `json:"init_pid"`
	CgroupPath     string        `json:"cgroup_path"`
	BoundAt        time.Time     `json:"bound_at"`
	StartToBindGap time.Duration `json:"start_to_bind_gap"`
	Phase          string        `json:"phase"`
	Reason         string        `json:"reason,omitempty"`
	FinalizedAt    time.Time     `json:"finalized_at,omitempty"`
}

type TargetStatus struct {
	BoundTarget
	Untrusted   bool                  `json:"untrusted"`
	Coverage    []source.Coverage     `json:"coverage"`
	Snapshot    *PollStatus           `json:"snapshot,omitempty"`
	Attribution identity.TargetHealth `json:"attribution"`
	Evaluation  ruleeval.Status       `json:"evaluation"`
	Canary      *canary.View          `json:"canary,omitempty"`
	Network     *network.View         `json:"network,omitempty"`
}

type Status struct {
	Attribution     identity.Health  `json:"attribution"`
	HostAlerts      []identity.Alert `json:"host_alerts,omitempty"`
	StoreID         string           `json:"store_id,omitempty"`
	Stores          []StoreStatus    `json:"stores"`
	Binding         string           `json:"binding"`
	Coverage        []Requirement    `json:"coverage"`
	Targets         []TargetStatus   `json:"targets,omitempty"`
	Unbound         []BindingFailure `json:"unbound,omitempty"`
	Incidents       []Incident       `json:"incidents,omitempty"`
	RecoveryWarning string           `json:"recovery_warning,omitempty"`
	Journal         JournalHealth    `json:"journal"`
	Sources         []source.Status  `json:"sources"`
	Collector       collector.Status `json:"collector"`
}

type BindingFailure struct {
	StoreID     string    `json:"store_id"`
	LaunchID    string    `json:"launch_id"`
	ContainerID string    `json:"container_id"`
	Code        string    `json:"code"`
	Reason      string    `json:"reason"`
	At          time.Time `json:"at"`
}

type prepared struct {
	owner        uint32
	store        string
	expires      time.Time
	preparedAt   time.Time
	spec         spec.Spec
	args         []string
	policyDigest string
	argsDigest   string
	bindReady    bool
}

type Service struct {
	Config             config.Config
	mu                 sync.Mutex
	prepared           map[string]prepared
	bindingAttempts    map[string]bindingAttempt
	targets            map[string]BoundTarget
	failures           []BindingFailure
	inventories        map[string]engine.Inventory
	reconcileLocks     map[string]chan struct{}
	pendingRemovals    map[string]map[string]struct{}
	lastEventReconcile map[string]time.Time
	journal            *store.Journal
	incidents          map[string]Incident
	recoveryWarning    string
	recoveryAt         time.Time
	bootID             string
	storeTimeout       time.Duration
	prepareTTL         time.Duration
	compactAtBytes     int64
	sources            *source.Supervisor
	canaries           *canary.Adapter
	networks           *network.Adapter
	policies           map[string]*spec.Spec
	polls              map[string]*pollSlot
	verifier           *verify.Verifier
	pollRunning        bool
	identities         *identity.Tracker
	lastIdentityCensus time.Time
	identityScans      chan identityScan
	rules              *ruleeval.Reducer
	hostNamespaces     map[string]uint64
	hostReferenceAt    time.Time
	hostReferenceUntil time.Time
	readHostNamespaces func(int) (map[string]string, error)
	candidateLatches   map[string]string
	incidentTargets    map[string]map[string]struct{}
	actionLatches      map[string]int
	pendingActions     map[string]map[string]struct{}
	pendingActionCount int
	outbox             *collector.Outbox
	sender             *collector.Sender
	actionGates        map[string]chan struct{}
	actionWake         map[string]chan struct{}
	actionReader       action.Reader
}

func New(c config.Config) *Service {
	inventories := make(map[string]engine.Inventory, len(c.Stores))
	for _, store := range c.Stores {
		inventories[store.ID] = podman.New(podman.Options{RemoteSocket: store.Socket})
	}
	return NewWithInventories(c, inventories)
}

// NewWithInventories is used by tests and by services with a custom store adapter.
func NewWithInventories(c config.Config, inventories map[string]engine.Inventory) *Service {
	return newWithInventories(c, inventories, storeCallTimeout)
}

func newWithInventories(c config.Config, inventories map[string]engine.Inventory, timeout time.Duration) *Service {
	bootID, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	locks := make(map[string]chan struct{}, len(c.Stores))
	for _, store := range c.Stores {
		locks[store.ID] = make(chan struct{}, 1)
	}
	s := &Service{Config: c, prepared: make(map[string]prepared), bindingAttempts: make(map[string]bindingAttempt), targets: make(map[string]BoundTarget), incidents: make(map[string]Incident), inventories: inventories, reconcileLocks: locks, pendingRemovals: make(map[string]map[string]struct{}), lastEventReconcile: make(map[string]time.Time), bootID: string(bytes.TrimSpace(bootID)), storeTimeout: timeout, prepareTTL: defaultPrepareTTL, compactAtBytes: compactGrowthBytes, policies: make(map[string]*spec.Spec), polls: make(map[string]*pollSlot), verifier: verify.New()}
	s.sources, s.canaries, s.networks = newSources(c)
	s.identities = identity.New(s.bootID, nil, nil)
	s.identityScans = make(chan identityScan, 1)
	s.rules = ruleeval.New(nil)
	s.candidateLatches = map[string]string{}
	s.incidentTargets = map[string]map[string]struct{}{}
	s.actionLatches = map[string]int{}
	s.pendingActions = map[string]map[string]struct{}{}
	s.actionGates = map[string]chan struct{}{}
	s.actionWake = map[string]chan struct{}{}
	for _, store := range c.Stores {
		s.actionGates[store.ID] = make(chan struct{}, 1)
		s.actionWake[store.ID] = make(chan struct{}, 1)
	}
	s.actionReader = hostproc.Reader{}
	s.readHostNamespaces = (hostproc.Reader{}).Namespaces
	s.refreshHostNamespaceReference(time.Now())
	if c.Collector.URL != "" {
		if err := s.sources.Register(&collectorSource{s: s}); err != nil {
			panic(err)
		}
	}
	if err := s.sources.Register(&pollSource{service: s}); err != nil {
		panic(err)
	}
	return s
}

func (s *Service) Handle(ctx context.Context, peer protocol.Peer, req protocol.Request) protocol.Response {
	if !s.Config.Allows(peer.UID) && peer.UID != 0 {
		return protocol.Failure("unauthorized", "peer UID is not allowed")
	}
	switch req.Method {
	case "prepare", "bind":
		store, err := s.resolveStore(peer, req.StoreID)
		if err != nil {
			return protocol.Failure("unauthorized", err.Error())
		}
		req.StoreID = store.ID
		if req.Method == "prepare" {
			return s.prepare(ctx, peer, req)
		}
		return s.bind(ctx, peer, req)
	case "status":
		if req.StoreID == "" && peer.UID != 0 {
			store, err := s.resolveStore(peer, "")
			if err != nil {
				return protocol.Failure("unauthorized", err.Error())
			}
			req.StoreID = store.ID
		}
		if req.StoreID != "" {
			if err := s.authorizeStatus(peer, req.StoreID); err != nil {
				return protocol.Failure("unauthorized", err.Error())
			}
		}
		if len(req.Payload) != 0 {
			return protocol.Failure("malformed_request", "status takes no payload")
		}
		return protocol.Response{Version: protocol.Version, Data: s.status(req.StoreID, peer.UID)}
	case "reprobe", "reset", "unfreeze":
		if peer.UID != 0 {
			return protocol.Failure("unauthorized", "operator method requires root")
		}
		if req.Method == "reprobe" {
			if len(req.Payload) != 0 {
				return protocol.Failure("malformed_request", "reprobe takes no payload")
			}
			// Lifecycle work may outlast the reply. Leave a full second of the
			// normal socket budget for status encoding and response delivery.
			wait, cancel := context.WithTimeout(ctx, protocol.Deadline-time.Second)
			defer cancel()
			if err := s.sources.Reprobe(wait); err != nil {
				if errors.Is(err, source.ErrReprobePending) {
					return protocol.Response{Version: protocol.Version, Error: &protocol.Error{Code: "source_reprobe_pending", Message: err.Error()}, Data: s.status("", peer.UID)}
				}
				return protocol.Response{Version: protocol.Version, Error: &protocol.Error{Code: "source_reprobe_failed", Message: err.Error()}, Data: s.status("", peer.UID)}
			}
			return protocol.Response{Version: protocol.Version, Data: s.status("", peer.UID)}
		}
		var target TargetRequest
		if err := protocol.DecodeStrict(req.Payload, &target); err != nil || target.TargetKey == "" {
			return protocol.Failure("malformed_request", "target_key is required")
		}
		if req.Method == "reset" {
			// Serialize reset with the action worker so a queued reset cannot
			// rearm a target while an earlier intent is still taking effect.
			s.mu.Lock()
			var storeID string
			for _, t := range s.targets {
				if t.Key.String() == target.TargetKey {
					storeID = t.Key.StoreID
					break
				}
			}
			if storeID == "" {
				for _, i := range s.incidents {
					if i.Target.String() == target.TargetKey {
						storeID = i.Target.StoreID
						break
					}
				}
			}
			s.mu.Unlock()
			if storeID == "" {
				return protocol.Failure("target_unknown", "target has no recorded binding or incidents")
			}
			wait, cancel := context.WithTimeout(ctx, action.Timeout)
			defer cancel()
			release, err := s.actionGate(wait, storeID)
			if err != nil {
				return protocol.Failure("action_pending", err.Error())
			}
			defer release()
			count, known, err := s.resetIncidents(target.TargetKey)
			if err != nil {
				return protocol.Failure("storage_unavailable", err.Error())
			}
			if known {
				message := "incidents reset"
				if count == 0 {
					message = "no incidents to reset"
				}
				return protocol.Response{Version: protocol.Version, Data: map[string]any{"reset_incidents": count, "message": message}}
			}
			return protocol.Failure("target_unknown", "target has no recorded binding or incidents")
		}
		return s.operatorUnfreeze(ctx, target.TargetKey)
	default:
		return protocol.Failure("unknown_method", fmt.Sprintf("unknown method %q", req.Method))
	}
}

func (s *Service) resolveStore(peer protocol.Peer, id string) (config.Store, error) {
	if id == "" {
		var match config.Store
		for _, store := range s.Config.Stores {
			if store.OwnerUID != peer.UID {
				continue
			}
			if match.ID != "" {
				return config.Store{}, fmt.Errorf("multiple stores belong to peer UID %d; specify store_id", peer.UID)
			}
			match = store
		}
		if match.ID == "" {
			return config.Store{}, fmt.Errorf("no Podman store belongs to peer UID %d", peer.UID)
		}
		return match, nil
	}
	store, ok := s.Config.Store(id)
	if !ok {
		return config.Store{}, fmt.Errorf("unknown Podman store %q", id)
	}
	if store.OwnerUID != peer.UID {
		return config.Store{}, fmt.Errorf("peer UID %d does not own Podman store %q", peer.UID, id)
	}
	return store, nil
}

func (s *Service) authorizeStatus(peer protocol.Peer, id string) error {
	store, ok := s.Config.Store(id)
	if !ok {
		return fmt.Errorf("unknown Podman store %q", id)
	}
	if peer.UID != 0 && store.OwnerUID != peer.UID {
		return fmt.Errorf("peer UID %d does not own Podman store %q", peer.UID, id)
	}
	return nil
}

func (s *Service) prepare(ctx context.Context, peer protocol.Peer, req protocol.Request) protocol.Response {
	var body PrepareRequest
	if err := protocol.DecodeStrict(req.Payload, &body); err != nil {
		return protocol.Failure("malformed_request", err.Error())
	}
	if body.RendererVersion != RendererVersion {
		return protocol.Failure("renderer_mismatch", "unsupported argument renderer version")
	}
	if body.Invocation.Binary != "podman" || len(body.Invocation.GlobalArgs) != 0 || len(body.Invocation.ExtraArgs) != 0 || body.Invocation.DisableSeccomp || body.Invocation.SeccompProfileOverride != "" {
		return protocol.Failure("unsupported_invocation", "managed launches require unmodified podman invocation options")
	}
	completed, err := body.Spec.ApplyDefaults()
	if err != nil {
		return protocol.Failure("invalid_spec", err.Error())
	}
	expected, err := harden.Args(completed, harden.Options{Binary: "podman"})
	if err != nil {
		return protocol.Failure("invalid_spec", err.Error())
	}
	if !slices.Equal(expected, body.RenderedArgs) {
		return protocol.Failure("render_mismatch", "rendered arguments do not match the submitted spec")
	}
	inventory := s.inventories[req.StoreID]
	bindingReady := false
	bindingReason := "configured Podman store is unavailable"
	if inventory != nil {
		states, err := s.listManaged(ctx, req.StoreID)
		if err == nil {
			bindingReady = true
			bindingReason = ""
			for _, st := range states {
				if st.Name == completed.Name && st.Running {
					return protocol.Failure("name_in_use", "a running managed container already uses this name; explicit finalization is required")
				}
			}
		} else {
			bindingReason = "configured Podman store inspection failed: " + err.Error()
		}
	}
	requirements := s.Config.EffectiveRequirements(completed.Daemon)
	checks, missing := s.evaluate(requirements, bindingReady, bindingReason, source.Target{StoreID: req.StoreID})
	result := PrepareResult{StoreID: req.StoreID, EffectiveRequirements: requirements, Requirements: checks, Missing: missing, Disposition: "local_only"}
	if config.Strict(requirements) && len(missing) != 0 {
		result.Disposition = "refused"
		return protocol.Response{Version: protocol.Version, Error: &protocol.Error{Code: "coverage_unavailable", Message: "strict launch requirements are unmet"}, Data: result}
	}
	if bindingReady {
		result.Disposition = "prepared"
	}
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return protocol.Failure("internal_error", "cannot allocate launch ID")
	}
	raw, err := json.Marshal(struct {
		Spec spec.Spec
		Args []string
	}{completed, expected})
	if err != nil {
		return protocol.Failure("internal_error", "cannot digest launch policy")
	}
	digest := sha256.Sum256(raw)
	argsRaw, _ := json.Marshal(expected)
	argsDigest := sha256.Sum256(argsRaw)
	result.LaunchID = hex.EncodeToString(idBytes)
	result.PolicyDigest = hex.EncodeToString(digest[:])
	result.ArgsDigest = hex.EncodeToString(argsDigest[:])
	result.ExpiresAt = time.Now().Add(s.prepareTTL)
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, p := range s.prepared {
		if time.Now().After(p.expires) {
			delete(s.prepared, id)
		}
	}
	if len(s.prepared) >= maxPrepared {
		return protocol.Failure("capacity_exceeded", "too many pending launches")
	}
	entry := prepared{owner: peer.UID, store: req.StoreID, expires: result.ExpiresAt, preparedAt: time.Now(), spec: completed, args: expected, policyDigest: result.PolicyDigest, argsDigest: result.ArgsDigest, bindReady: bindingReady}
	if err := s.persist("prepare", preparedRecord{ID: result.LaunchID, Owner: entry.owner, Store: entry.store, Expires: entry.expires, PreparedAt: entry.preparedAt, Spec: entry.spec, Args: entry.args, PolicyDigest: entry.policyDigest, ArgsDigest: entry.argsDigest, BindReady: entry.bindReady}); err != nil {
		return protocol.Failure("storage_unavailable", err.Error())
	}
	s.prepared[result.LaunchID] = entry
	launchID := result.LaunchID
	time.AfterFunc(time.Until(result.ExpiresAt), func() { s.mu.Lock(); delete(s.prepared, launchID); s.mu.Unlock() })
	return protocol.Response{Version: protocol.Version, Data: result}
}

func (s *Service) bind(ctx context.Context, peer protocol.Peer, req protocol.Request) protocol.Response {
	var body BindRequest
	if err := protocol.DecodeStrict(req.Payload, &body); err != nil {
		return protocol.Failure("malformed_request", err.Error())
	}
	if body.LaunchID == "" || body.ContainerID == "" {
		return protocol.Failure("malformed_request", "launch_id and container_id are required")
	}
	if !hexID(body.LaunchID, 32) || !hexID(body.ContainerID, 64) {
		return protocol.Failure("invalid_identity", "launch_id must be 32 hex digits and container_id must be the full 64-digit Podman ID")
	}
	s.mu.Lock()
	p, ok := s.prepared[body.LaunchID]
	valid := ok && p.owner == peer.UID && p.store == req.StoreID && time.Now().Before(p.expires)
	if valid {
		attempt := bindingAttempt{StoreID: req.StoreID, LaunchID: body.LaunchID, ContainerID: body.ContainerID, At: time.Now()}
		if err := s.persist("attempt", attempt); err != nil {
			s.mu.Unlock()
			return protocol.Failure("storage_unavailable", err.Error())
		}
		delete(s.prepared, body.LaunchID)
		s.bindingAttempts[body.LaunchID] = attempt
	}
	s.mu.Unlock()
	if !valid {
		return protocol.Failure("unknown_launch", "launch is absent, expired, or belongs to another peer/store")
	}
	inventory := s.inventories[req.StoreID]
	if inventory == nil || !p.bindReady {
		return s.rejectBind(req.StoreID, body, "binding_unavailable", "configured Podman store is unavailable")
	}
	st, err := s.inspectID(ctx, req.StoreID, body.ContainerID)
	if err != nil {
		return s.rejectBind(req.StoreID, body, "inspect_failed", fmt.Sprintf("cannot inspect exact container ID in configured store: %v", err))
	}
	if st.ID != body.ContainerID || !podman.FullID(st.ID) {
		return s.rejectBind(req.StoreID, body, "identity_mismatch", "Podman did not return the requested full container ID")
	}
	if st.Name != p.spec.Name {
		return s.rejectBind(req.StoreID, body, "name_reused", "inspected container name differs from prepared name")
	}
	if st.Created.IsZero() || st.Created.Before(p.preparedAt) {
		return s.rejectBind(req.StoreID, body, "name_reused", "container predates this prepare request")
	}
	if !st.Running || st.PID <= 0 || st.StartedAt.IsZero() || st.CgroupPath == "" {
		return s.rejectBind(req.StoreID, body, "identity_incomplete", "running state, init PID, start time or cgroup is unavailable")
	}
	labels := LaunchLabels(PrepareResult{LaunchID: body.LaunchID, PolicyDigest: p.policyDigest, ArgsDigest: p.argsDigest})
	if st.Labels["sady.managed"] != "true" {
		return s.rejectBind(req.StoreID, body, "label_mismatch", "managed label is missing")
	}
	for key, value := range labels {
		if st.Labels[key] != value {
			return s.rejectBind(req.StoreID, body, "label_mismatch", fmt.Sprintf("launch label %s differs from prepared value", key))
		}
	}
	if !podman.CreateCommandMatches(st.CreateCommand, p.args, labels) {
		return s.rejectBind(req.StoreID, body, "argv_mismatch", "Podman recorded launch arguments differ from prepared arguments")
	}
	if s.bootID == "" {
		return s.rejectBind(req.StoreID, body, "identity_incomplete", "host boot ID is unavailable")
	}
	now := time.Now()
	gap := now.Sub(st.StartedAt)
	if gap < 0 {
		return s.rejectBind(req.StoreID, body, "identity_incomplete", "container start time is in the future")
	}
	requirements := s.Config.EffectiveRequirements(p.spec.Daemon)
	_, missing := s.evaluate(requirements, true, "", source.Target{StoreID: req.StoreID})
	if config.Strict(requirements) && len(missing) > 0 {
		return s.rejectBind(req.StoreID, body, "coverage_unavailable", "strict coverage requirements became unmet before binding")
	}
	target := BoundTarget{Key: TargetKey{BootID: s.bootID, StoreID: req.StoreID, ContainerID: st.ID, LaunchID: body.LaunchID, StartedAt: st.StartedAt}, Name: st.Name, InitPID: st.PID, CgroupPath: st.CgroupPath, BoundAt: now, StartToBindGap: gap, Phase: "monitoring"}
	target.TargetRef = target.Key.String()
	target.PolicyDigest, target.ArgsDigest, target.Renderer = p.policyDigest, p.argsDigest, RendererVersion
	target.CommandDigest = commandDigest(st.CreateCommand)
	s.mu.Lock()
	if err := s.persist("target", targetRecord{BoundTarget: target, Policy: &p.spec}); err != nil {
		s.mu.Unlock()
		return protocol.Failure("storage_unavailable", err.Error())
	}
	s.targets[req.StoreID+":"+st.ID] = target
	s.policies[req.StoreID+":"+st.ID] = &p.spec
	delete(s.bindingAttempts, body.LaunchID)
	s.mu.Unlock()
	return protocol.Response{Version: protocol.Version, Data: target}
}

func (s *Service) rejectBind(storeID string, req BindRequest, code, reason string) protocol.Response {
	s.mu.Lock()
	failure := BindingFailure{StoreID: storeID, LaunchID: req.LaunchID, ContainerID: req.ContainerID, Code: code, Reason: reason, At: time.Now()}
	if err := s.persist("failure", failure); err != nil {
		s.mu.Unlock()
		return protocol.Failure("storage_unavailable", err.Error())
	}
	s.failures = append(s.failures, failure)
	delete(s.bindingAttempts, req.LaunchID)
	if len(s.failures) > 1024 {
		s.failures = append([]BindingFailure(nil), s.failures[len(s.failures)-1024:]...)
	}
	s.mu.Unlock()
	return protocol.Failure(code, reason)
}

func hexID(id string, size int) bool {
	if len(id) != size {
		return false
	}
	for _, c := range id {
		if c < '0' || c > '9' {
			if c < 'a' || c > 'f' {
				return false
			}
		}
	}
	return true
}

func (s *Service) coverage(storeID string, statuses []source.Status) []Requirement {
	rows := source.CoverageFor(statuses, source.Target{StoreID: storeID, AttributionReady: s.identities.StoreReady(storeID)})
	s.applyCanaryCoverage(rows, "")
	checks, _ := evaluateCoverage(spec.DaemonRequirements{Required: true, EventTime: true, CanaryAttribution: true, RemoteDelivery: true, ContinuousEvents: true}, false, "binding is evaluated per configured store", rows)
	return checks
}

func (s *Service) status(storeID string, uid uint32) Status {
	statuses := s.sourceStatuses()
	result := Status{StoreID: storeID, Stores: s.storeStatuses(storeID, uid), Binding: "no active bound target", Coverage: s.coverage(storeID, statuses), RecoveryWarning: s.recoveryWarning, Journal: s.journalHealth(), Sources: statuses}
	result.Attribution = s.identities.Status()
	if s.outbox != nil {
		result.Collector = s.outbox.Status()
	}
	if uid == 0 {
		result.HostAlerts = s.identities.Alerts()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, target := range s.targets {
		if storeID != "" && target.Key.StoreID != storeID {
			continue
		}
		store, ok := s.Config.Store(target.Key.StoreID)
		if !ok || (uid != 0 && store.OwnerUID != uid) {
			continue
		}
		target.TargetRef = target.Key.String()
		attribution := s.identities.TargetStatus(target.TargetRef)
		coverage := source.CoverageFor(statuses, source.Target{Ref: target.TargetRef, StoreID: target.Key.StoreID, AttributionReady: attribution.Ready && target.Phase == "monitoring"})
		snapshot := s.pollStatusLocked(target, time.Now())
		applyPollCoverage(coverage, snapshot, target.Phase == "monitoring" && s.pollRunning)
		s.applyCanaryCoverage(coverage, target.TargetRef)
		s.applyNetworkCoverage(coverage, target.TargetRef, target.Phase == "monitoring")
		var networkView *network.View
		if s.networks != nil {
			v := s.networks.View(target.TargetRef)
			if target.Phase != "monitoring" {
				v.Attribution, v.Enforced, v.Conntrack = false, false, false
				v.Reason = "target is no longer verified and monitoring"
			}
			networkView = &v
		}
		var canaryView *canary.View
		if s.canaries != nil {
			v := s.canaries.View(target.TargetRef)
			if target.Phase != "monitoring" {
				v.Ready = false
				v.Reason = "target is no longer verified and monitoring"
			}
			canaryView = &v
		}
		result.Targets = append(result.Targets, TargetStatus{BoundTarget: target, Untrusted: s.hasActionLocked(target.Key), Coverage: coverage, Snapshot: snapshot, Attribution: attribution, Evaluation: s.rules.Status(target.Key.String()), Canary: canaryView, Network: networkView})
		if target.Phase == "monitoring" {
			result.Binding = "active"
			result.Coverage[0].Met = true
			result.Coverage[0].Reason = ""
		}
	}
	for _, failure := range s.failures {
		if storeID != "" && failure.StoreID != storeID {
			continue
		}
		store, ok := s.Config.Store(failure.StoreID)
		if !ok || (uid != 0 && store.OwnerUID != uid) {
			continue
		}
		result.Unbound = append(result.Unbound, failure)
	}
	for _, incident := range s.incidents {
		if storeID != "" && incident.Target.StoreID != storeID {
			continue
		}
		store, ok := s.Config.Store(incident.Target.StoreID)
		if !ok || (uid != 0 && store.OwnerUID != uid) {
			continue
		}
		incident.Candidate = nil // raw candidate evidence stays in the journal
		if incident.Outcome != nil {
			outcome := *incident.Outcome
			incident.Outcome = &outcome
		}
		incident.EvidenceIDs = append([]string(nil), incident.EvidenceIDs...)
		result.Incidents = append(result.Incidents, incident)
	}
	sort.Slice(result.Targets, func(i, j int) bool { return result.Targets[i].Key.ContainerID < result.Targets[j].Key.ContainerID })
	sort.Slice(result.Incidents, func(i, j int) bool { return result.Incidents[i].ID < result.Incidents[j].ID })
	return result
}

// ReconcileStore checks every bound full ID independently of the launch client.
func (s *Service) ReconcileStore(ctx context.Context, storeID string) error {
	inventory := s.inventories[storeID]
	lock := s.reconcileLocks[storeID]
	if inventory == nil || lock == nil {
		return fmt.Errorf("store %s has no inventory", storeID)
	}
	ctx, cancel := context.WithTimeout(ctx, s.storeTimeout)
	defer cancel()
	select {
	case lock <- struct{}{}:
		defer func() { <-lock }()
	case <-ctx.Done():
		return s.storeUnavailable(storeID, ctx.Err())
	}
	states, err := s.listManaged(ctx, storeID)
	if err != nil {
		return err
	}
	byID := make(map[string]engine.State, len(states))
	byName := make(map[string]string, len(states))
	for _, st := range states {
		byID[st.ID] = st
		byName[st.Name] = st.ID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	removals := s.pendingRemovals[storeID]
	delete(s.pendingRemovals, storeID)
	for key, target := range s.targets {
		if target.Key.StoreID != storeID {
			continue
		}
		st, found := byID[target.Key.ContainerID]
		prior := target
		switch {
		case target.Phase == "finalized" && !found:
			// A Podman remove event confirmed that this exact ID was removed.
		case target.Phase == "finalized" && found:
			target.Phase, target.Reason = "uncertain", "remove event disagrees with current Podman inspection"
		case !found && byName[target.Name] != "":
			target.Phase, target.Reason = "uncertain", "name reused by a different container ID"
		case !found && hasRemoval(removals, target.Key.ContainerID):
			target.Phase, target.Reason = "finalized", "Podman reported removal of exact bound ID"
			target.FinalizedAt = time.Now()
		case !found:
			target.Phase, target.Reason = "uncertain", "bound container ID is absent from managed store list"
		case target.Key.BootID != s.bootID:
			target.Phase, target.Reason = "uncertain", "bound target belongs to a different host boot"
		case !boundStateMatches(target, st):
			target.Phase, target.Reason = "uncertain", "bound identity changed during reconciliation"
		case !st.Running:
			target.Phase, target.Reason = "stopped", ""
		default:
			target.Phase, target.Reason = "monitoring", ""
		}
		if target != prior {
			if err := s.persist("target", target); err != nil {
				return err
			}
			s.targets[key] = target
		}
	}
	return s.pruneFinalizedLocked(time.Now())
}

func boundStateMatches(target BoundTarget, st engine.State) bool {
	if !st.StartedAt.Equal(target.Key.StartedAt) ||
		st.Labels["sady.managed"] != "true" ||
		st.Labels[LabelLaunchID] != target.Key.LaunchID ||
		st.Labels[LabelPolicyDigest] != target.PolicyDigest ||
		st.Labels[LabelArgsDigest] != target.ArgsDigest ||
		st.Labels[LabelRenderer] != target.Renderer ||
		commandDigest(st.CreateCommand) != target.CommandDigest {
		return false
	}
	return !st.Running || (st.PID == target.InitPID && st.CgroupPath == target.CgroupPath)
}

func hasRemoval(removals map[string]struct{}, id string) bool {
	_, ok := removals[id]
	return ok
}

func (s *Service) observeEvent(ctx context.Context, storeID string, event engine.Event) error {
	if event.Action != "remove" {
		return nil
	}
	s.mu.Lock()
	key := storeID + ":" + event.ContainerID
	target, ok := s.targets[key]
	if !ok || target.Phase == "finalized" {
		s.mu.Unlock()
		return nil
	}
	if s.pendingRemovals[storeID] == nil {
		s.pendingRemovals[storeID] = make(map[string]struct{})
	}
	s.pendingRemovals[storeID][event.ContainerID] = struct{}{}
	// Only exact bound-ID removals may schedule a scan. A burst can cause at
	// most one event-driven full store scan per interval; the ticker drains
	// any removals left pending by the throttle.
	now := time.Now()
	reconcile := now.Sub(s.lastEventReconcile[storeID]) >= reconcileInterval
	if reconcile {
		s.lastEventReconcile[storeID] = now
	}
	s.mu.Unlock()
	if reconcile {
		return s.ReconcileStore(ctx, storeID)
	}
	return nil
}

// Run keeps bound targets under independent reconciliation after client exit.
func (s *Service) Run(ctx context.Context) {
	var workers sync.WaitGroup
	workers.Add(1)
	go func() { defer workers.Done(); s.reportHealth(ctx) }()
	workers.Add(1)
	go func() { defer workers.Done(); s.consumeObservations(ctx) }()
	workers.Add(1)
	go func() { defer workers.Done(); s.reconcileIdentities(ctx) }()
	workers.Add(1)
	go func() {
		defer workers.Done()
		if err := s.sources.Run(ctx); err != nil {
			slog.Error("source supervisor stopped", "error", err)
		}
	}()
	for _, store := range s.Config.Stores {
		storeID := store.ID
		workers.Add(1)
		go func() { defer workers.Done(); s.runActions(ctx, storeID) }()
		workers.Add(1)
		go func() {
			defer workers.Done()
			for ctx.Err() == nil {
				inventory := s.inventories[storeID]
				if inventory == nil {
					return
				}
				err := s.storeEvents(ctx, storeID)
				if ctx.Err() != nil {
					return
				}
				if err != nil && !errors.Is(err, context.DeadlineExceeded) {
					slog.Warn("Podman events unavailable", "store", storeID, "error", err)
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
				}
			}
		}()
		// Each store has its own worker, so a stalled endpoint cannot delay
		// periodic reconciliation of another user's store.
		workers.Add(1)
		go func() {
			defer workers.Done()
			ticker := time.NewTicker(reconcileInterval)
			defer ticker.Stop()
			for ctx.Err() == nil {
				if err := s.ReconcileStore(ctx, storeID); err != nil && ctx.Err() == nil {
					slog.Warn("Podman reconciliation unavailable", "store", storeID, "error", err)
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
	}
	ticker := time.NewTicker(reconcileInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			workers.Wait()
			return
		case <-ticker.C:
			s.refreshRuleCoverage(ctx)
			if err := s.CompactIfNeeded(); err != nil {
				slog.Error("daemon journal compaction failed", "error", err)
			}
		}
	}
}

func evaluate(r spec.DaemonRequirements, bindingReady bool, bindingReason string) ([]Requirement, []string) {
	checks := []Requirement{
		{Name: "daemon_binding", Met: bindingReady, Mechanism: "configured Podman store inspection", Reason: bindingReason},
		{Name: "event_time", Met: false, Reason: "no host event source is active"},
		{Name: "canary_attribution", Met: false, Reason: "no attributable canary source is active"},
		{Name: "remote_delivery", Met: false, Reason: "no acknowledged collector is active"},
		{Name: "continuous_events", Met: false, Reason: "no pre-execution hook or continuous event source is active"},
	}
	var missing []string
	if r.Required && !bindingReady {
		missing = append(missing, "daemon_binding")
	}
	if r.EventTime {
		missing = append(missing, "event_time")
	}
	if r.CanaryAttribution {
		missing = append(missing, "canary_attribution")
	}
	if r.RemoteDelivery {
		missing = append(missing, "remote_delivery")
	}
	if r.ContinuousEvents {
		missing = append(missing, "continuous_events")
	}
	return checks, missing
}
