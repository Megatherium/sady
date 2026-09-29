// Package service implements the initial control plane. Sensor and binding
// implementations plug into this boundary in later delivery slices.
package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/sloth/sady/internal/daemon/config"
	"github.com/sloth/sady/internal/daemon/protocol"
	"github.com/sloth/sady/internal/harden"
	"github.com/sloth/sady/internal/spec"
)

const RendererVersion = "sady/harden-v1"
const maxPrepared = 4096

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
	ExpiresAt             time.Time               `json:"expires_at,omitempty"`
	PolicyDigest          string                  `json:"policy_digest,omitempty"`
	Disposition           string                  `json:"disposition"` // refused or local_only
	EffectiveRequirements spec.DaemonRequirements `json:"effective_requirements"`
	Requirements          []Requirement           `json:"requirements"`
	Missing               []string                `json:"missing"`
}

type Status struct {
	StoreID  string        `json:"store_id,omitempty"`
	Binding  string        `json:"binding"`
	Coverage []Requirement `json:"coverage"`
}

type prepared struct {
	owner   uint32
	store   string
	expires time.Time
}

type Service struct {
	Config   config.Config
	mu       sync.Mutex
	prepared map[string]prepared
}

func New(c config.Config) *Service { return &Service{Config: c, prepared: make(map[string]prepared)} }

func (s *Service) Handle(_ context.Context, peer protocol.Peer, req protocol.Request) protocol.Response {
	if !s.Config.Allows(peer.UID) && peer.UID != 0 {
		return protocol.Failure("unauthorized", "peer UID is not allowed")
	}
	switch req.Method {
	case "prepare", "bind":
		if err := s.authorizeStore(peer, req.StoreID); err != nil {
			return protocol.Failure("unauthorized", err.Error())
		}
		if req.Method == "prepare" {
			return s.prepare(peer, req)
		}
		return s.bind(peer, req)
	case "status":
		if req.StoreID == "" && peer.UID != 0 {
			return protocol.Failure("unauthorized", "non-root status requires a store")
		}
		if req.StoreID != "" {
			if err := s.authorizeStatus(peer, req.StoreID); err != nil {
				return protocol.Failure("unauthorized", err.Error())
			}
		}
		if len(req.Payload) != 0 {
			return protocol.Failure("malformed_request", "status takes no payload")
		}
		return protocol.Response{Version: protocol.Version, Data: Status{StoreID: req.StoreID, Binding: "unavailable: Podman identity binding is not implemented", Coverage: s.coverage()}}
	case "reprobe", "reset", "unfreeze":
		if peer.UID != 0 {
			return protocol.Failure("unauthorized", "operator method requires root")
		}
		if req.Method == "reprobe" {
			if len(req.Payload) != 0 {
				return protocol.Failure("malformed_request", "reprobe takes no payload")
			}
			return protocol.Response{Version: protocol.Version, Data: Status{Binding: "unavailable: Podman identity binding is not implemented", Coverage: s.coverage()}}
		}
		var target TargetRequest
		if err := protocol.DecodeStrict(req.Payload, &target); err != nil || target.TargetKey == "" {
			return protocol.Failure("malformed_request", "target_key is required")
		}
		return protocol.Failure("target_unbound", "no verified target is bound; operator action was not performed")
	default:
		return protocol.Failure("unknown_method", fmt.Sprintf("unknown method %q", req.Method))
	}
}

func (s *Service) authorizeStore(peer protocol.Peer, id string) error {
	store, ok := s.Config.Store(id)
	if !ok {
		return fmt.Errorf("unknown Podman store %q", id)
	}
	if store.OwnerUID != peer.UID {
		return fmt.Errorf("peer UID %d does not own Podman store %q", peer.UID, id)
	}
	return nil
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

func (s *Service) prepare(peer protocol.Peer, req protocol.Request) protocol.Response {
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
	requirements := s.Config.EffectiveRequirements(completed.Daemon)
	checks, missing := evaluate(requirements)
	result := PrepareResult{EffectiveRequirements: requirements, Requirements: checks, Missing: missing, Disposition: "local_only"}
	if config.Strict(requirements) && len(missing) != 0 {
		result.Disposition = "refused"
		return protocol.Response{Version: protocol.Version, Error: &protocol.Error{Code: "coverage_unavailable", Message: "strict launch requirements are unmet"}, Data: result}
	}
	// The skeleton cannot bind a container yet. Every accepted launch is visibly local-only.
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return protocol.Failure("internal_error", "cannot allocate launch ID")
	}
	raw, _ := json.Marshal(struct {
		Spec spec.Spec
		Args []string
	}{completed, expected})
	digest := sha256.Sum256(raw)
	result.LaunchID = hex.EncodeToString(idBytes)
	result.PolicyDigest = hex.EncodeToString(digest[:])
	result.ExpiresAt = time.Now().Add(time.Minute)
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
	s.prepared[result.LaunchID] = prepared{owner: peer.UID, store: req.StoreID, expires: result.ExpiresAt}
	return protocol.Response{Version: protocol.Version, Data: result}
}

func (s *Service) bind(peer protocol.Peer, req protocol.Request) protocol.Response {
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
	s.mu.Unlock()
	if !ok || p.owner != peer.UID || p.store != req.StoreID || time.Now().After(p.expires) {
		return protocol.Failure("unknown_launch", "launch is absent, expired, or belongs to another peer/store")
	}
	return protocol.Failure("binding_unavailable", "Podman identity inspection is not implemented; containment remains disarmed")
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

func (s *Service) coverage() []Requirement {
	checks, _ := evaluate(spec.DaemonRequirements{Required: true, EventTime: true, CanaryAttribution: true, RemoteDelivery: true, ContinuousEvents: true})
	return checks
}

func evaluate(r spec.DaemonRequirements) ([]Requirement, []string) {
	checks := []Requirement{
		{Name: "daemon_binding", Met: false, Reason: "Podman identity binding is not implemented"},
		{Name: "event_time", Met: false, Reason: "no host event source is active"},
		{Name: "canary_attribution", Met: false, Reason: "no attributable canary source is active"},
		{Name: "remote_delivery", Met: false, Reason: "no acknowledged collector is active"},
		{Name: "continuous_events", Met: false, Reason: "no pre-execution hook or continuous event source is active"},
	}
	var missing []string
	if r.Required {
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
