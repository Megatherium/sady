package service

import (
	"context"
	"strings"

	ruleeval "github.com/sloth/sady/internal/daemon/evaluate"
	"github.com/sloth/sady/internal/daemon/sensor/network"
	"github.com/sloth/sady/internal/daemon/source"
)

func (s *Service) applyNetworkCoverage(rows []source.Coverage, ref string, monitoring bool) {
	v := network.View{Reason: "target packet identity has not been measured"}
	if s.networks != nil && monitoring {
		v = s.networks.View(ref)
	}
	for i := range rows {
		if rows[i].Objective != source.Egress {
			continue
		}
		for j := range rows[i].Mechanisms {
			m := &rows[i].Mechanisms[j]
			if m.Source != "network" {
				continue
			}
			ready := v.Attribution
			m.Reason = v.Reason
			if m.Mode == source.Poll {
				ready = false
				m.Reason = v.FlowReason
				if v.Conntrack {
					m.Reason = "conntrack original-address flow context is available; individual packet ownership and denied attempts are unverified"
				}
			}
			m.Attributed = monitoring && ready
			m.Met = m.Available && m.Active && m.Healthy && m.InScope && m.Attributed
			m.LastCheck = v.CheckedAt
		}
	}
}

// Packet evidence uses the measured network registry, never process lineage
// or a source-supplied target reference. Conntrack joins remain contextual.
func (s *Service) consumeNetwork(ctx context.Context, obs source.Observation) bool {
	if obs.Kind != "network.egress" && obs.Kind != "network.flow" {
		return false
	}
	input := ruleeval.EventInput{Observation: obs, Source: s.sources.StatusFor(obs.Source)}
	if s.networks != nil && obs.Source == "network" {
		lookup, cancel := context.WithTimeout(ctx, network.LookupTimeout)
		proof := s.networks.Proof(lookup, obs)
		cancel()
		if proof != nil {
			parts := strings.SplitN(proof.TargetRef, "/", 4)
			if len(parts) == 4 {
				s.mu.Lock()
				target, ok := s.targets[parts[1]+":"+parts[2]]
				if ok && target.Key.String() == proof.TargetRef && target.Phase == "monitoring" {
					input.Target = ruleTarget(target, s.policies[parts[1]+":"+parts[2]])
					input.Target.IdentityReady = true
					input.Network = &ruleeval.NetworkProof{TargetRef: proof.TargetRef, Source: obs.Source, Table: proof.Table, Interface: proof.Interface, Namespace: proof.Namespace, At: proof.At, ValidUntil: proof.ValidUntil}
				}
				s.mu.Unlock()
			}
		}
	}
	if obs.Kind == "network.egress" {
		s.publishEvaluation(ctx, s.rules.Event(input))
	}
	s.queueCollector("network_observation", struct {
		Observation source.Observation     `json:"observation"`
		Proof       *ruleeval.NetworkProof `json:"packet_proof,omitempty"`
	}{obs, input.Network})
	return true
}
