package service

import (
	"context"
	"strings"

	"github.com/sloth/sady/internal/daemon/config"
	"github.com/sloth/sady/internal/daemon/sensor/audit"
	"github.com/sloth/sady/internal/daemon/sensor/canary"
	"github.com/sloth/sady/internal/daemon/sensor/falco"
	"github.com/sloth/sady/internal/daemon/sensor/kernel"
	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/spec"
)

func newSources(c config.Config) (*source.Supervisor, *canary.Adapter) {
	s := source.New(source.Options{})
	register := func(name string, caps ...source.Capability) {
		if err := s.Register(source.Unavailable(name, name+" adapter is not implemented", caps...)); err != nil {
			panic(err) // Static internal catalog; invalid registrations are a code bug.
		}
	}
	native := kernel.New()
	for _, adapter := range []source.Source{native, falco.New(c.Sources.FalcoJSON), audit.New(c.Sources.AuditManage)} {
		if err := s.Register(adapter); err != nil {
			panic(err)
		}
	}
	var canaries *canary.Adapter
	if c.Canary.Enabled {
		canaries = canary.New(c.Canary.Options(), func(ctx context.Context, objects []canary.Object) error {
			watched := make([]kernel.Object, 0, len(objects))
			for _, o := range objects {
				watched = append(watched, kernel.Object{Device: o.Device, Inode: o.Inode})
			}
			return native.SetObjects(ctx, watched)
		})
		if err := s.Register(canaries); err != nil {
			panic(err)
		}
	}
	if c.Sources.NftManage {
		register("network", source.Capability{Objective: source.Egress, Mode: source.Event, NeedsAttribution: true})
	}
	return s, canaries
}

func (s *Service) evaluate(r spec.DaemonRequirements, bindingReady bool, bindingReason string, target source.Target) ([]Requirement, []string) {
	if target.Ref != "" {
		target.AttributionReady = s.identities.Ready(target.Ref)
	} else {
		target.AttributionReady = s.identities.StoreReady(target.StoreID)
	}
	rows := source.CoverageFor(s.sourceStatuses(), target)
	s.applyCanaryCoverage(rows, target.Ref)
	return evaluateCoverage(r, bindingReady, bindingReason, rows)
}

func (s *Service) applyCanaryCoverage(rows []source.Coverage, ref string) {
	v := canary.View{Reason: "host-only canary registry is unavailable"}
	if s.canaries != nil {
		v = s.canaries.View(ref)
	}
	if v.Ready {
		return
	}
	for i := range rows {
		if rows[i].Objective == source.Canary {
			for j := range rows[i].Mechanisms {
				rows[i].Mechanisms[j].Met = false
				rows[i].Mechanisms[j].Reason = v.Reason
			}
		}
	}
}

// Remote heartbeat expiry, spool exhaustion and writer faults disarm coverage
// immediately instead of waiting for the supervisor's next health poll.
func (s *Service) sourceStatuses() []source.Status {
	statuses := s.sources.Status()
	if s.outbox == nil {
		return statuses
	}
	health := s.outbox.Status()
	if health.Healthy {
		return statuses
	}
	for i := range statuses {
		if statuses[i].Name == "collector" {
			statuses[i].Healthy = false
			statuses[i].State = "degraded"
			statuses[i].Reason = "fresh acknowledged heartbeat and healthy durable spool required"
		}
	}
	return statuses
}

func evaluateCoverage(r spec.DaemonRequirements, bindingReady bool, bindingReason string, coverage []source.Coverage) ([]Requirement, []string) {
	checks, _ := evaluate(r, bindingReady, bindingReason)
	for i := range checks {
		name := checks[i].Name
		if name == "daemon_binding" || name == "continuous_events" {
			continue // Pre-execution identity hook remains a separate requirement.
		}
		mode := source.Event
		if name == source.RemoteDelivery {
			mode = source.Delivery
		}
		checks[i].Reason = "no healthy source with required scope and attribution"
		var mechanisms []string
		for _, row := range coverage {
			if row.Objective != name {
				continue
			}
			checks[i].Met = row.Met(mode)
			for _, m := range row.Mechanisms {
				if m.Mode == mode && m.Met {
					mechanisms = append(mechanisms, m.Source)
				}
			}
		}
		if checks[i].Met {
			checks[i].Mechanism, checks[i].Reason = strings.Join(mechanisms, ", "), ""
		}
	}
	var missing []string
	required := map[string]bool{"daemon_binding": r.Required, "event_time": r.EventTime, "canary_attribution": r.CanaryAttribution, "remote_delivery": r.RemoteDelivery, "continuous_events": r.ContinuousEvents}
	for _, check := range checks {
		if required[check.Name] && !check.Met {
			missing = append(missing, check.Name)
		}
	}
	return checks, missing
}
