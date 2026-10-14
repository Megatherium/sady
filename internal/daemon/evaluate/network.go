package evaluate

import (
	"fmt"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/finding"
)

// Caller holds the reducer lock. Packet ownership grants no process identity,
// host namespace evidence, or containment nomination.
func (r *Reducer) networkEvent(in EventInput, now time.Time) Result {
	o, p := in.Observation, in.Network
	ref := in.Target.Ref
	valid := p != nil && ref != "" && p.TargetRef == ref && p.Source == o.Source && p.Table != "" && p.Interface > 0 && p.Namespace != 0 && in.Target.Monitoring && o.Payload["rule_tag"] == p.Table+":d" && o.Payload["interface_index"] == fmt.Sprint(p.Interface) && !p.At.IsZero() && !now.Before(p.At) && now.Before(p.ValidUntil) && !o.SourceTime.Before(p.At) && o.SourceTime.Before(p.ValidUntil)
	if !valid {
		ref = ""
	}
	s := r.state(ref, now)
	if s == nil {
		return r.capacity(now)
	}
	e := Evidence{ID: o.ID, EventAt: o.SourceTime, Observation: &o, Source: &in.Source, Network: p}
	if !valid {
		return r.gap(s, ref, "coverage.network", "denied packet lacks a current independent interface and owned-rule proof", []Evidence{e}, now)
	}
	if !sourceReady(in, source.Egress) {
		return r.gap(s, ref, "coverage.network", "packet source health, scope or attachment session is unavailable", []Evidence{e}, now)
	}
	if o.ID == "" || o.Result != "denied" || o.SeenAt.IsZero() || now.Before(o.SeenAt) || now.Sub(o.SeenAt) > Window || o.SourceTime.IsZero() || o.SourceTime.After(o.SeenAt.Add(time.Second)) || o.SeenAt.Sub(o.SourceTime) > Window {
		return r.gap(s, ref, "coverage.network", "packet result or kernel timestamp is unavailable or stale", []Evidence{e}, now)
	}
	if duplicate, full := r.duplicate(s, o, now); duplicate {
		return Result{}
	} else if full {
		return r.gap(s, ref, "coverage.evidence", "network deduplication capacity reached", nil, now)
	}
	delete(s.gaps, "coverage.network")
	detail := fmt.Sprintf("verified nftables drop; destination=%s:%s protocol=%s; target packet interface=%d; individual task identity is unavailable", o.Payload["destination_ip"], o.Payload["destination_port"], o.Payload["protocol"], p.Interface)
	f := r.makeFinding(s, ref, "network.denied_egress", finding.High, "target packet was denied by its verified destination policy", detail, "matched_packet", []Evidence{e}, now)
	return Result{Findings: []Finding{f}}
}
