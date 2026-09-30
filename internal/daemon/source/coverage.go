package source

import "time"

// Target is supplied by the trusted registry/identity layer, never by a source.
// AttributionReady requires independent process identity support in this store;
// immutable Podman binding alone does not establish host event attribution.
type Target struct {
	Ref              string
	StoreID          string
	AttributionReady bool
}

type Mechanism struct {
	Source     string    `json:"source"`
	Mode       Mode      `json:"mode"`
	Available  bool      `json:"available"`
	Active     bool      `json:"active"`
	Healthy    bool      `json:"healthy"`
	InScope    bool      `json:"in_scope"`
	Attributed bool      `json:"attributed"`
	Met        bool      `json:"met"`
	LossCount  uint64    `json:"loss_count"`
	LastCheck  time.Time `json:"last_check,omitempty"`
	LastLoss   time.Time `json:"last_loss,omitempty"`
	Reason     string    `json:"reason,omitempty"`
}

type Coverage struct {
	TargetRef  string      `json:"target_ref,omitempty"`
	Objective  string      `json:"objective"`
	Mechanisms []Mechanism `json:"mechanisms"`
}

func (c Coverage) Met(mode Mode) bool {
	for _, m := range c.Mechanisms {
		if m.Mode == mode && m.Met {
			return true
		}
	}
	return false
}

// Coverage retains every mechanism, including disagreements and inactive
// fallbacks. A healthy poll never satisfies an event-time requirement.
func (s *Supervisor) Coverage(target Target) []Coverage {
	return CoverageFor(s.Status(), target)
}

// CoverageFor lets a status response use one source snapshot for all targets
// and its requirement summary, avoiding conflicting samples within one reply.
func CoverageFor(statuses []Status, target Target) []Coverage {
	result := make([]Coverage, 0, len(objectives))
	for _, objective := range objectives {
		row := Coverage{TargetRef: target.Ref, Objective: objective, Mechanisms: []Mechanism{}}
		for _, status := range statuses {
			for _, cap := range status.Capabilities {
				if cap.Objective != objective {
					continue
				}
				inScope := status.Scope.Host
				for _, store := range status.Scope.Stores {
					inScope = inScope || (target.StoreID != "" && store == target.StoreID)
				}
				attributed := !cap.NeedsAttribution || target.AttributionReady
				m := Mechanism{Source: status.Name, Mode: cap.Mode, Available: status.Available, Active: status.Active, Healthy: status.Healthy, InScope: inScope, Attributed: attributed, LossCount: status.LossCount, LastCheck: status.LastCheck, LastLoss: status.LastLoss, Reason: status.Reason}
				m.Met = m.Available && m.Active && m.Healthy && inScope && attributed
				if m.Reason == "" && !inScope {
					m.Reason = "target store is outside measured source scope"
				}
				if m.Reason == "" && !attributed {
					m.Reason = "independent target attribution is unavailable"
				}
				row.Mechanisms = append(row.Mechanisms, m)
			}
		}
		result = append(result, row)
	}
	return result
}
