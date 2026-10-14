package evaluate

import (
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
)

func TestPacketDenialRequiresSeparateProofAndNeverNominates(t *testing.T) {
	for _, variant := range []string{"verified", "missing", "wrong_interface", "wrong_tag", "expired", "unhealthy", "wrong_session", "stopped"} {
		t.Run(variant, func(t *testing.T) {
			r, now, in := fixture()
			in.Source.Capabilities = append(in.Source.Capabilities, source.Capability{Objective: source.Egress, Mode: source.Event, NeedsAttribution: true})
			in.Observation.Kind = "network.egress"
			in.Observation.Result = "denied"
			in.Observation.PID = 0
			in.Observation.PIDStartTicks = 0
			in.Observation.Payload = map[string]string{"rule_tag": "owned:d", "interface_index": "42", "destination_ip": "169.254.169.254", "destination_port": "80", "protocol": "tcp"}
			in.Network = &NetworkProof{TargetRef: in.Target.Ref, Source: in.Observation.Source, Table: "owned", Interface: 42, Namespace: 123, At: now.Add(-time.Second), ValidUntil: now.Add(time.Second)}
			switch variant {
			case "missing":
				in.Network = nil
			case "wrong_interface":
				in.Network.Interface++
			case "wrong_tag":
				in.Network.Table = "other"
			case "expired":
				in.Network.ValidUntil = *now
			case "unhealthy":
				in.Source.Healthy = false
			case "wrong_session":
				in.Source.Session++
			case "stopped":
				in.Target.Monitoring = false
			}
			out := r.Event(in)
			rule := "coverage.network"
			if variant == "verified" {
				rule = "network.denied_egress"
			}
			checkRule(t, out, rule, 0)
			if variant == "verified" && out.Findings[0].Confidence != "matched_packet" {
				t.Fatal("packet acquired process confidence")
			}
		})
	}
}
