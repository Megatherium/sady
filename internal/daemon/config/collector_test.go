package config

import (
	"testing"
	"time"
)

func TestCollectorRequiresAuthenticatedBoundedHTTPS(t *testing.T) {
	c := validConfig()
	c.Collector.URL = "https://collector.example/sady"
	c.Collector.TokenFile = "/etc/sady/collector.token"
	c.Collector.MaxSpoolBytes = 1 << 20
	c.Collector.Heartbeat.Duration = time.Second
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"cleartext", "userinfo", "missing-token", "relative-ca", "small-spool", "zero-heartbeat"} {
		t.Run(scenario, func(t *testing.T) {
			bad := c
			switch scenario {
			case "cleartext":
				bad.Collector.URL = "http://collector.example"
			case "userinfo":
				bad.Collector.URL = "https://secret@collector.example"
			case "missing-token":
				bad.Collector.TokenFile = ""
			case "relative-ca":
				bad.Collector.CAFile = "ca.pem"
			case "small-spool":
				bad.Collector.MaxSpoolBytes = 100
			case "zero-heartbeat":
				bad.Collector.Heartbeat.Duration = 0
			}
			if err := bad.Validate(); err == nil {
				t.Fatal("invalid collector accepted")
			}
		})
	}
}
