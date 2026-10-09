package audit

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/evaluate"
	"github.com/sloth/sady/internal/daemon/identity"
	"github.com/sloth/sady/internal/daemon/source"
)

func message(kind uint16, body string) Message {
	now := time.Now()
	return Message{kind, []byte(fmt.Sprintf("audit(%d.%03d:123): %s", now.Unix(), now.Nanosecond()/1000000, body))}
}
func TestDenialArchitecturesAndUnknownAttribution(t *testing.T) {
	for _, tc := range []struct{ arch, nr, want string }{
		{"c000003e", "308", "setns"}, {"40000003", "346", "setns"}, {"c00000b7", "268", "setns"}, {"40000028", "375", "setns"},
		{"c000003e", "1073742345", "ptrace"}, // x32 521, not x86_64 101
		{"c000003e", "346", ""}, {"80000016", "308", ""},
	} {
		m := message(syscallRecord, fmt.Sprintf("arch=%s syscall=%s success=no exit=-1 pid=123 auid=1000 comm=612062 exe=\"/tmp/test\"", tc.arch, tc.nr))
		r, err := Parse(m.Data)
		if err != nil {
			t.Fatal(err)
		}
		o, emit, err := Observation(m, r)
		if err != nil || !emit || o.Payload["syscall"] != tc.want || o.Payload["comm"] != "a b" || o.Result != "denied" || o.PID != 123 {
			t.Fatalf("decode: %+v %v", o, err)
		}
		if o.PIDStartTicks != 0 || o.CgroupID != 0 || len(o.NamespaceIDs) != 0 || o.ObjectInode != 0 {
			t.Fatal("audit invented identity/object proof")
		}
		a := identity.New("boot", nil, time.Now).Handle(context.Background(), o)
		if a.Confidence != "unknown" || a.TargetRef != "" || !strings.Contains(strings.Join(a.Evidence, " "), "start-time") {
			t.Fatalf("auid became target identity: %+v", a)
		}
		o.ID, o.SeenAt = "test", time.Now()
		out := evaluate.New(time.Now).Event(evaluate.EventInput{Observation: o, Attribution: a, Target: evaluate.Target{Ref: "target", Monitoring: true, IdentityReady: true}, Source: source.Status{Name: "audit", Healthy: true, Active: true, Available: true}})
		if len(out.Candidates) != 0 || len(out.Findings) != 1 || out.Findings[0].Finding.Check != "coverage.identity" {
			t.Fatalf("unattributed denial inferred escape/action: %+v", out)
		}
	}
}
func TestLSMAndSeccompDenialSemantics(t *testing.T) {
	for _, tc := range []struct {
		typ                uint16
		body, kind, result string
		emit               bool
	}{
		{seccompRecord, "pid=123 arch=c000003e syscall=308 code=0x50001", "denial", "denied", true},
		{seccompRecord, "pid=123 arch=40000003 syscall=346 code=0x7ffc0000", "audit.notice", "observed", true},
		{seccompRecord, "pid=123 arch=c000003e syscall=308 code=0x7fc00000", "audit.notice", "observed", true},
		{avcRecord, `apparmor="DENIED" operation="mount" profile="container" pid=123 name="/etc/x"`, "denial", "denied", true},
		{avcRecord, `avc:  denied  { mounton } for pid=123 comm="deadbeef" scontext=a tcontext=b tclass=dir permissive=0`, "denial", "denied", true},
		{avcRecord, `avc:  denied  { mounton } for pid=123 permissive=1`, "audit.notice", "observed", true},
		{avcRecord, `apparmor="ALLOWED" operation="mount" pid=123`, "", "", false},
		{avcRecord, `avc: granted { read } for pid=123 comm="denied"`, "", "", false},
		{syscallRecord, `arch=c000003e syscall=308 success=no exit=-9 pid=123`, "", "", false},
		{syscallRecord, `arch=c000003e syscall=308 success=yes exit=0 pid=123`, "", "", false},
	} {
		t.Run(tc.body, func(t *testing.T) {
			m := message(tc.typ, tc.body)
			r, err := Parse(m.Data)
			if err != nil {
				t.Fatal(err)
			}
			o, emit, err := Observation(m, r)
			if err != nil || emit != tc.emit || emit && (o.Kind != tc.kind || o.Result != tc.result) {
				t.Fatalf("result: %+v %t %v", o, emit, err)
			}
			if strings.Contains(tc.body, `comm="deadbeef"`) && o.Payload["comm"] != "deadbeef" {
				t.Fatal("quoted text guessed as hex")
			}
		})
	}
}
func TestAuditRejectsMalformedBoundedEvidence(t *testing.T) {
	for _, body := range []string{`pid=1 pid=2`, `pid=1 comm="unterminated`, strings.Repeat("x", MaxRecordBytes), strings.Repeat("token ", 257), "pid=1\x00x=1"} {
		if _, err := Parse(message(avcRecord, body).Data); err == nil {
			t.Fatalf("accepted malformed record %q", body[:min(len(body), 80)])
		}
	}
	for _, body := range []string{`arch=c000003e syscall=308 success=no exit=no pid=1`, `arch=bad_arch syscall=308 success=no exit=-1 pid=1`, `arch=c000003e syscall=NaN success=no exit=-1 pid=1`, `arch=c000003e syscall=308 success=no exit=-1 pid=-1`} {
		m := message(syscallRecord, body)
		r, err := Parse(m.Data)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := Observation(m, r); err == nil {
			t.Fatal("accepted incomplete denial")
		}
	}
}
