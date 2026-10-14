package network

import (
	"context"
	"encoding/csv"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sloth/sady/internal/spec"
)

func TestInternetExcludesEntireIANARegistrySnapshot(t *testing.T) {
	p, err := Compile("registry_test", newFake().mapping, spec.Network{AllowedEgress: []string{"internet"}}, 1234)
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		file, err := os.Open("testdata/iana-" + family + "-special-registry.csv")
		if err != nil {
			t.Fatal(err)
		}
		rows, err := csv.NewReader(file).ReadAll()
		file.Close()
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) < 20 || rows[0][0] != "Address Block" {
			t.Fatal("invalid registry snapshot")
		}
		for _, row := range rows[1:] {
			for _, block := range strings.Split(row[0], ",") {
				cidr := strings.Fields(block)[0] // Registry footnote markers follow the prefix.
				registered, err := netip.ParsePrefix(cidr)
				if err != nil {
					t.Fatal(err)
				}
				covered := false
				for _, s := range append(append([]string{}, special4...), special6...) {
					exclusion := netip.MustParsePrefix(s)
					covered = covered || (exclusion.Addr().BitLen() == registered.Addr().BitLen() && exclusion.Bits() <= registered.Bits() && exclusion.Contains(registered.Addr()))
				}
				if !covered {
					t.Errorf("IANA prefix %s (%s) is not completely excluded", cidr, row[1])
				}
				if got := verdict(t, p, registered.Addr().String(), 443); got != "drop" {
					t.Errorf("IANA destination %s was %s", cidr, got)
				}
			}
		}
	}
}

func TestInternetSpecialRangesAndExplicitExceptions(t *testing.T) {
	m := newFake().mapping
	p, err := Compile("special_test", m, spec.Network{AllowedEgress: []string{"internet"}}, 1234)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"192.31.196.1", "192.52.193.1", "192.88.99.1", "192.175.48.1", "2001:10::1", "2001:20::1", "2001:30::1", "2001:2::1", "2002:c000:0201::1", "2620:4f:8000::1", "3fff::1", "100:0:0:1::1"} {
		if verdict(t, p, ip, 443) != "drop" {
			t.Errorf("special destination %s escaped internet exclusions", ip)
		}
	}
	for _, ip := range []string{"192.31.195.1", "192.31.197.1", "192.52.192.1", "192.88.100.1", "8.8.8.8", "2001:4860:4860::8888", "2606:4700:4700::1111"} {
		if verdict(t, p, ip, 443) != "accept" {
			t.Errorf("ordinary public destination %s was excluded", ip)
		}
	}
	p, err = Compile("explicit_test", m, spec.Network{AllowedEgress: []string{"internet", "192.31.196.0/24", "tcp://[2001:10::1]:443"}}, 1234)
	if err != nil {
		t.Fatal(err)
	}
	if verdict(t, p, "192.31.196.1", 80) != "accept" || verdict(t, p, "2001:10::1", 443) != "accept" || verdict(t, p, "2001:10::1", 80) != "drop" {
		t.Fatal("explicit exception/port semantics changed")
	}
}

type expiryBackend struct {
	*fakeBackend
	deadlines []time.Time
}

func (b *expiryBackend) Remove(ctx context.Context, p Plan) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		return errors.New("removal has no deadline")
	}
	b.deadlines = append(b.deadlines, deadline)
	if p.Table == "slow" {
		select {
		case <-time.After(30 * time.Millisecond):
			return errors.New("simulated readback failure")
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return b.fakeBackend.Remove(ctx, p)
}
func TestExpiryBudgetsArePerTableAndFailuresRotate(t *testing.T) {
	b := &expiryBackend{fakeBackend: newFake()}
	a := NewWithBackend(b, true)
	add := func(ref, table string) {
		p := Plan{Table: table}
		b.plans[table] = p
		a.entries[ref] = &entry{plan: p, installed: true, view: View{Attribution: true, Enforced: true, ValidUntil: time.Now().Add(-time.Second)}}
	}
	add("a", "slow")
	add("b", "fast")
	a.expire(t.Context())
	if len(b.deadlines) != 2 || b.deadlines[1].Sub(b.deadlines[0]) < 20*time.Millisecond {
		t.Fatalf("tables shared an expiry deadline: %v", b.deadlines)
	}
	if a.entries["b"] != nil || a.entries["a"] == nil || a.entries["a"].view.Enforced || !strings.Contains(a.entries["a"].view.Reason, "slow: simulated readback failure") {
		t.Fatal("partial expiry misreported or lost failed cleanup")
	}
	if !strings.Contains(a.View("a").Reason, "slow: simulated readback failure") {
		t.Fatal("status hid the table-specific cleanup failure")
	}
	for _, ref := range []string{"c", "d", "e", "f", "g"} {
		add(ref, ref)
	}
	a.expire(t.Context())
	if a.entries["c"] != nil || a.entries["d"] != nil || a.entries["e"] != nil || a.entries["f"] != nil || a.entries["g"] == nil {
		t.Fatal("expiry batch/fair rotation failed")
	}
	a.expire(t.Context())
	if a.entries["g"] != nil {
		t.Fatal("failed first table starved later expiry")
	}
}
func TestExpiryRechecksRenewedLeaseAndGateContention(t *testing.T) {
	b := &expiryBackend{fakeBackend: newFake()}
	a := NewWithBackend(b, true)
	a.entries["renewed"] = &entry{installed: true, view: View{Enforced: true, ValidUntil: time.Now().Add(Lease)}}
	a.expireTable(t.Context(), "renewed")
	if len(b.deadlines) != 0 || !a.entries["renewed"].view.Enforced {
		t.Fatal("expired a renewed lease")
	}
	a.gate <- struct{}{}
	a.expireTable(t.Context(), "renewed")
	<-a.gate
	if len(b.deadlines) != 0 || a.entries["renewed"].view.Reason != "" {
		t.Fatal("gate contention was reported as a removal failure")
	}
}
