package network

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/hostproc"
	"github.com/sloth/sady/internal/spec"
)

type fakeTransport struct{ packets chan Packet }

func (t *fakeTransport) Read(ctx context.Context) ([]Packet, error) {
	select {
	case p := <-t.packets:
		return []Packet{p}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (*fakeTransport) Close() error { return nil }

type fakeBackend struct {
	mu                 sync.Mutex
	transport          *fakeTransport
	mapping            Mapping
	plans              map[string]Plan
	installed, removed int
	sequence           uint32
	drift              bool
	block              <-chan struct{}
	witnessError       error
}

func newFake() *fakeBackend {
	return &fakeBackend{transport: &fakeTransport{packets: make(chan Packet, 64)}, plans: map[string]Plan{}, mapping: Mapping{Namespace: 123, HostIndex: 42, PeerIndex: 2, HostDevice: "veth-test", HostMAC: "02:01:02:03:04:05", TargetIPs: []netip.Addr{netip.MustParseAddr("10.88.0.2")}, HostIPs: []netip.Addr{netip.MustParseAddr("10.88.0.1"), netip.MustParseAddr("192.168.1.7")}}}
}
func (*fakeBackend) Probe(context.Context, bool) error                 { return nil }
func (b *fakeBackend) Open(context.Context) (Transport, uint16, error) { return b.transport, 1234, nil }
func (b *fakeBackend) Measure(ctx context.Context, _ Target) (Mapping, error) {
	if b.block != nil {
		select {
		case <-b.block:
		case <-ctx.Done():
			return Mapping{}, ctx.Err()
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.mapping, nil
}
func (b *fakeBackend) Install(_ context.Context, p Plan) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.plans[p.Table] = p
	b.installed++
	return nil
}
func (b *fakeBackend) Snapshot(_ context.Context, table string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.plans[table]
	if !ok {
		return nil, errors.New("table absent")
	}
	objects := append([]object{}, p.Objects...)
	if b.drift {
		objects = append(objects, object{"set": object{"family": "netdev", "table": table, "name": "operator"}})
	}
	return json.Marshal(object{"nftables": objects})
}
func (b *fakeBackend) Remove(_ context.Context, p Plan) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.drift {
		return errors.New("operator policy changed; preserve table")
	}
	delete(b.plans, p.Table)
	b.removed++
	return nil
}
func (b *fakeBackend) Witness(_ context.Context, _ Target, m Mapping) error {
	b.mu.Lock()
	if b.witnessError != nil {
		err := b.witnessError
		b.mu.Unlock()
		return err
	}
	var table string
	for name := range b.plans {
		table = name
	}
	seq := b.sequence
	b.sequence++
	b.mu.Unlock()
	b.transport.packets <- Packet{Tag: table + ":w", Index: m.HostIndex, Sequence: seq, HasSequence: true, At: time.Now(), Destination: netip.MustParseAddr("198.18.0.254"), DestinationPort: 9}
	return nil
}
func (*fakeBackend) Conntrack(context.Context, Mapping) ([]Flow, error) { return nil, nil }
func (b *fakeBackend) packet(p Packet) {
	b.mu.Lock()
	p.Sequence = b.sequence
	b.sequence++
	b.mu.Unlock()
	p.HasSequence = true
	b.transport.packets <- p
}
func target() Target {
	return Target{Ref: "boot/store/container/launch/time", StoreKind: "rootful", Mode: "bridge", Init: hostproc.Identity{PID: 42, StartTicks: 100}, Policy: spec.Network{DisallowHostAccess: true, AllowedEgress: []string{"internet", "dns", "tcp://192.168.2.8:443"}, DNS: []string{"1.1.1.1"}}}
}
func startFixture(t *testing.T, manage bool) (*Adapter, *fakeBackend, chan source.Observation) {
	t.Helper()
	b := newFake()
	a := NewWithBackend(b, manage)
	out := make(chan source.Observation, 64)
	if _, err := a.Start(t.Context(), func(o source.Observation) bool { out <- o; return true }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b.mu.Lock()
		b.drift = false
		b.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := a.Stop(ctx); err != nil {
			t.Error(err)
		}
	})
	return a, b, out
}

func TestManagedPeerProofLossAndRollback(t *testing.T) {
	a, b, out := startFixture(t, true)
	tg := target()
	v := a.Refresh(t.Context(), tg)
	if !v.Enforced || !v.Attribution {
		t.Fatalf("not verified: %+v", v)
	}
	if b.installed != 1 {
		t.Fatal("missing install")
	}
	// Target attempts to a host, LAN and metadata address are independent
	// packet records, with no invented process incarnation.
	for _, dest := range []string{"192.168.1.7", "192.168.2.9", "169.254.169.254"} {
		b.packet(Packet{Tag: v.Table + ":d", Index: 42, At: time.Now(), Destination: netip.MustParseAddr(dest), DestinationPort: 443, Protocol: "tcp"})
		select {
		case o := <-out:
			if o.Kind != "network.egress" || o.Result != "denied" || o.PID != 0 || a.Proof(t.Context(), o) == nil {
				t.Fatalf("invalid packet evidence: %+v", o)
			}
		case <-time.After(time.Second):
			t.Fatal("packet not delivered")
		}
	}
	// A repeated measurement renews the current proof without reinstalling
	// the policy or discarding an already queued record's event-time lease.
	earlier := time.Now()
	v = a.Refresh(t.Context(), tg)
	p := a.Proof(t.Context(), source.Observation{Kind: "network.egress", Payload: map[string]string{"rule_tag": v.Table + ":d", "interface_index": "42"}})
	if p == nil || p.At.After(earlier) || b.installed != 1 {
		t.Fatalf("lease was backdated/reinstalled: %+v", p)
	}
	b.transport.packets <- Packet{Tag: v.Table + ":d", Index: 42, Sequence: 999, HasSequence: true, At: time.Now()}
	select {
	case o := <-out:
		if o.Kind != "source.loss" {
			t.Fatalf("want source loss: %+v", o)
		}
	case <-time.After(time.Second):
		t.Fatal("missing loss")
	}
	if a.View(tg.Ref).Attribution || a.Proof(t.Context(), source.Observation{Kind: "network.egress", Payload: map[string]string{"rule_tag": v.Table + ":d", "interface_index": "42"}}) != nil {
		t.Fatal("loss left attribution armed")
	}
	if err := a.Forget(t.Context(), tg.Ref); err != nil {
		t.Fatal(err)
	}
	if b.removed != 1 || len(b.plans) != 0 {
		t.Fatal("owned rule not rolled back")
	}
}
func TestRootlessAndSharedBoundariesNeverInstall(t *testing.T) {
	for _, mode := range []string{"pasta", "slirp4netns", "host", "container:shared"} {
		t.Run(mode, func(t *testing.T) {
			a, b, _ := startFixture(t, true)
			tg := target()
			tg.Mode = mode
			if mode == "pasta" || mode == "slirp4netns" {
				tg.StoreKind = "rootless"
			}
			v := a.Refresh(t.Context(), tg)
			if v.Enforced || v.Attribution || b.installed != 0 || v.Reason == "" {
				t.Fatalf("unsafe coverage: %+v", v)
			}
		})
	}
	a, b, _ := startFixture(t, true)
	tg := target()
	if !a.Refresh(t.Context(), tg).Enforced {
		t.Fatal("first target failed")
	}
	tg.Ref += "-other"
	v := a.Refresh(t.Context(), tg)
	if v.Enforced || a.View(target().Ref).Enforced || b.installed != 1 {
		t.Fatal("shared namespace armed two targets")
	}
}
func TestObserveIntentDriftExpiryAndBoundedConsumer(t *testing.T) {
	a, b, _ := startFixture(t, false)
	tg := target()
	v := a.Refresh(t.Context(), tg)
	if v.Enforced || v.Attribution || !v.Conntrack || b.installed != 0 {
		t.Fatalf("observe mode enforced intent: %+v", v)
	}
	a2, b2, _ := startFixture(t, true)
	v = a2.Refresh(t.Context(), tg)
	b2.mu.Lock()
	b2.drift = true
	b2.mu.Unlock()
	v = a2.Refresh(t.Context(), tg)
	if v.Enforced || v.Attribution || !strings.Contains(v.Reason, "drift") || b2.removed != 0 {
		t.Fatalf("drift overwrote policy: %+v", v)
	}
	b2.mu.Lock()
	b2.drift = false
	b2.mu.Unlock()
	if err := a2.Forget(t.Context(), tg.Ref); err != nil {
		t.Fatal(err)
	}
	v = a2.Refresh(t.Context(), tg)
	a2.mu.Lock()
	a2.entries[tg.Ref].view.ValidUntil = time.Now().Add(-time.Second)
	a2.mu.Unlock()
	if a2.View(tg.Ref).Enforced {
		t.Fatal("expired proof claimed enforcement")
	}
	a2.expire(t.Context())
	if len(b2.plans) != 0 {
		t.Fatal("expired table remained")
	}
	// Holding the lifecycle gate cannot block consumer proof lookup.
	a2.gate <- struct{}{}
	defer func() { <-a2.gate }()
	ctx, cancel := context.WithTimeout(t.Context(), LookupTimeout)
	defer cancel()
	began := time.Now()
	if p := a2.Proof(ctx, source.Observation{}); p != nil || time.Since(began) > 100*time.Millisecond {
		t.Fatal("lookup waited for lifecycle work")
	}
}
func TestWitnessFailureRollsBackWithoutEnforcementClaim(t *testing.T) {
	a, b, _ := startFixture(t, true)
	b.witnessError = errors.New("packet injection failed")
	v := a.Refresh(t.Context(), target())
	if v.Enforced || v.Attribution || b.installed != 1 || b.removed != 1 {
		t.Fatalf("unsafe failed probe: %+v", v)
	}
}

// Exercise the emitted policy's ordering for public, host, LAN, metadata and
// port exceptions. This intentionally understands only the generated matcher
// subset and fails on unknown expressions rather than treating them as pass.
func verdict(t *testing.T, p Plan, dst string, port int) string {
	t.Helper()
	ip := netip.MustParseAddr(dst)
	proto := "ip6"
	if ip.Is4() {
		proto = "ip"
	}
	for _, o := range p.Objects {
		r, ok := o["rule"].(map[string]any)
		if !ok {
			continue
		}
		matched := true
		for _, expr := range r["expr"].([]object) {
			for op, v := range expr {
				switch op {
				case "match":
					m := v.(map[string]any)
					left := m["left"].(map[string]any)
					right := m["right"]
					if x, ok := left["meta"].(map[string]any); ok {
						if x["key"] != "protocol" {
							t.Fatal("unknown meta")
						}
						matched = matched && right == proto
					} else if x, ok := left["payload"].(map[string]any); ok {
						switch x["field"] {
						case "daddr":
							if x["protocol"] != proto {
								matched = false
								continue
							}
							switch r := right.(type) {
							case string:
								matched = matched && ip.String() == r
							case map[string]any:
								pr := r["prefix"].(map[string]any)
								matched = matched && netip.MustParsePrefix(fmt.Sprintf("%s/%d", pr["addr"], pr["len"])).Contains(ip)
							default:
								t.Fatal("unknown address")
							}
						case "dport":
							matched = matched && x["protocol"] == "tcp" && right == port
						case "saddr", "type", "hoplimit":
							matched = false
						default:
							t.Fatal("unknown payload field")
						}
					} else {
						t.Fatal("unknown match")
					}
				case "accept", "drop":
					if matched {
						return op
					}
				case "counter", "log":
				default:
					t.Fatal("unknown statement")
				}
			}
		}
	}
	return "drop"
}
func TestDestinationPolicyAndNumericValidation(t *testing.T) {
	b := newFake()
	tg := target()
	p, err := Compile("sady_net_test", b.mapping, tg.Policy, 1234)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		ip   string
		port int
		want string
	}{{"8.8.8.8", 443, "accept"}, {"192.168.1.7", 443, "drop"}, {"192.168.2.8", 443, "accept"}, {"192.168.2.8", 80, "drop"}, {"169.254.169.254", 80, "drop"}, {"10.0.0.1", 80, "drop"}, {"100.100.100.200", 80, "drop"}, {"2001:4860:4860::8888", 443, "accept"}, {"fe80::1", 80, "drop"}, {"fd00::1", 80, "drop"}, {"2001:db8::1", 80, "drop"}} {
		if got := verdict(t, p, c.ip, c.port); got != c.want {
			t.Errorf("%s:%d=%s want %s", c.ip, c.port, got, c.want)
		}
	}
	for _, entry := range []string{"dns", "example.org", "1.2.3.4; flush ruleset", "tcp://example.org:443", "udp://1.1.1.1:99999"} {
		_, err := Compile("sady_net_test", b.mapping, spec.Network{AllowedEgress: []string{entry}}, 1234)
		if err == nil {
			t.Errorf("accepted unsupported policy %q", entry)
		}
	}
}
