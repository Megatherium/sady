// Package network measures packet boundaries independently of process attribution.
// A Podman network mode or workload allowlist alone supplies no enforcement proof.
package network

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/sloth/sady/internal/spec"
)

type object = map[string]any
type Plan struct {
	Table   string
	Objects []object
}

// Conservative category: every IANA special-purpose allocation is excluded,
// including globally reachable services and deprecated transition mechanisms.
// More-specific registry entries are covered by their parent exclusions.
// Registry revision 2025-10-09, checked 2026-10-14; CSV snapshots in testdata
// assert full-prefix coverage. Update both snapshots and lists together.
// https://www.iana.org/assignments/iana-ipv4-special-registry/
// https://www.iana.org/assignments/iana-ipv6-special-registry/
// Additional exclusions cover multicast and legacy IPv4-compatible IPv6.
var special4 = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
	"192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24", "192.168.0.0/16",
	"192.175.48.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
	"224.0.0.0/4", "240.0.0.0/4",
}
var special6 = []string{
	"::/96", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
	"100::/64", "100:0:0:1::/64", "2001::/23", "2001:db8::/32",
	"2002::/16", "2620:4f:8000::/48", "3fff::/20", "5f00::/16",
	"fc00::/7", "fe80::/10", "ff00::/8",
}

func payload(protocol, field string) object {
	return object{"payload": object{"protocol": protocol, "field": field}}
}
func match(left, right any) object {
	return object{"match": object{"op": "==", "left": left, "right": right}}
}
func prefix(s string) any {
	p := netip.MustParsePrefix(s).Masked()
	if p.Bits() == p.Addr().BitLen() {
		return p.Addr().String()
	}
	return object{"prefix": object{"addr": p.Addr().String(), "len": p.Bits()}}
}
func destination(p netip.Prefix) object {
	proto := "ip6"
	if p.Addr().Is4() {
		proto = "ip"
	}
	return match(payload(proto, "daddr"), prefix(p.String()))
}

// Compile accepts numeric destinations, internet, and explicitly configured
// numeric DNS servers. No resolver or shell interprets workload policy strings.
func Compile(table string, m Mapping, policy spec.Network, group uint16) (Plan, error) {
	if len(policy.AllowedEgress) > 128 || len(policy.DNS) > 16 || len(m.HostIPs) > 256 {
		return Plan{}, errors.New("network policy/address limit reached")
	}
	p := Plan{Table: table, Objects: []object{
		{"table": object{"family": "netdev", "name": table}},
		{"chain": object{"family": "netdev", "table": table, "name": "egress", "type": "filter", "hook": "ingress", "prio": -500, "dev": m.HostDevice, "policy": "drop"}},
	}}
	rule := func(label string, expr ...object) {
		p.Objects = append(p.Objects, object{"rule": object{"family": "netdev", "table": table, "chain": "egress", "comment": "sady-network-v1:" + label, "expr": expr}})
	}
	drop := func(label string, expr ...object) {
		expr = append(expr, object{"counter": nil}, object{"log": object{"prefix": table + ":d", "group": group, "snaplen": 128, "queue-threshold": 1}}, object{"drop": nil})
		rule(label, expr...)
	}
	// The generated witness has no path beyond this early terminal drop. It
	// validates the actual peer -> hook -> counter -> NFLOG path without DNS,
	// ARP, routing or a connection to any host service.
	rule("witness", match(payload("ether", "saddr"), witnessMAC), match(payload("ip", "daddr"), "198.18.0.254"), match(payload("udp", "dport"), 9), object{"counter": nil}, object{"log": object{"prefix": table + ":w", "group": group, "snaplen": 128, "queue-threshold": 1}}, object{"drop": nil})
	rule("arp", match(object{"meta": object{"key": "protocol"}}, "arp"), object{"accept": nil})
	// Necessary IPv6 neighbor discovery only; all other link-local IP follows policy.
	for _, typ := range []string{"nd-neighbor-solicit", "nd-neighbor-advert"} {
		rule("nd", match(payload("ip6", "hoplimit"), 255), match(payload("icmpv6", "type"), typ), object{"accept": nil})
	}
	if policy.DisallowHostAccess {
		for _, a := range m.HostIPs {
			drop("host", destination(netip.PrefixFrom(a, a.BitLen())))
		}
	}
	internet := false
	for _, entry := range policy.AllowedEgress {
		if entry == "internet" {
			internet = true
			continue
		}
		if entry == "dns" {
			if len(policy.DNS) == 0 {
				return Plan{}, errors.New("dns egress requires explicit numeric network.dns servers")
			}
			for _, server := range policy.DNS {
				a, err := netip.ParseAddr(server)
				if err != nil || a.Is4In6() {
					return Plan{}, fmt.Errorf("DNS server must be a numeric IP: %q", server)
				}
				for _, proto := range []string{"udp", "tcp"} {
					rule("dns", destination(netip.PrefixFrom(a, a.BitLen())), match(payload(proto, "dport"), 53), object{"accept": nil})
				}
			}
			continue
		}
		a, proto, port, err := parseDestination(entry)
		if err != nil {
			return Plan{}, err
		}
		expr := []object{destination(a)}
		if proto != "" {
			expr = append(expr, match(payload(proto, "dport"), port))
		}
		rule("allow", append(expr, object{"accept": nil})...)
	}
	if internet {
		for _, entry := range append(append([]string{}, special4...), special6...) {
			drop("non-public", destination(netip.MustParsePrefix(entry)))
		}
		// IPv6 global unicast is the only positive internet category. IPv4
		// is accepted after its explicit non-public exclusions above.
		rule("internet4", match(object{"meta": object{"key": "protocol"}}, "ip"), object{"accept": nil})
		rule("internet6", destination(netip.MustParsePrefix("2000::/3")), object{"accept": nil})
	}
	drop("default") // Includes VLAN/encapsulation/unknown L2 traffic, never a bypass.
	return p, nil
}

func parseDestination(s string) (netip.Prefix, string, int, error) {
	proto, port := "", 0
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || (u.Scheme != "tcp" && u.Scheme != "udp") || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return netip.Prefix{}, "", 0, fmt.Errorf("unsupported egress destination %q", s)
		}
		proto = u.Scheme
		port, err = strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return netip.Prefix{}, "", 0, fmt.Errorf("invalid egress port %q", s)
		}
		s = u.Hostname()
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, e := netip.ParseAddr(s)
		if e == nil {
			p = netip.PrefixFrom(a, a.BitLen())
			err = nil
		}
	}
	if err != nil || p.Addr().Is4In6() {
		return netip.Prefix{}, "", 0, fmt.Errorf("egress destination must be numeric IP/CIDR or tcp/udp URL: %q", s)
	}
	return p.Masked(), proto, port, nil
}

func (p Plan) Input() []byte {
	commands := make([]object, 0, len(p.Objects))
	for i, o := range p.Objects {
		verb := "add"
		if i == 0 {
			verb = "create"
		}
		commands = append(commands, object{verb: o})
	}
	b, _ := json.Marshal(object{"nftables": commands})
	return b
}

// Canonical drops only handles and mutable anonymous counter values. Extra
// rules, sets, changed hook/device/priority, flags and verdicts remain visible.
func canonical(raw []byte) ([]byte, error) {
	var doc struct {
		Objects []object `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var objects []object
	for _, o := range doc.Objects {
		if _, ok := o["metainfo"]; ok {
			continue
		}
		if len(o) != 1 {
			return nil, errors.New("invalid nft object")
		}
		for kind, v := range o {
			obj, ok := v.(map[string]any)
			if !ok {
				return nil, errors.New("invalid nft object body")
			}
			delete(obj, "handle")
			if kind == "rule" {
				if expr, ok := obj["expr"].([]any); ok {
					for _, e := range expr {
						if st, ok := e.(map[string]any); ok {
							if counter, ok := st["counter"].(map[string]any); ok {
								delete(counter, "packets")
								delete(counter, "bytes")
								if len(counter) == 0 {
									st["counter"] = nil
								}
							}
						}
					}
				}
			}
		}
		objects = append(objects, o)
	}
	return json.Marshal(objects)
}
func (p Plan) Canonical() []byte {
	b, _ := json.Marshal(object{"nftables": p.Objects})
	b, _ = canonical(b)
	return b
}
