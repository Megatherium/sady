//go:build linux

package network

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func nflogFixture() []byte {
	b := make([]byte, 4)
	b[0] = 5
	index := make([]byte, 4)
	binary.BigEndian.PutUint32(index, 42)
	seq := make([]byte, 4)
	binary.BigEndian.PutUint32(seq, 12)
	timestamp := make([]byte, 16)
	binary.BigEndian.PutUint64(timestamp, 1000)
	binary.BigEndian.PutUint64(timestamp[8:], 1234)
	for _, a := range [][]byte{attr(4, index), attr(12, seq), attr(3, timestamp), attr(10, []byte("owned:d\x00")), attr(9, witnessFrame([]byte{2, 1, 2, 3, 4, 5})[14:])} {
		b = append(b, a...)
	}
	return b
}
func TestNFLOGFieldsAndMalformedRecords(t *testing.T) {
	p, err := decodePacket(nflogFixture())
	if err != nil {
		t.Fatal(err)
	}
	if p.Tag != "owned:d" || p.Index != 42 || !p.HasSequence || p.Sequence != 12 || p.At != time.Unix(1000, 1234000) || p.Protocol != "udp" || p.DestinationPort != 9 || p.Destination != netip.MustParseAddr("198.18.0.254") {
		t.Fatalf("bad NFLOG decode: %+v", p)
	}
	for _, raw := range [][]byte{nil, nflogFixture()[:5], append(nflogFixture(), attr(4, []byte{0, 0, 0, 42})...), append(nflogFixture(), []byte{0, 0, 0, 0}...)} {
		if _, err := decodePacket(raw); err == nil {
			t.Fatal("accepted malformed NFLOG record")
		}
	}
	// Header copy is bounded and noninitial IPv4 fragments never acquire
	// fabricated transport ports from their arbitrary payload bytes.
	f := witnessFrame([]byte{2, 1, 2, 3, 4, 5})[14:]
	f[7] = 1
	var fragmented Packet
	packetFields(&fragmented, f)
	if fragmented.DestinationPort != 0 {
		t.Fatal("fragment acquired a port")
	}
}
func TestConntrackOriginalTupleAndBounds(t *testing.T) {
	raw := []byte("ipv4 2 tcp 6 30 ESTABLISHED src=10.88.0.2 dst=169.254.169.254 sport=6000 dport=80 src=169.254.169.254 dst=192.168.1.7 sport=80 dport=6000 [ASSURED]\n")
	flows, err := parseFlows(raw, newFake().mapping)
	if err != nil || len(flows) != 1 || flows[0].Source.String() != "10.88.0.2" || flows[0].Destination.String() != "169.254.169.254" || flows[0].DestinationPort != 80 {
		t.Fatalf("lost original tuple: %+v %v", flows, err)
	}
	if _, err := parseFlows(bytes.Repeat(raw, 129), newFake().mapping); err == nil {
		t.Fatal("unbounded flow sample")
	}
}
func TestRuleReadbackRetainsOperatorChanges(t *testing.T) {
	p, err := Compile("owned", newFake().mapping, target().Policy, 1234)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(object{"nftables": p.Objects})
	var d struct {
		Objects []object `json:"nftables"`
	}
	json.Unmarshal(raw, &d)
	for _, o := range d.Objects {
		for _, value := range o {
			body := value.(map[string]any)
			body["handle"] = 99
			if expr, ok := body["expr"].([]any); ok {
				for _, s := range expr {
					stmt := s.(map[string]any)
					if _, ok := stmt["counter"]; ok {
						stmt["counter"] = object{"packets": 3, "bytes": 99}
					}
				}
			}
		}
	}
	readback, _ := json.Marshal(object{"nftables": d.Objects})
	actual, err := canonical(readback)
	if err != nil || !bytes.Equal(actual, p.Canonical()) {
		t.Fatalf("counter activity changed policy: %v", err)
	}
	changed := []byte(strings.Replace(string(readback), `"packets":3,"bytes":99`, `"name":"operator"`, 1))
	// JSON key ordering is not assumed for this mutation.
	changed = bytes.ReplaceAll(changed, []byte(`{"bytes":99,"packets":3}`), []byte(`"operator_counter"`))
	actual, err = canonical(changed)
	if err != nil || bytes.Equal(actual, p.Canonical()) {
		t.Fatal("named operator counter was erased by normalization")
	}
}
