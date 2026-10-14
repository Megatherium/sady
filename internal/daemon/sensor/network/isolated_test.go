//go:build linux

package network

import (
	"bytes"
	"context"
	"encoding/binary"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestNativePolicyInIsolatedNamespace(t *testing.T) {
	if os.Getenv("SADY_TEST_NETWORK_POLICY") != "1" {
		t.Skip("run in an isolated user/network namespace with SADY_TEST_NETWORK_POLICY=1")
	}
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	host := os.Getenv("SADY_TEST_HOST_NETNS")
	if host == "" || ns == host {
		t.Fatal("fixture requires a separate network namespace")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	run := func(ctx context.Context, name string, input []byte, files []*os.File, args ...string) ([]byte, error) {
		c := exec.CommandContext(ctx, "/usr/bin/"+name, args...)
		c.Stdin = bytes.NewReader(input)
		c.ExtraFiles = files
		c.WaitDelay = 100 * time.Millisecond
		out, err := c.CombinedOutput()
		if err != nil {
			t.Logf("%s: %s", name, out)
		}
		return out, err
	}
	if _, err := run(ctx, "ip", nil, nil, "link", "add", "sady-fixture", "type", "veth", "peer", "name", "sady-peer"); err != nil {
		t.Fatal(err)
	}
	defer run(context.Background(), "ip", nil, nil, "link", "delete", "sady-fixture")
	for _, name := range []string{"sady-fixture", "sady-peer"} {
		if _, err := run(ctx, "ip", nil, nil, "link", "set", name, "up"); err != nil {
			t.Fatal(err)
		}
	}
	transport, group, err := openNFLOG(ctx, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	m := newFake().mapping
	m.HostDevice = "sady-fixture"
	p, err := Compile("sady_net_fixture", m, target().Policy, group)
	if err != nil {
		t.Fatal(err)
	}
	b := &nativeBackend{run: run}
	if err := b.Install(ctx, p); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := b.Remove(context.Background(), p); err != nil {
			t.Error(err)
		}
	}()
	raw, err := b.Snapshot(ctx, p.Table)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := canonical(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(actual, p.Canonical()) {
		t.Fatalf("native kernel readback differs\nactual: %s\nexpected: %s", actual, p.Canonical())
	}
	hostLink, err := net.InterfaceByName("sady-fixture")
	if err != nil {
		t.Fatal(err)
	}
	peerLink, err := net.InterfaceByName("sady-peer")
	if err != nil {
		t.Fatal(err)
	}
	for i, destination := range []string{"198.18.0.254", "192.168.1.7", "10.1.2.3", "169.254.169.254"} {
		frame := witnessFrame(hostLink.HardwareAddr)
		if i > 0 {
			frame[6] = 4
		}
		addr := netip.MustParseAddr(destination).As4()
		copy(frame[30:], addr[:])
		frame[24] = 0
		frame[25] = 0
		var sum uint32
		for n := 14; n < 34; n += 2 {
			sum += uint32(binary.BigEndian.Uint16(frame[n:]))
		}
		for sum > 0xffff {
			sum = (sum & 0xffff) + (sum >> 16)
		}
		binary.BigEndian.PutUint16(frame[24:], ^uint16(sum))
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_IP)))
		if err != nil {
			t.Fatal(err)
		}
		err = unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: peerLink.Index, Protocol: htons(unix.ETH_P_IP), Halen: 6})
		unix.Close(fd)
		if err != nil {
			t.Fatal(err)
		}
		packets, err := transport.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		suffix := ":d"
		if i == 0 {
			suffix = ":w"
		}
		if len(packets) != 1 || packets[0].Tag != p.Table+suffix || packets[0].Index != hostLink.Index || packets[0].Destination.String() != destination || !packets[0].HasSequence || packets[0].Sequence != uint32(i) || packets[0].At.IsZero() {
			t.Fatalf("native packet evidence failed: %+v", packets)
		}
		if delta := time.Since(packets[0].At); delta < -time.Second || delta > time.Second {
			t.Fatalf("NFLOG timestamp is not wall time: %s", packets[0].At)
		}
	}
}
