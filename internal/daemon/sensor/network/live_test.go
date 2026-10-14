//go:build linux

package network

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/hostproc"
	"github.com/sloth/sady/internal/spec"
	"golang.org/x/sys/unix"
)

// Explicitly opt in on a disposable host. The fixture only creates its own
// veth and tables. A second, terminal ingress guard prevents probe packets
// from reaching host routing even if the policy under test accepts them.
func TestNativeNetworkOnLiveHost(t *testing.T) {
	if os.Getenv("SADY_TEST_NETWORK") != "1" {
		t.Skip("set SADY_TEST_NETWORK=1 on a disposable privileged Linux host")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	b := &nativeBackend{}
	if err := b.Probe(ctx, true); err != nil {
		t.Skipf("network privileges/mechanisms unavailable: %v", err)
	}
	unshare, err := binaryPath("unshare")
	if err != nil {
		t.Fatal(err)
	}
	sleep, err := binaryPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, unshare, "--net", "--", sleep, "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { child.Process.Kill(); child.Wait() }()
	var init hostproc.Identity
	for attempt := 0; attempt < 100; attempt++ {
		id, e := (hostproc.Reader{}).Identity(child.Process.Pid)
		if e == nil {
			ns, e := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", id.PID))
			host, _ := os.Readlink("/proc/self/ns/net")
			if e == nil && ns != host {
				init = id
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	if init.StartTicks == 0 {
		t.Fatal("child did not enter its isolated namespace")
	}
	var nonce [4]byte
	rand.Read(nonce[:])
	suffix := hex.EncodeToString(nonce[:])
	hostName, peerName := "sdyh"+suffix, "sdyp"+suffix
	if _, err := command(ctx, "ip", nil, nil, "link", "add", hostName, "type", "veth", "peer", "name", peerName); err != nil {
		t.Fatal(err)
	}
	defer func() {
		clean, done := context.WithTimeout(context.Background(), time.Second)
		defer done()
		if _, err := command(clean, "ip", nil, nil, "link", "delete", hostName); err != nil {
			t.Error(err)
		}
	}()
	for _, args := range [][]string{{"link", "set", peerName, "netns", fmt.Sprint(init.PID)}, {"link", "set", hostName, "up"}} {
		if _, err := command(ctx, "ip", nil, nil, args...); err != nil {
			t.Fatal(err)
		}
	}
	ip, _ := binaryPath("ip")
	if _, err := command(ctx, "nsenter", nil, nil, "--target", fmt.Sprint(init.PID), "--net", "--", ip, "link", "set", peerName, "up"); err != nil {
		t.Fatal(err)
	}
	tg := Target{Ref: "live/store/container/launch/time", StoreKind: "rootful", Mode: "bridge", Init: init, Policy: spec.Network{DisallowHostAccess: true, AllowedEgress: []string{"internet"}}}
	m, err := b.Measure(ctx, tg)
	if err != nil {
		t.Fatal(err)
	}
	guard := Plan{Table: "sady_fixture_" + suffix, Objects: []object{{"table": object{"family": "netdev", "name": "sady_fixture_" + suffix}}, {"chain": object{"family": "netdev", "table": "sady_fixture_" + suffix, "name": "guard", "type": "filter", "hook": "ingress", "prio": -400, "dev": hostName, "policy": "drop"}}}}
	if err := b.Install(ctx, guard); err != nil {
		t.Fatal(err)
	}
	defer func() {
		clean, done := context.WithTimeout(context.Background(), time.Second)
		defer done()
		if err := b.Remove(clean, guard); err != nil {
			t.Error(err)
		}
	}()
	a := NewWithBackend(b, true)
	observations := make(chan source.Observation, 32)
	if _, err := a.Start(ctx, func(o source.Observation) bool {
		select {
		case observations <- o:
			return true
		default:
			return false
		}
	}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		clean, done := context.WithTimeout(context.Background(), 2*time.Second)
		defer done()
		if err := a.Stop(clean); err != nil {
			t.Error(err)
		}
	}()
	v := a.Refresh(ctx, tg)
	if !v.Enforced || !v.Attribution {
		t.Fatalf("real peer/readback/NFLOG witness failed: %+v", v)
	}
	f, _, err := pin(tg)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	mac, err := net.ParseMAC(m.HostMAC)
	if err != nil {
		t.Fatal(err)
	}
	for _, dst := range []string{"192.168.1.7", "10.1.2.3", "169.254.169.254"} {
		frame := witnessFrame(mac)
		frame[6] = 4 // Ordinary probe cannot match the witness MAC.
		addr := netip.MustParseAddr(dst).As4()
		copy(frame[30:], addr[:])
		frame[24] = 0
		frame[25] = 0
		var sum uint32
		for i := 14; i < 34; i += 2 {
			sum += uint32(frame[i])<<8 | uint32(frame[i+1])
		}
		for sum > 0xffff {
			sum = (sum & 0xffff) + (sum >> 16)
		}
		frame[24] = byte(^uint16(sum) >> 8)
		frame[25] = byte(^uint16(sum))
		if err := inNamespace(ctx, f, func() error {
			fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_IP)))
			if err != nil {
				return err
			}
			defer unix.Close(fd)
			return unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: m.PeerIndex, Protocol: htons(unix.ETH_P_IP), Halen: 6})
		}); err != nil {
			t.Fatal(err)
		}
		select {
		case o := <-observations:
			if o.Kind != "network.egress" || o.Payload["destination_ip"] != dst || a.Proof(ctx, o) == nil {
				t.Fatalf("real denied packet proof failed: %+v", o)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}
