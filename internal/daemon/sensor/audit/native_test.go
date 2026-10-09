//go:build linux

package audit

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
	"golang.org/x/sys/unix"
)

func TestNativeAuditDatagramTrustBoundsAndOverflow(t *testing.T) {
	wire := make([]byte, unix.NLMSG_HDRLEN)
	binary.NativeEndian.PutUint32(wire, uint32(len(wire)))
	binary.NativeEndian.PutUint16(wire[4:], avcRecord)
	kernel := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if messages, err := datagram(wire, 0, kernel); err != nil || len(messages) != 1 {
		t.Fatalf("kernel record rejected: %v", err)
	}
	if _, err := datagram(wire, 0, &unix.SockaddrNetlink{Pid: 123}); err == nil {
		t.Fatal("userspace sender trusted as kernel")
	}
	if _, err := datagram(wire, unix.MSG_TRUNC, kernel); err == nil {
		t.Fatal("truncation accepted")
	}
	if _, err := datagram(wire[:3], 0, kernel); err == nil {
		t.Fatal("partial netlink header accepted")
	}
	var flood []byte
	for range 257 {
		flood = append(flood, wire...)
	}
	if _, err := datagram(flood, 0, kernel); err == nil {
		t.Fatal("message count unbounded")
	}
	binary.NativeEndian.PutUint16(wire[4:], unix.NLMSG_OVERRUN)
	if _, err := datagram(wire, 0, kernel); !errors.Is(err, unix.ENOBUFS) {
		t.Fatal("kernel overrun not reported")
	}
}

func TestNativeAuditManagementLockExclusionAndFileTrust(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	owner := uint32(os.Getuid())
	unlock, err := managementLock(t.Context(), dir, owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := managementLock(t.Context(), dir, owner); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("second independent manager acquired flock: %v", err)
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	// Closing the manager fd (also done on process exit) permits recovery.
	unlock, err = managementLock(t.Context(), dir, owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(dir, "sady-audit.lock")
	if err := os.Chmod(lock, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := managementLock(t.Context(), dir, owner); err == nil {
		t.Fatal("writable lock inode accepted")
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "operator"), lock); err != nil {
		t.Fatal(err)
	}
	if _, err := managementLock(t.Context(), dir, owner); err == nil {
		t.Fatal("symlink lock accepted")
	}
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err := managementLock(t.Context(), dir, owner); err == nil {
		t.Fatal("untrusted lock directory accepted")
	}
}
func TestNativeAuditMulticastWitness(t *testing.T) {
	if os.Getenv("SADY_TEST_AUDIT") != "1" {
		t.Skip("requires audit capabilities on a disposable live Linux host")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	b := nativeBackend{}
	before, err := b.Probe(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	a := New(false)
	if activation, err := a.Start(ctx, func(o source.Observation) bool { return true }); err != nil || activation.Evidence == "" {
		t.Fatalf("live audit witness: %+v %v", activation, err)
	}
	defer func() {
		stop, done := context.WithTimeout(context.Background(), time.Second)
		defer done()
		if err := a.Stop(stop); err != nil {
			t.Error(err)
		}
	}()
	if h, err := a.Health(ctx); err != nil || !h.Healthy {
		t.Fatalf("live health: %+v %v", h, err)
	}
	if err := a.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	after, err := b.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rulesDigest(before.Rules) != rulesDigest(after.Rules) || before.PID != after.PID || before.Enabled != after.Enabled {
		t.Fatal("observe mode changed operator audit state/rules")
	}
}
