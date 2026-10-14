//go:build linux

package network

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sloth/sady/internal/hostproc"
	"golang.org/x/sys/unix"
)

type nativeBackend struct {
	mu    sync.Mutex
	owned map[string]uint64
	// Tests can run the exact nft transaction/readback in an isolated user
	// namespace, where host-root executable UIDs are deliberately unmapped.
	run func(context.Context, string, []byte, []*os.File, ...string) ([]byte, error)
}

func (b *nativeBackend) execute(ctx context.Context, name string, input []byte, files []*os.File, args ...string) ([]byte, error) {
	if b.run != nil {
		return b.run(ctx, name, input, files, args...)
	}
	return command(ctx, name, input, files, args...)
}

type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 2<<20 {
		return 0, errors.New("network command output limit reached")
	}
	return b.Buffer.Write(p)
}
func binaryPath(name string) (string, error) {
	for _, dir := range []string{"/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/"} {
		path := dir + name
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
			return "", fmt.Errorf("%s must be root-owned and not writable by other users", path)
		}
		return path, nil
	}
	return "", fmt.Errorf("%s is unavailable", name)
}
func command(ctx context.Context, name string, input []byte, files []*os.File, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	path, err := binaryPath(name)
	if err != nil {
		return nil, err
	}
	c := exec.CommandContext(ctx, path, args...)
	c.Stdin = bytes.NewReader(input)
	c.ExtraFiles = files
	c.WaitDelay = 100 * time.Millisecond
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	var out, stderr limitedBuffer
	c.Stdout = &out
	c.Stderr = &stderr
	if err := c.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w: %.512s", name, errors.Join(err, ctx.Err()), stderr.String())
	}
	return out.Bytes(), nil
}
func (*nativeBackend) Probe(ctx context.Context, manage bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return err
	}
	host, err := os.Readlink("/proc/1/ns/net")
	if err != nil || self != host {
		return errors.New("network adapter requires the host network namespace")
	}
	for _, name := range []string{"ip", "nsenter"} {
		if _, err := binaryPath(name); err != nil {
			return err
		}
	}
	if manage {
		var h = unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
		var d [2]unix.CapUserData
		if err := unix.Capget(&h, &d[0]); err != nil {
			return err
		}
		caps := uint64(d[0].Effective) | uint64(d[1].Effective)<<32
		for _, cap := range []uint{unix.CAP_NET_ADMIN, unix.CAP_NET_RAW, unix.CAP_SYS_ADMIN} {
			if caps&(uint64(1)<<cap) == 0 {
				return errors.New("managed network rules require host CAP_NET_ADMIN, CAP_NET_RAW and CAP_SYS_ADMIN")
			}
		}
		_, err := command(ctx, "nft", nil, nil, "-j", "list", "tables")
		return err
	}
	return nil
}

type link struct {
	Index int    `json:"ifindex"`
	Name  string `json:"ifname"`
	Peer  int    `json:"link_index"`
	MAC   string `json:"address"`
	Info  struct {
		Kind string `json:"info_kind"`
	} `json:"linkinfo"`
	Addresses []struct {
		Local string `json:"local"`
	} `json:"addr_info"`
}

func links(raw []byte) ([]link, error) {
	var v []link
	err := json.Unmarshal(raw, &v)
	if len(v) > 256 {
		return nil, errors.New("network link count limit reached")
	}
	return v, err
}
func pin(t Target) (*os.File, uint64, error) {
	r := hostproc.Reader{}
	id, err := r.Identity(t.Init.PID)
	if err != nil || !t.Init.Same(id) {
		return nil, 0, errors.New("target init incarnation is unverified")
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/ns/net", t.Init.PID))
	if err != nil {
		return nil, 0, err
	}
	var st unix.Stat_t
	err = unix.Fstat(int(f.Fd()), &st)
	after, e := r.Identity(t.Init.PID)
	if err != nil || e != nil || !after.Same(t.Init) {
		f.Close()
		return nil, 0, errors.New("target changed while pinning network namespace")
	}
	return f, st.Ino, nil
}
func (*nativeBackend) Measure(ctx context.Context, t Target) (Mapping, error) {
	f, ns, err := pin(t)
	if err != nil {
		return Mapping{}, err
	}
	defer f.Close()
	var hostNS unix.Stat_t
	if err := unix.Stat("/proc/self/ns/net", &hostNS); err != nil || hostNS.Ino == ns {
		return Mapping{}, errors.New("target shares the host network namespace")
	}
	ip, err := binaryPath("ip")
	if err != nil {
		return Mapping{}, err
	}
	raw, err := command(ctx, "nsenter", nil, []*os.File{f}, "--net=/proc/self/fd/3", "--", ip, "-j", "-d", "address", "show")
	if err != nil {
		return Mapping{}, err
	}
	inside, err := links(raw)
	if err != nil {
		return Mapping{}, err
	}
	raw, err = command(ctx, "ip", nil, nil, "-j", "-d", "address", "show")
	if err != nil {
		return Mapping{}, err
	}
	outside, err := links(raw)
	if err != nil {
		return Mapping{}, err
	}
	m := Mapping{Namespace: ns}
	paths := 0
	for _, l := range inside {
		if l.Name == "lo" {
			continue
		}
		// All non-loopback paths must be exactly this exclusive veth path.
		// Unknown/down extra interfaces are not silently excluded.
		if l.Info.Kind != "veth" || l.Peer <= 0 {
			return Mapping{}, errors.New("target has an unsupported non-veth network path")
		}
		for _, h := range outside {
			if h.Index == l.Peer && h.Peer == l.Index && h.Info.Kind == "veth" {
				paths++
				m.HostIndex = h.Index
				m.PeerIndex = l.Index
				m.HostDevice = h.Name
				m.HostMAC = h.MAC
				for _, addr := range l.Addresses {
					ip, e := netip.ParseAddr(addr.Local)
					if e != nil {
						return Mapping{}, e
					}
					m.TargetIPs = append(m.TargetIPs, ip)
				}
			}
		}
	}
	if paths != 1 || len(inside) != 2 {
		return Mapping{}, errors.New("target needs exactly one reciprocal host veth peer and loopback")
	}
	for _, h := range outside {
		for _, a := range h.Addresses {
			ip, e := netip.ParseAddr(a.Local)
			if e != nil {
				return Mapping{}, e
			}
			m.HostIPs = append(m.HostIPs, ip)
		}
	}
	if len(m.HostIPs) > 256 || len(m.TargetIPs) > 32 {
		return Mapping{}, errors.New("network address count limit reached")
	}
	sort.Slice(m.HostIPs, func(i, j int) bool { return m.HostIPs[i].Less(m.HostIPs[j]) })
	sort.Slice(m.TargetIPs, func(i, j int) bool { return m.TargetIPs[i].Less(m.TargetIPs[j]) })
	after, nsAfter, err := pin(t)
	if err != nil {
		return Mapping{}, err
	}
	after.Close()
	if nsAfter != ns {
		return Mapping{}, errors.New("target network namespace changed during peer measurement")
	}
	return m, ctx.Err()
}
func (b *nativeBackend) Install(ctx context.Context, p Plan) error {
	raw, err := b.execute(ctx, "nft", p.Input(), nil, "-e", "-j", "-f", "-")
	if err != nil {
		return err
	}
	var doc struct {
		Objects []object `json:"nftables"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return err
	}
	for _, o := range doc.Objects {
		if added, ok := o["add"].(map[string]any); ok {
			o = added
		}
		if created, ok := o["create"].(map[string]any); ok {
			o = created
		}
		if table, ok := o["table"].(map[string]any); ok {
			if table["family"] != "netdev" || table["name"] != p.Table {
				return errors.New("installation echo does not identify the requested table")
			}
			handle, ok := table["handle"].(json.Number)
			// nft's create-table echo places the handle beside the table
			// object; ordinary list output places it inside that object.
			if !ok {
				handle, ok = o["handle"].(json.Number)
			}
			if ok {
				n, e := strconv.ParseUint(handle.String(), 10, 64)
				if e != nil || n == 0 {
					return errors.New("invalid kernel table handle")
				}
				b.mu.Lock()
				if b.owned == nil {
					b.owned = map[string]uint64{}
				}
				b.owned[p.Table] = n
				b.mu.Unlock()
				return nil
			}
		}
	}
	return errors.New("installed table lacks a kernel ownership handle")
}
func (b *nativeBackend) Snapshot(ctx context.Context, table string) ([]byte, error) {
	return b.execute(ctx, "nft", nil, nil, "-j", "list", "table", "netdev", table)
}
func (b *nativeBackend) Remove(ctx context.Context, p Plan) error {
	b.mu.Lock()
	handle, owned := b.owned[p.Table]
	b.mu.Unlock()
	if !owned {
		return errors.New("refusing to delete a table without its installation handle")
	}
	// A prior successful removal or an operator's deletion is already clean.
	// A same-name replacement is outside this installation's ownership.
	tables, err := b.execute(ctx, "nft", nil, nil, "-j", "list", "tables")
	if err != nil {
		return err
	}
	var inventory struct {
		Objects []object `json:"nftables"`
	}
	dec := json.NewDecoder(bytes.NewReader(tables))
	dec.UseNumber()
	if err := dec.Decode(&inventory); err != nil {
		return err
	}
	found := false
	for _, o := range inventory.Objects {
		if table, ok := o["table"].(map[string]any); ok && table["family"] == "netdev" {
			n, ok := table["handle"].(json.Number)
			if !ok {
				return errors.New("table inventory lacks handles")
			}
			value, e := strconv.ParseUint(n.String(), 10, 64)
			if e != nil {
				return e
			}
			if value == handle {
				if table["name"] != p.Table {
					return errors.New("installed table was renamed; preserve operator change")
				}
				found = true
			}
		}
	}
	if !found {
		b.mu.Lock()
		delete(b.owned, p.Table)
		b.mu.Unlock()
		return nil
	}
	// Delete the installed handle, never a replacement under the same name.
	// Rules inserted by an operator in this table require manual reconciliation.
	raw, err := b.Snapshot(ctx, p.Table)
	if err != nil {
		return err
	}
	actual, err := canonical(raw)
	if err != nil || !bytes.Equal(actual, p.Canonical()) {
		return errors.New("owned table drifted; cleanup will preserve changed operator policy")
	}
	input, _ := json.Marshal(object{"nftables": []object{{"delete": object{"table": object{"family": "netdev", "handle": handle}}}}})
	_, err = b.execute(ctx, "nft", input, nil, "-j", "-f", "-")
	if err == nil {
		b.mu.Lock()
		delete(b.owned, p.Table)
		b.mu.Unlock()
	}
	return err
}

func (*nativeBackend) Conntrack(ctx context.Context, m Mapping) ([]Flow, error) {
	raw, err := command(ctx, "conntrack", nil, nil, "-L", "-o", "extended")
	if err != nil {
		return nil, fmt.Errorf("conntrack flow context unavailable: %w", err)
	}
	return parseFlows(raw, m)
}
func parseFlows(raw []byte, m Mapping) ([]Flow, error) {
	var flows []Flow
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		values := map[string]string{}
		proto := ""
		for _, s := range fields {
			if s == "tcp" || s == "udp" || s == "icmp" || s == "icmpv6" {
				proto = s
			}
			k, v, ok := strings.Cut(s, "=")
			if ok && values[k] == "" {
				values[k] = v
			}
		}
		src, err := netip.ParseAddr(values["src"])
		if err != nil {
			continue
		}
		match := false
		for _, ip := range m.TargetIPs {
			match = match || ip == src
		}
		if !match {
			continue
		}
		dst, err := netip.ParseAddr(values["dst"])
		if err != nil {
			return nil, err
		}
		sp, _ := strconv.ParseUint(values["sport"], 10, 16)
		dp, _ := strconv.ParseUint(values["dport"], 10, 16)
		flows = append(flows, Flow{Source: src, Destination: dst, Protocol: proto, SourcePort: uint16(sp), DestinationPort: uint16(dp)})
		if len(flows) > 128 {
			return nil, errors.New("target conntrack flow window exceeds 128; context is incomplete")
		}
	}
	return flows, nil
}

// Work on a dedicated locked OS thread, restored before reuse by the Go
// scheduler. On a failed restoration the locked goroutine exits and Go
// discards its thread. Namespace FDs are pinned across the whole operation.
func inNamespace(ctx context.Context, f *os.File, fn func() error) error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		original, err := os.Open("/proc/thread-self/ns/net")
		if err != nil {
			runtime.UnlockOSThread()
			done <- err
			return
		}
		defer original.Close()
		if err := unix.Setns(int(f.Fd()), unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			done <- err
			return
		}
		err = ctx.Err()
		if err == nil {
			err = fn()
		}
		if restore := unix.Setns(int(original.Fd()), unix.CLONE_NEWNET); restore != nil {
			done <- errors.Join(err, restore)
			return
		}
		runtime.UnlockOSThread()
		done <- err
	}()
	// The operation is only nonblocking socket/send syscalls, so always join
	// before its caller closes the pinned namespace file.
	return <-done
}
func (*nativeBackend) Witness(ctx context.Context, t Target, m Mapping) error {
	f, ns, err := pin(t)
	if err != nil {
		return err
	}
	defer f.Close()
	if ns != m.Namespace {
		return errors.New("witness namespace changed")
	}
	mac, err := net.ParseMAC(m.HostMAC)
	if err != nil || len(mac) != 6 {
		return errors.New("invalid peer MAC")
	}
	frame := witnessFrame(mac)
	return inNamespace(ctx, f, func() error {
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, int(htons(unix.ETH_P_IP)))
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: m.PeerIndex, Protocol: htons(unix.ETH_P_IP), Halen: 6, Addr: [8]byte{mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]}})
	})
}
func htons(n uint16) uint16 { return n<<8 | n>>8 }
func witnessFrame(dst []byte) []byte {
	f := make([]byte, 42)
	copy(f, dst)
	copy(f[6:], []byte{2, 0x53, 0x41, 0x44, 0x59, 1})
	binary.BigEndian.PutUint16(f[12:], unix.ETH_P_IP)
	ip := f[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], 28)
	ip[8] = 1
	ip[9] = 17
	copy(ip[12:], []byte{198, 18, 0, 253})
	copy(ip[16:], []byte{198, 18, 0, 254})
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(ip[10:], ^uint16(sum))
	binary.BigEndian.PutUint16(f[34:], 9)
	binary.BigEndian.PutUint16(f[36:], 9)
	binary.BigEndian.PutUint16(f[38:], 8)
	return f
}
