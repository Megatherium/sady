//go:build linux

package network

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type nativeTransport struct{ fd, lock int }

func managedLock() (int, error) {
	dir, err := unix.Open("/run", unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	defer unix.Close(dir)
	var st unix.Stat_t
	if err := unix.Fstat(dir, &st); err != nil || st.Uid != 0 || st.Mode&0022 != 0 {
		return -1, errors.New("network management requires a root-owned private /run directory")
	}
	fd, err := unix.Openat(dir, "sady-network.lock", unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return -1, err
	}
	if err := unix.Fstat(fd, &st); err != nil || st.Uid != 0 || st.Mode&0777 != 0600 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		unix.Close(fd)
		return -1, errors.New("network management lock must be a private root-owned regular file")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("another network manager holds the host lock: %w", err)
	}
	return fd, nil
}
func (b *nativeBackend) Open(ctx context.Context) (Transport, uint16, error) {
	lock, err := managedLock()
	if err != nil {
		return nil, 0, err
	}
	fail := func(err error) (Transport, uint16, error) { unix.Close(lock); return nil, 0, err }
	raw, err := command(ctx, "nft", nil, nil, "-j", "list", "tables")
	if err != nil {
		return fail(err)
	}
	var doc struct {
		Objects []object `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fail(err)
	}
	for _, o := range doc.Objects {
		if t, ok := o["table"].(map[string]any); ok && t["family"] == "netdev" {
			if name, ok := t["name"].(string); ok && strings.HasPrefix(name, "sady_net_") {
				return fail(fmt.Errorf("existing network table %s requires operator reconciliation after previous session; rules were preserved", name))
			}
		}
	}
	return openNFLOG(ctx, lock)
}

func openNFLOG(ctx context.Context, lock int) (Transport, uint16, error) {
	fail := func(err error) (Transport, uint16, error) {
		if lock >= 0 {
			unix.Close(lock)
		}
		return nil, 0, err
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_NETFILTER)
	if err != nil {
		return fail(err)
	}
	failSocket := func(err error) (Transport, uint16, error) { unix.Close(fd); return fail(err) }
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20); err != nil {
		return failSocket(err)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return failSocket(err)
	}
	var group uint16
	seq := uint32(1)
	for attempt := 0; attempt < 16; attempt++ {
		var n [2]byte
		if _, err := rand.Read(n[:]); err != nil {
			return failSocket(err)
		}
		group = 1024 + binary.BigEndian.Uint16(n[:])%64000
		err = config(ctx, fd, group, seq, attr(1, []byte{1}))
		seq++
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EBUSY) {
			return failSocket(err)
		}
	}
	if err != nil {
		return failSocket(err)
	}
	mode := make([]byte, 6)
	binary.BigEndian.PutUint32(mode, 128)
	mode[4] = 2
	flags := []byte{0, 1}
	threshold := []byte{0, 0, 0, 1}
	timeout := []byte{0, 0, 0, 1}
	if err := config(ctx, fd, group, seq, append(append(append(attr(2, mode), attr(6, flags)...), attr(5, threshold)...), attr(4, timeout)...)); err != nil {
		return failSocket(err)
	}
	return &nativeTransport{fd: fd, lock: lock}, group, nil
}
func attr(kind uint16, data []byte) []byte {
	n := 4 + len(data)
	b := make([]byte, (n+3)&^3)
	binary.NativeEndian.PutUint16(b, uint16(n))
	binary.NativeEndian.PutUint16(b[2:], kind)
	copy(b[4:], data)
	return b
}
func config(ctx context.Context, fd int, group uint16, seq uint32, attrs []byte) error {
	data := make([]byte, 20+len(attrs))
	binary.NativeEndian.PutUint32(data, uint32(len(data)))
	binary.NativeEndian.PutUint16(data[4:], 0x401)
	binary.NativeEndian.PutUint16(data[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	binary.NativeEndian.PutUint32(data[8:], seq)
	binary.BigEndian.PutUint16(data[18:], group)
	copy(data[20:], attrs)
	if err := unix.Sendto(fd, data, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	for {
		messages, err := receive(ctx, fd)
		if err != nil {
			return err
		}
		for _, m := range messages {
			if m.Header.Seq == seq && m.Header.Type == unix.NLMSG_ERROR {
				if len(m.Data) < 4 {
					return errors.New("short NFLOG acknowledgement")
				}
				code := int32(binary.NativeEndian.Uint32(m.Data))
				if code != 0 {
					return syscall.Errno(-code)
				}
				return nil
			}
		}
	}
}
func receive(ctx context.Context, fd int) ([]syscall.NetlinkMessage, error) {
	buf := make([]byte, 256<<10)
	for ctx.Err() == nil {
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(poll, 50)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			continue
		}
		n, _, flags, from, err := unix.Recvmsg(fd, buf, nil, unix.MSG_DONTWAIT)
		if errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if flags&unix.MSG_TRUNC != 0 {
			return nil, errors.New("NFLOG datagram truncated")
		}
		sender, ok := from.(*unix.SockaddrNetlink)
		if !ok || sender.Pid != 0 {
			return nil, errors.New("NFLOG message did not originate from kernel")
		}
		return syscall.ParseNetlinkMessage(buf[:n])
	}
	return nil, ctx.Err()
}
func (t *nativeTransport) Read(ctx context.Context) ([]Packet, error) {
	messages, err := receive(ctx, t.fd)
	if err != nil {
		return nil, err
	}
	var packets []Packet
	for _, m := range messages {
		if m.Header.Type == unix.NLMSG_DONE {
			continue
		}
		if m.Header.Type != 0x400 {
			return nil, errors.New("unexpected NFLOG message type")
		}
		p, err := decodePacket(m.Data)
		if err != nil {
			return nil, err
		}
		packets = append(packets, p)
	}
	return packets, nil
}
func (t *nativeTransport) Close() error {
	if t.lock < 0 {
		return unix.Close(t.fd)
	}
	return errors.Join(unix.Close(t.fd), unix.Close(t.lock))
}
func decodePacket(data []byte) (Packet, error) {
	var p Packet
	if len(data) < 4 || data[1] != 0 {
		return p, errors.New("invalid NFLOG header")
	}
	attrs := map[uint16][]byte{}
	for b := data[4:]; len(b) > 0; {
		if len(b) < 4 {
			return p, errors.New("short NFLOG attribute")
		}
		n := int(binary.NativeEndian.Uint16(b))
		kind := binary.NativeEndian.Uint16(b[2:]) & 0x3fff
		aligned := (n + 3) &^ 3
		if n < 4 || aligned > len(b) {
			return p, errors.New("invalid NFLOG attribute length")
		}
		if _, ok := attrs[kind]; ok {
			return p, errors.New("duplicate NFLOG attribute")
		}
		attrs[kind] = b[4:n]
		b = b[aligned:]
	}
	if a := attrs[10]; len(a) > 0 && len(a) <= 64 && a[len(a)-1] == 0 {
		p.Tag = string(a[:len(a)-1])
	} else {
		return p, errors.New("NFLOG record lacks bounded rule prefix")
	}
	if a := attrs[4]; len(a) == 4 {
		p.Index = int(binary.BigEndian.Uint32(a))
	} else {
		return p, errors.New("NFLOG record lacks input interface")
	}
	if a := attrs[12]; len(a) == 4 {
		p.Sequence = binary.BigEndian.Uint32(a)
		p.HasSequence = true
	}
	if a := attrs[3]; len(a) == 16 {
		sec, usec := binary.BigEndian.Uint64(a), binary.BigEndian.Uint64(a[8:])
		if sec > math.MaxInt64 || usec >= 1000000 {
			return p, errors.New("invalid NFLOG timestamp")
		}
		p.At = time.Unix(int64(sec), int64(usec)*1000)
	} else {
		return p, errors.New("NFLOG packet lacks kernel timestamp")
	}
	if a := attrs[9]; len(a) > 128 {
		return p, errors.New("NFLOG payload exceeds copy limit")
	} else {
		packetFields(&p, a)
	}
	return p, nil
}
func packetFields(p *Packet, b []byte) {
	if len(b) == 0 {
		return
	}
	offset := 0
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return
		}
		offset = int(b[0]&15) * 4
		if offset < 20 || offset > len(b) {
			return
		}
		p.Source = netip.AddrFrom4([4]byte(b[12:16]))
		p.Destination = netip.AddrFrom4([4]byte(b[16:20]))
		p.Protocol = strconvProtocol(b[9])
		if binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
			return
		}
	case 6:
		if len(b) < 40 {
			return
		}
		offset = 40
		p.Source = netip.AddrFrom16([16]byte(b[8:24]))
		p.Destination = netip.AddrFrom16([16]byte(b[24:40]))
		p.Protocol = strconvProtocol(b[6])
	default:
		return
	}
	if (p.Protocol == "tcp" || p.Protocol == "udp") && len(b) >= offset+4 {
		p.SourcePort = binary.BigEndian.Uint16(b[offset:])
		p.DestinationPort = binary.BigEndian.Uint16(b[offset+2:])
	}
}
func strconvProtocol(p byte) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	case 58:
		return "icmpv6"
	}
	return fmt.Sprint(p)
}
