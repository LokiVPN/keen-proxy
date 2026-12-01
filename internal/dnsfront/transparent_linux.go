package dnsfront

import (
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// transparent marks IPv6 listener sockets IPV6_TRANSPARENT so that IPv6 DNS
// redirected by TPROXY (routers without the ip6tables nat table) reaches
// the frontend. It only widens what the socket accepts: ordinary and
// REDIRECTed queries behave as before. It needs CAP_NET_ADMIN; an
// unprivileged run keeps an ordinary socket.
func transparent(network, _ string, c syscall.RawConn) error {
	if !strings.HasSuffix(network, "6") {
		return nil
	}
	var err error
	if cerr := c.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
	}); cerr != nil {
		return cerr
	}
	if errors.Is(err, unix.EPERM) {
		return nil
	}
	return err
}

// tproxyPacketConn wraps a transparent UDP socket so it can answer TPROXY
// queries. TPROXY keeps the query's destination, such as a public resolver
// on port 53; the answer must leave from that address and port. The socket
// can choose the source address (IPV6_PKTINFO) but not the port, so those
// answers go through a raw socket. Other sockets are returned unchanged.
func tproxyPacketConn(c net.PacketConn, log *slog.Logger) net.PacketConn {
	udp, ok := c.(*net.UDPConn)
	if !ok {
		return c
	}
	raw, err := udp.SyscallConn()
	if err != nil {
		return c
	}
	var on int
	var serr error
	_ = raw.Control(func(fd uintptr) {
		on, serr = unix.GetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT)
		if serr == nil && on == 1 {
			for _, opt := range [][2]int{{unix.SOL_IPV6, unix.IPV6_RECVORIGDSTADDR}, {unix.SOL_IPV6, unix.IPV6_RECVPKTINFO}, {unix.SOL_IP, unix.IP_PKTINFO}} {
				if err := unix.SetsockoptInt(int(fd), opt[0], opt[1], 1); err != nil {
					serr = err
				}
			}
		}
	})
	if serr != nil || on != 1 {
		return c
	}
	return &tproxyConn{UDPConn: udp, port: uint16(udp.LocalAddr().(*net.UDPAddr).Port), raw: -1, log: log}
}

// tproxyConn reads each query's destination and answers from it.
type tproxyConn struct {
	*net.UDPConn
	port    uint16
	log     *slog.Logger
	mu      sync.Mutex
	raw     int       // IPPROTO_RAW socket, opened on first TPROXY answer; -1 before
	lastErr time.Time // last logged raw send failure
}

// tproxyAddr is the client address together with what the client queried.
type tproxyAddr struct {
	*net.UDPAddr
	dst     netip.AddrPort
	ifindex int
	raw     bool // a TPROXY query: answer through the raw socket
}

// tproxyUDPSize caps TPROXY answers: raw packets are never fragmented, and
// 1232 bytes fit any IPv6 path (the DNS Flag Day 2020 default).
const tproxyUDPSize = 1232

// maxUDPSize reports the answer size limit for a TPROXY query, or 0.
func (a *tproxyAddr) maxUDPSize() int {
	if a.raw {
		return tproxyUDPSize
	}
	return 0
}

func (c *tproxyConn) ReadFrom(b []byte) (int, net.Addr, error) {
	oob := make([]byte, 128)
	n, oobn, _, from, err := c.ReadMsgUDP(b, oob)
	if err != nil {
		return n, nil, err
	}
	a := &tproxyAddr{UDPAddr: from}
	var local netip.Addr
	msgs, _ := unix.ParseSocketControlMessage(oob[:oobn])
	for _, m := range msgs {
		switch {
		case m.Header.Level == unix.SOL_IPV6 && m.Header.Type == unix.IPV6_ORIGDSTADDR && len(m.Data) >= unix.SizeofSockaddrInet6:
			a.dst = netip.AddrPortFrom(netip.AddrFrom16([16]byte(m.Data[8:24])), binary.BigEndian.Uint16(m.Data[2:4]))
		case m.Header.Level == unix.SOL_IPV6 && m.Header.Type == unix.IPV6_PKTINFO && len(m.Data) >= unix.SizeofInet6Pktinfo:
			local = netip.AddrFrom16([16]byte(m.Data[:16]))
			a.ifindex = int(binary.NativeEndian.Uint32(m.Data[16:20]))
		case m.Header.Level == unix.SOL_IP && m.Header.Type == unix.IP_PKTINFO && len(m.Data) >= unix.SizeofInet4Pktinfo:
			local = netip.AddrFrom4([4]byte(m.Data[8:12]))
		}
	}
	if (!a.dst.IsValid() || a.dst.Addr().Is4In6()) && local.IsValid() {
		a.dst = netip.AddrPortFrom(local, c.port)
	}
	// REDIRECT (OpenWrt nat) rewrites the port to ours; TPROXY keeps the original.
	a.raw = a.dst.IsValid() && a.dst.Port() != c.port && a.dst.Addr().Is6() && !a.dst.Addr().Is4In6()
	return n, a, nil
}

func (c *tproxyConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	a, ok := addr.(*tproxyAddr)
	if !ok || !a.dst.IsValid() {
		return c.UDPConn.WriteTo(b, addr)
	}
	if a.raw {
		if err := c.writeRaw(b, a); err != nil {
			c.logRawError(err)
			return 0, err
		}
		return len(b), nil
	}
	// Answer from the address the query reached, as miekg/dns does.
	src := a.dst.Addr().Unmap()
	var oob []byte
	if src.Is4() {
		oob = (&ipv4.ControlMessage{Src: src.AsSlice()}).Marshal()
	} else {
		oob = (&ipv6.ControlMessage{Src: src.AsSlice()}).Marshal()
	}
	n, _, err := c.WriteMsgUDP(b, oob, a.UDPAddr)
	return n, err
}

// writeRaw sends one UDP datagram from a.dst to the client.
func (c *tproxyConn) writeRaw(b []byte, a *tproxyAddr) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.raw < 0 {
		fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
		if err != nil {
			return err
		}
		// IPPROTO_RAW implies the header; kernels before 4.5 lack the option.
		if err := unix.SetsockoptInt(fd, unix.SOL_IPV6, unix.IPV6_HDRINCL, 1); err != nil && !errors.Is(err, unix.ENOPROTOOPT) {
			unix.Close(fd)
			return err
		}
		c.raw = fd
	}
	client := a.AddrPort()
	return unix.Sendto(c.raw, udp6Packet(a.dst, client, b), 0,
		&unix.SockaddrInet6{Addr: client.Addr().As16(), ZoneId: uint32(a.ifindex)})
}

// logRawError reports failed TPROXY answers at most once a minute: the
// DNS server discards write errors, and clients only see timeouts.
func (c *tproxyConn) logRawError(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.log == nil || time.Since(c.lastErr) < time.Minute {
		return
	}
	c.lastErr = time.Now()
	c.log.Warn("IPv6 DNS answer through TPROXY could not be sent", "err", err)
}

func (c *tproxyConn) Close() error {
	c.mu.Lock()
	if c.raw >= 0 {
		unix.Close(c.raw)
		c.raw = -1
	}
	c.mu.Unlock()
	return c.UDPConn.Close()
}

// udp6Packet builds an IPv6 header and a UDP datagram with its checksum.
func udp6Packet(src, dst netip.AddrPort, payload []byte) []byte {
	pkt := make([]byte, 48+len(payload))
	length := uint16(8 + len(payload))
	binary.BigEndian.PutUint32(pkt[0:], 6<<28)
	binary.BigEndian.PutUint16(pkt[4:], length)
	pkt[6], pkt[7] = unix.IPPROTO_UDP, 64
	s, d := src.Addr().As16(), dst.Addr().As16()
	copy(pkt[8:24], s[:])
	copy(pkt[24:40], d[:])
	udp := pkt[40:]
	binary.BigEndian.PutUint16(udp[0:], src.Port())
	binary.BigEndian.PutUint16(udp[2:], dst.Port())
	binary.BigEndian.PutUint16(udp[4:], length)
	copy(udp[8:], payload)
	// Pseudo-header: addresses, upper-layer length and next header.
	sum := checksum(0, pkt[8:40]) + uint32(length) + unix.IPPROTO_UDP
	sum = checksum(sum, udp)
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	cs := ^uint16(sum)
	if cs == 0 {
		cs = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:], cs)
	return pkt
}

func checksum(sum uint32, b []byte) uint32 {
	for len(b) > 1 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return sum
}
