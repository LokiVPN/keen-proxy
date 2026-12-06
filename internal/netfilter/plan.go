// Package netfilter renders and applies kernel traffic interception rules.
//
// Rules use dedicated KEENPROXY_* chains loaded with iptables-restore --noflush
// atomically per table. Built-in chain jumps are installed idempotently, so
// Apply can restore rules after NDM rebuilds without touching unrelated rules.
package netfilter

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

const (
	ChainDNSGuard = "KEENPROXY_DNS_GUARD"
	ChainDNS      = "KEENPROXY_DNS"  // nat: LAN client DNS to the keenProxy frontend
	ChainTCP      = "KEENPROXY_TCP"  // nat: participating TCP to sing-box redirect inbound
	ChainUDP      = "KEENPROXY_UDP"  // mangle: participating UDP to sing-box TPROXY inbound
	ChainQUIC     = "KEENPROXY_QUIC" // filter: reject QUIC to encourage TCP fallback
)

// Plan contains interception inputs produced by internal/compile.
type Plan struct {
	BlockEncryptedDNS bool
	Mode              model.InterceptMode
	LAN               string         // client ingress interface, such as br0
	DNSListen         netip.AddrPort // effective frontend binding when used for recovery
	TCPPort           uint16
	UDPPort           uint16
	FWMark            uint32
	// DNSBypassSources exempts only LAN TCP/UDP destination port 53.
	DNSBypassSources []netip.Addr
	// Sources lists participating addresses and networks; other devices bypass
	// userspace interception entirely.
	Sources []netip.Prefix
	// Excluded bypasses individual devices inside Sources (off mode).
	Excluded []netip.Addr
	// Bypass lists destinations that must never be intercepted.
	Bypass []netip.Prefix
	// IPv6 also renders the IPv6 addresses of the lists above for ip6tables.
	// Without it, IPv6 addresses are ignored and IPv6 rules are not touched.
	IPv6 bool
	// TProxy6 intercepts IPv6 TCP and DNS with TPROXY in mangle instead of
	// REDIRECT in nat, for kernels without the ip6tables nat table (KeeneticOS).
	// TCP goes to the TPROXY inbound on UDPPort and DNS to the transparent
	// frontend socket; other UDP is still intercepted only in TPROXY mode.
	// IPv4 rules ignore it.
	TProxy6 bool
	// Block6, when set, rejects IPv6 for VPN devices because IPv6 is not
	// intercepted. It is applied apart from both families' interception.
	Block6 *Block6
	// v6 marks a plan narrowed to IPv6 by only.
	v6 bool
	// noPortForward omits the IPv4 port-forward exemptions, the only rules
	// of the ordinary plan that need the conntrack match.
	noPortForward bool
}

// portForwardRules reports whether the plan renders the IPv4 port-forward
// exemptions (DNAT replies and forwarded UDP/443).
func (p Plan) portForwardRules() bool {
	return !p.v6 && !p.noPortForward && len(p.Sources) > 0
}

// only narrows the address lists to one family; IPv4 is the default view.
func (p Plan) only(v6 bool) Plan {
	// Host addresses may arrive IPv4-mapped; a prefix such as ::ffff:0:0/96
	// is an IPv6 rule.
	host := func(a netip.Addr) bool { return a.Unmap().Is6() == v6 }
	prefix := func(a netip.Addr) bool { return a.Is6() == v6 }
	p.v6 = v6
	p.DNSBypassSources = filterAddrs(p.DNSBypassSources, host)
	p.Excluded = filterAddrs(p.Excluded, host)
	p.Sources = filterPrefixes(p.Sources, prefix)
	p.Bypass = filterPrefixes(p.Bypass, prefix)
	return p
}

func filterAddrs(in []netip.Addr, keep func(netip.Addr) bool) []netip.Addr {
	var out []netip.Addr
	for _, a := range in {
		if keep(a) {
			out = append(out, a)
		}
	}
	return out
}

func filterPrefixes(in []netip.Prefix, keep func(netip.Addr) bool) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range in {
		if keep(p.Addr()) {
			out = append(out, p)
		}
	}
	return out
}

// Jump connects a built-in chain to an owned interception chain.
type Jump struct {
	Table, From, To string
}

// DefaultBypass returns private, special-purpose, and multicast IPv4 ranges.
func DefaultBypass() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// DefaultBypass6 returns loopback, unspecified, IPv4-mapped, unique-local,
// link-local and multicast IPv6 ranges.
func DefaultBypass6() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"::/127", "::ffff:0:0/96", "fc00::/7", "fe80::/10", "ff00::/8"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// Jumps returns installation order; each jump is inserted at the head of its chain.
func (p Plan) Jumps() []Jump {
	if p.mangleOnly() {
		return append(filterJumps(), Jump{"mangle", "PREROUTING", ChainUDP})
	}
	j := []Jump{
		{"nat", "PREROUTING", ChainTCP},
		{"nat", "PREROUTING", ChainDNS},
	}
	j = append(j, filterJumps()...)
	if p.Mode == model.InterceptTProxy {
		j = append(j, Jump{"mangle", "PREROUTING", ChainUDP})
	}
	return j
}

func (p Plan) preroutingJumps() []Jump {
	return slices.DeleteFunc(p.Jumps(), func(j Jump) bool { return j.Table == "filter" })
}

// The normal filter and the rollback guard share these hooks. Each filter
// restore replaces the chain contents without detaching the hooks.
func filterJumps() []Jump {
	return []Jump{
		{"filter", "FORWARD", ChainQUIC},
		{"filter", "INPUT", ChainDNSGuard},
		{"filter", "FORWARD", ChainDNSGuard},
	}
}

// Render builds iptables-restore --noflush input for the plan's family
// (IPv4 unless narrowed by only). Declaring a chain (":NAME - [0:0]")
// creates or flushes it without altering other chains.
func (p Plan) Render() string {
	if !p.v6 {
		p = p.only(false)
	}
	var b strings.Builder
	p.renderPrerouting(&b)
	p.renderFilter(&b, false)
	return b.String()
}

// mangleOnly reports an IPv6 plan that intercepts without the nat table.
func (p Plan) mangleOnly() bool { return p.v6 && p.TProxy6 }

func (p Plan) renderPrerouting(b *strings.Builder) {
	w := func(format string, a ...any) { fmt.Fprintf(b, format+"\n", a...) }
	in := "-i " + p.LAN
	if p.mangleOnly() {
		p.renderTProxy6(w)
		return
	}

	w("*nat")
	w(":%s - [0:0]", ChainDNS)
	w(":%s - [0:0]", ChainTCP)
	for _, source := range p.DNSBypassSources {
		src := host(source)
		for _, proto := range []string{"udp", "tcp"} {
			w("-A %s %s -s %s -p %s -m %s --dport 53 -j RETURN", ChainDNS, in, src, proto, proto)
		}
	}
	// DNS is intercepted only for participating sources; off devices and a
	// paused router keep talking to the KeeneticOS resolver directly.
	if len(p.Sources) > 0 {
		for _, e := range p.Excluded {
			w("-A %s %s -s %s -j RETURN", ChainDNS, in, host(e))
		}
		for _, s := range p.Sources {
			for _, proto := range []string{"udp", "tcp"} {
				w("-A %s %s -s %s -p %s -m %s --dport 53 -j REDIRECT --to-ports %d", ChainDNS, in, s, proto, proto, p.DNSListen.Port())
			}
		}
	}
	if len(p.Sources) > 0 {
		for _, d := range p.Bypass {
			w("-A %s -d %s -j RETURN", ChainTCP, d)
		}
		p.renderLocalBypass(w, ChainTCP)
		for _, e := range p.Excluded {
			w("-A %s -s %s -j RETURN", ChainTCP, host(e))
		}
		for _, source := range p.DNSBypassSources {
			w("-A %s %s -s %s -p tcp -m tcp --dport 53 -j RETURN", ChainTCP, in, host(source))
		}
		// Give the DNS rules priority even when the TCP hook is first. If
		// the DNS chain did not redirect, retain ordinary TCP interception.
		w("-A %s %s -p tcp -m tcp --dport 53 -j %s", ChainTCP, in, ChainDNS)
		for _, s := range p.Sources {
			w("-A %s %s -s %s -p tcp -j REDIRECT --to-ports %d", ChainTCP, in, s, p.TCPPort)
		}
	}
	w("COMMIT")

	if p.Mode == model.InterceptTProxy {
		mark := fmt.Sprintf("0x%x/0x%x", p.FWMark, p.FWMark)
		w("*mangle")
		w(":%s - [0:0]", ChainUDP)
		if len(p.Sources) > 0 {
			for _, d := range p.Bypass {
				w("-A %s -d %s -j RETURN", ChainUDP, d)
			}
			p.renderLocalBypass(w, ChainUDP)
			w("-A %s -p udp -m udp --dport 53 -j RETURN", ChainUDP)
			w("-A %s -p udp -m udp --dport 443 -j RETURN", ChainUDP) // QUIC is rejected in the filter table
			for _, e := range p.Excluded {
				w("-A %s -s %s -j RETURN", ChainUDP, host(e))
			}
			if p.portForwardRules() {
				// A reply from a LAN server to an IPv4 port forward must
				// reach the router's reverse NAT, not the proxy.
				w("-A %s -p udp -m conntrack --ctstate DNAT --ctdir REPLY -j RETURN", ChainUDP)
			}
			for _, s := range p.Sources {
				w("-A %s %s -s %s -p udp -j TPROXY --on-port %d --on-ip %s --tproxy-mark %s",
					ChainUDP, in, s, p.UDPPort, p.loopback(), mark)
			}
		}
		w("COMMIT")
	}
}

// renderTProxy6 renders the nat-free IPv6 interception: every intercepted
// packet is delivered to a local transparent socket and never forwarded.
func (p Plan) renderTProxy6(w func(string, ...any)) {
	in := "-i " + p.LAN
	tproxy := func(port uint16) string {
		return fmt.Sprintf("TPROXY --on-port %d --on-ip ::1 --tproxy-mark 0x%x/0x%x", port, p.FWMark, p.FWMark)
	}
	w("*mangle")
	w(":%s - [0:0]", ChainUDP)
	if len(p.Sources) > 0 {
		for _, e := range p.Excluded {
			w("-A %s %s -s %s -j RETURN", ChainUDP, in, host(e))
		}
		// DNS precedes the destination bypass: LAN resolvers such as the
		// router's link-local or unique-local address are bypassed ranges.
		for _, proto := range []string{"udp", "tcp"} {
			for _, source := range p.DNSBypassSources {
				w("-A %s %s -s %s -p %s -m %s --dport 53 -j RETURN", ChainUDP, in, host(source), proto, proto)
			}
			for _, s := range p.Sources {
				w("-A %s %s -s %s -p %s -m %s --dport 53 -j %s", ChainUDP, in, s, proto, proto, tproxy(p.DNSListen.Port()))
			}
		}
		for _, d := range p.Bypass {
			w("-A %s -d %s -j RETURN", ChainUDP, d)
		}
		p.renderLocalBypass(w, ChainUDP)
		for _, s := range p.Sources {
			w("-A %s %s -s %s -p tcp -j %s", ChainUDP, in, s, tproxy(p.UDPPort))
		}
		if p.Mode == model.InterceptTProxy {
			w("-A %s -p udp -m udp --dport 443 -j RETURN", ChainUDP) // QUIC is rejected in the filter table
			for _, s := range p.Sources {
				w("-A %s %s -s %s -p udp -j %s", ChainUDP, in, s, tproxy(p.UDPPort))
			}
		}
	}
	w("COMMIT")
}

func (p Plan) renderFilter(b *strings.Builder, recovery bool) {
	w := func(format string, a ...any) { fmt.Fprintf(b, format+"\n", a...) }
	in := "-i " + p.LAN
	w("*filter")
	w(":%s - [0:0]", ChainQUIC)
	w(":%s - [0:0]", ChainDNSGuard)
	if p.BlockEncryptedDNS && len(p.Sources) > 0 {
		for _, e := range p.Excluded {
			w("-A %s %s -s %s -j RETURN", ChainDNSGuard, in, host(e))
		}
		for _, s := range p.Sources {
			for _, proto := range []string{"tcp", "udp"} {
				w("-A %s %s -s %s -p %s --dport 853 -j REJECT", ChainDNSGuard, in, s, proto)
				w("-A %s %s -s %s -p %s -m conntrack --ctdir ORIGINAL --ctorigdstport 853 -j REJECT", ChainDNSGuard, in, s, proto)
			}
		}
	}
	for _, e := range p.Excluded {
		w("-A %s -s %s -j RETURN", ChainQUIC, host(e))
	}
	if p.portForwardRules() {
		// FORWARD sees the translated destination. Leave both directions of
		// IPv4 port forwards, including hairpin NAT, to the router firewall.
		w("-A %s -p udp --dport 443 -m conntrack --ctstate DNAT -j RETURN", ChainQUIC)
	}
	for _, s := range p.Sources {
		w("-A %s %s -s %s -p udp -m udp --dport 443 -j REJECT --reject-with %s", ChainQUIC, in, s, p.portUnreachable())
	}
	if recovery && len(p.Sources) > 0 {
		p.renderRecoveryDrops(b)
	}
	w("COMMIT")
}

// renderRecoveryDrops protects new LAN flows while prerouting is unverified.
// A successfully intercepted application packet never reaches FORWARD.
func (p Plan) renderRecoveryDrops(b *strings.Builder) {
	w := func(format string, a ...any) { fmt.Fprintf(b, format+"\n", a...) }
	in := "-i " + p.LAN
	const originalNew = "-m conntrack --ctstate NEW --ctdir ORIGINAL"
	front := p.DNSListen.Addr().Unmap()
	for _, chain := range []string{ChainDNSGuard, ChainQUIC} {
		// A wildcard frontend on port 53 already handles all local DNS.
		if chain == ChainDNSGuard && p.DNSListen.Port() == 53 && front.IsUnspecified() {
			continue
		}
		if chain == ChainDNSGuard && !p.BlockEncryptedDNS {
			for _, addr := range p.Excluded {
				w("-A %s %s -s %s -j RETURN", chain, in, host(addr))
			}
		}
		// DNAT is a conntrack virtual state. Exempt it before matching NEW
		// because a newly destination-translated flow has both states.
		w("-A %s %s -m conntrack --ctstate DNAT -j RETURN", chain, in)
		if chain == ChainDNSGuard && p.mangleOnly() {
			// TPROXY keeps the destination; its mark identifies intercepted
			// DNS on INPUT. Intercepted packets never reach FORWARD (QUIC).
			w("-A %s %s -m mark --mark 0x%x/0x%x -j RETURN", chain, in, p.FWMark, p.FWMark)
		}
		for _, proto := range []string{"tcp", "udp"} {
			if chain == ChainDNSGuard && p.DNSListen.Port() == 53 && !front.IsUnspecified() && front.Is6() == p.v6 {
				w("-A %s %s -d %s -p %s --dport 53 -j RETURN", chain, in, host(front), proto)
			}
			for _, addr := range p.DNSBypassSources {
				w("-A %s %s -s %s -p %s --dport 53 -j RETURN", chain, in, host(addr), proto)
			}
			for _, source := range p.Sources {
				w("-A %s %s -s %s -p %s --dport 53 %s -j DROP", chain, in, source, proto, originalNew)
			}
		}
	}
	for _, dst := range p.Bypass {
		w("-A %s -d %s -j RETURN", ChainQUIC, dst)
	}
	for _, source := range p.Sources {
		w("-A %s %s -s %s -p tcp %s -j DROP", ChainQUIC, in, source, originalNew)
		if p.Mode == model.InterceptTProxy {
			w("-A %s %s -s %s -p udp %s -j DROP", ChainQUIC, in, source, originalNew)
		}
	}
}

func (p Plan) renderProtection() string {
	var b strings.Builder
	p.renderFilter(&b, true)
	return b.String()
}

// renderLocalBypass keeps traffic to the router's own IPv6 addresses, such
// as LuCI or SSH on a global address, out of interception. Unlike IPv4, those
// addresses are public and no fixed bypass range covers them.
func (p Plan) renderLocalBypass(w func(string, ...any), chain string) {
	if p.v6 {
		w("-A %s -m addrtype --dst-type LOCAL -j RETURN", chain)
	}
}

// loopback is the TPROXY socket address of the plan's family.
func (p Plan) loopback() string {
	if p.v6 {
		return "::1"
	}
	return "127.0.0.1"
}

func (p Plan) portUnreachable() string {
	if p.v6 {
		return "icmp6-port-unreachable"
	}
	return "icmp-port-unreachable"
}

func host(a netip.Addr) string {
	return netip.PrefixFrom(a, a.BitLen()).String()
}
