package netfilter

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func testPlan(mode model.InterceptMode) Plan {
	return Plan{
		Mode: mode, LAN: "br0", DNSListen: netip.MustParseAddrPort("0.0.0.0:5354"), TCPPort: 7901, UDPPort: 7902, FWMark: 0x2000,
		Sources:  []netip.Prefix{netip.MustParsePrefix("192.168.7.104/32")},
		Excluded: []netip.Addr{netip.MustParseAddr("192.168.7.88")},
		Bypass:   []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")},
	}
}

func TestRenderTProxy(t *testing.T) {
	want := `*nat
:KEENPROXY_DNS - [0:0]
:KEENPROXY_TCP - [0:0]
-A KEENPROXY_DNS -i br0 -s 192.168.7.88/32 -j RETURN
-A KEENPROXY_DNS -i br0 -s 192.168.7.104/32 -p udp -m udp --dport 53 -j REDIRECT --to-ports 5354
-A KEENPROXY_DNS -i br0 -s 192.168.7.104/32 -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 5354
-A KEENPROXY_TCP -d 192.168.0.0/16 -j RETURN
-A KEENPROXY_TCP -s 192.168.7.88/32 -j RETURN
-A KEENPROXY_TCP -i br0 -p tcp -m tcp --dport 53 -j KEENPROXY_DNS
-A KEENPROXY_TCP -i br0 -s 192.168.7.104/32 -p tcp -j REDIRECT --to-ports 7901
COMMIT
*mangle
:KEENPROXY_UDP - [0:0]
-A KEENPROXY_UDP -d 192.168.0.0/16 -j RETURN
-A KEENPROXY_UDP -p udp -m udp --dport 53 -j RETURN
-A KEENPROXY_UDP -p udp -m udp --dport 443 -j RETURN
-A KEENPROXY_UDP -s 192.168.7.88/32 -j RETURN
-A KEENPROXY_UDP -p udp -m conntrack --ctstate DNAT --ctdir REPLY -j RETURN
-A KEENPROXY_UDP -i br0 -s 192.168.7.104/32 -p udp -j TPROXY --on-port 7902 --on-ip 127.0.0.1 --tproxy-mark 0x2000/0x2000
COMMIT
*filter
:KEENPROXY_QUIC - [0:0]
:KEENPROXY_DNS_GUARD - [0:0]
-A KEENPROXY_QUIC -s 192.168.7.88/32 -j RETURN
-A KEENPROXY_QUIC -p udp --dport 443 -m conntrack --ctstate DNAT -j RETURN
-A KEENPROXY_QUIC -i br0 -s 192.168.7.104/32 -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
COMMIT
`
	if got := testPlan(model.InterceptTProxy).Render(); got != want {
		t.Errorf("Render() =\n%s\nwant\n%s", got, want)
	}
}

func TestRenderDNSBypassIsScopedToLANPort53(t *testing.T) {
	for _, mode := range []model.InterceptMode{model.InterceptRedirect, model.InterceptTProxy} {
		t.Run(string(mode), func(t *testing.T) {
			p := testPlan(mode)
			p.BlockEncryptedDNS = true
			baseline := p.Render()
			p.DNSBypassSources = []netip.Addr{netip.MustParseAddr("192.168.7.104")}
			dnsReturns := "-A KEENPROXY_DNS -i br0 -s 192.168.7.104/32 -p udp -m udp --dport 53 -j RETURN\n" +
				"-A KEENPROXY_DNS -i br0 -s 192.168.7.104/32 -p tcp -m tcp --dport 53 -j RETURN\n"
			tcpReturn := "-A KEENPROXY_TCP -i br0 -s 192.168.7.104/32 -p tcp -m tcp --dport 53 -j RETURN\n"
			firstDNSRule := "-A KEENPROXY_DNS "
			tcpDNS := "-A KEENPROXY_TCP -i br0 -p tcp -m tcp --dport 53 -j KEENPROXY_DNS"
			want := strings.Replace(baseline, firstDNSRule, dnsReturns+firstDNSRule, 1)
			want = strings.Replace(want, tcpDNS, tcpReturn+tcpDNS, 1)
			if got := p.Render(); got != want {
				t.Errorf("Render() =\n%s\nwant\n%s", got, want)
			}
		})
	}
}

func TestHandoffDropsRespectDNSAndInterceptionScope(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mode     model.InterceptMode
		listen   string
		dnsChain string
	}{
		{"redirect", model.InterceptRedirect, "0.0.0.0:5354", ChainDNSGuard},
		{"tproxy with wildcard DNS on port 53", model.InterceptTProxy, "0.0.0.0:53", ChainQUIC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testPlan(tc.mode)
			p.DNSListen = netip.MustParseAddrPort(tc.listen)
			p.DNSBypassSources = []netip.Addr{netip.MustParseAddr("192.168.7.53")}
			rules := p.renderProtection()
			const drop = " -m conntrack --ctstate NEW --ctdir ORIGINAL -j DROP"
			for _, proto := range []string{"tcp", "udp"} {
				dnsReturn := fmt.Sprintf("-A %s -i br0 -s 192.168.7.53/32 -p %s --dport 53 -j RETURN", tc.dnsChain, proto)
				dnsDrop := fmt.Sprintf("-A %s -i br0 -s 192.168.7.104/32 -p %s --dport 53", tc.dnsChain, proto) + drop
				i, j := strings.Index(rules, dnsReturn), strings.Index(rules, dnsDrop)
				if i < 0 || j < i {
					t.Fatalf("the DNS source exemption must precede drops for %s", proto)
				}
			}
			if p.DNSListen.Port() == 53 && strings.Contains(rules, "-A KEENPROXY_DNS_GUARD ") {
				t.Fatal("the handoff blocked the live INPUT resolver on port 53")
			}
			const bypass = "-A KEENPROXY_QUIC -d 192.168.0.0/16 -j RETURN"
			const tcpDrop = "-A KEENPROXY_QUIC -i br0 -s 192.168.7.104/32 -p tcp" + drop
			const udpDrop = "-A KEENPROXY_QUIC -i br0 -s 192.168.7.104/32 -p udp" + drop
			if i, j := strings.Index(rules, bypass), strings.Index(rules, tcpDrop); i < 0 || j < i {
				t.Fatal("private destinations must bypass the TCP handoff drop")
			}
			if strings.Contains(rules, udpDrop) != (tc.mode == model.InterceptTProxy) {
				t.Fatal("the handoff must drop non-DNS UDP forwarding only when TPROXY should intercept it")
			}
		})
	}
}

func TestRenderRedirectHasNoMangle(t *testing.T) {
	p := testPlan(model.InterceptRedirect)
	got := p.Render()
	for _, bad := range []string{"*mangle", "TPROXY"} {
		if strings.Contains(got, bad) {
			t.Errorf("redirect mode must not contain %q:\n%s", bad, got)
		}
	}
	for _, j := range p.Jumps() {
		if j.Table == "mangle" {
			t.Errorf("unexpected jump %+v", j)
		}
	}
}

func TestRenderDNSOnlyForSources(t *testing.T) {
	p := testPlan(model.InterceptTProxy)
	p.Sources = nil
	p.BlockEncryptedDNS = true
	got := p.Render()
	for _, bad := range []string{"REDIRECT", "TPROXY", "REJECT"} {
		if strings.Contains(got, bad) {
			t.Errorf("nothing may be touched without participants (%s):\n%s", bad, got)
		}
	}
}

func TestRenderExcludedSkipsDNS(t *testing.T) {
	got := testPlan(model.InterceptTProxy).Render()
	ret := "-A KEENPROXY_DNS -i br0 -s 192.168.7.88/32 -j RETURN"
	redir := "-A KEENPROXY_DNS -i br0 -s 192.168.7.104/32 -p udp -m udp --dport 53 -j REDIRECT --to-ports 5354"
	if !strings.Contains(got, ret) || !strings.Contains(got, redir) || strings.Index(got, ret) > strings.Index(got, redir) {
		t.Errorf("excluded RETURN must precede per-source DNS redirect:\n%s", got)
	}
	if strings.Contains(got, "-A KEENPROXY_DNS -i br0 -p ") {
		t.Errorf("DNS redirect must not be LAN-wide:\n%s", got)
	}
}

func TestRenderDNSGuardPerSource(t *testing.T) {
	p := testPlan(model.InterceptTProxy)
	p.BlockEncryptedDNS = true
	got := p.Render()
	ret := "-A KEENPROXY_DNS_GUARD -i br0 -s 192.168.7.88/32 -j RETURN"
	rej := "-A KEENPROXY_DNS_GUARD -i br0 -s 192.168.7.104/32 -p tcp --dport 853 -j REJECT"
	if !strings.Contains(got, ret) || !strings.Contains(got, rej) || strings.Index(got, ret) > strings.Index(got, rej) {
		t.Errorf("guard must be per source with excluded RETURN first:\n%s", got)
	}
	if strings.Contains(got, "-A KEENPROXY_DNS_GUARD -i br0 -p ") {
		t.Errorf("guard must not be LAN-wide:\n%s", got)
	}
}
