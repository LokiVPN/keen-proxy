package netfilter

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func dualPlan(mode model.InterceptMode) Plan {
	p := testPlan(mode)
	p.IPv6 = true
	p.Sources = append(p.Sources, netip.MustParsePrefix("fd00:7::/64"))
	p.Excluded = append(p.Excluded, netip.MustParseAddr("fd00:7::88"))
	p.Bypass = append(p.Bypass, DefaultBypass6()...)
	return p
}

func TestIPv4RulesIgnoreIPv6Addresses(t *testing.T) {
	if got, want := dualPlan(model.InterceptTProxy).Render(), testPlan(model.InterceptTProxy).Render(); got != want {
		t.Errorf("IPv4 rules changed by IPv6 addresses:\n%s\nwant\n%s", got, want)
	}
}

func TestRenderIPv6(t *testing.T) {
	want := `*nat
:KEENPROXY_DNS - [0:0]
:KEENPROXY_TCP - [0:0]
-A KEENPROXY_DNS -i br0 -s fd00:7::88/128 -j RETURN
-A KEENPROXY_DNS -i br0 -s fd00:7::/64 -p udp -m udp --dport 53 -j REDIRECT --to-ports 5354
-A KEENPROXY_DNS -i br0 -s fd00:7::/64 -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 5354
-A KEENPROXY_TCP -d ::/127 -j RETURN
-A KEENPROXY_TCP -d ::ffff:0.0.0.0/96 -j RETURN
-A KEENPROXY_TCP -d fc00::/7 -j RETURN
-A KEENPROXY_TCP -d fe80::/10 -j RETURN
-A KEENPROXY_TCP -d ff00::/8 -j RETURN
-A KEENPROXY_TCP -s fd00:7::88/128 -j RETURN
-A KEENPROXY_TCP -i br0 -p tcp -m tcp --dport 53 -j KEENPROXY_DNS
-A KEENPROXY_TCP -i br0 -s fd00:7::/64 -p tcp -j REDIRECT --to-ports 7901
COMMIT
*mangle
:KEENPROXY_UDP - [0:0]
-A KEENPROXY_UDP -d ::/127 -j RETURN
-A KEENPROXY_UDP -d ::ffff:0.0.0.0/96 -j RETURN
-A KEENPROXY_UDP -d fc00::/7 -j RETURN
-A KEENPROXY_UDP -d fe80::/10 -j RETURN
-A KEENPROXY_UDP -d ff00::/8 -j RETURN
-A KEENPROXY_UDP -p udp -m udp --dport 53 -j RETURN
-A KEENPROXY_UDP -p udp -m udp --dport 443 -j RETURN
-A KEENPROXY_UDP -s fd00:7::88/128 -j RETURN
-A KEENPROXY_UDP -i br0 -s fd00:7::/64 -p udp -j TPROXY --on-port 7902 --on-ip ::1 --tproxy-mark 0x2000/0x2000
COMMIT
*filter
:KEENPROXY_QUIC - [0:0]
:KEENPROXY_DNS_GUARD - [0:0]
-A KEENPROXY_QUIC -s fd00:7::88/128 -j RETURN
-A KEENPROXY_QUIC -i br0 -s fd00:7::/64 -p udp -m udp --dport 443 -j REJECT --reject-with icmp6-port-unreachable
COMMIT
`
	if got := dualPlan(model.InterceptTProxy).only(true).Render(); got != want {
		t.Errorf("IPv6 Render() =\n%s\nwant\n%s", got, want)
	}
}

func TestFirewallTouchesIPv6OnlyWhenEnabledAndAvailable(t *testing.T) {
	for _, tc := range []struct {
		name        string
		planIPv6    bool
		ip6tables   string
		wantIPv6Ops bool
	}{
		{"enabled", true, "ip6tables", true},
		{"config off", false, "ip6tables", false},
		{"ip6tables missing", true, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &fakeRunner{deleted: map[string]int{}}
			f := &Firewall{Run: r, IPTables: "iptables", Restore: "iptables-restore", IP6Tables: tc.ip6tables, Restore6: "ip6tables-restore"}
			p := dualPlan(model.InterceptTProxy)
			p.IPv6 = tc.planIPv6
			if err := f.Apply(t.Context(), p); err != nil {
				t.Fatal(err)
			}
			if err := f.Remove(t.Context(), p); err != nil {
				t.Fatal(err)
			}
			restored6 := slices.Contains(r.calls, "ip6tables-restore -w --noflush <stdin>")
			removed6 := slices.ContainsFunc(r.calls, func(c string) bool { return strings.HasPrefix(c, "ip6tables -w -t mangle -X KEENPROXY_UDP") })
			if restored6 != tc.wantIPv6Ops || removed6 != tc.wantIPv6Ops {
				t.Errorf("IPv6 restore %v, removal %v, want %v; calls %q", restored6, removed6, tc.wantIPv6Ops, r.calls)
			}
		})
	}
}

func TestIPv6CheckFailureNamesTheFamily(t *testing.T) {
	r := &fakeRunner{missing: map[string]bool{"nat/PREROUTING/KEENPROXY_DNS": true}}
	f := &Firewall{Run: r, IPTables: "iptables", Restore: "iptables-restore", IP6Tables: "ip6tables", Restore6: "ip6tables-restore"}
	p := dualPlan(model.InterceptRedirect)
	failure := f.Check(t.Context(), p)
	if failure == nil || failure.Family != "" {
		t.Fatalf("IPv4 failure first, got %+v", failure)
	}
	r.missing = nil
	r6 := &ip6Missing{fakeRunner: r}
	f.Run = r6
	if failure := f.Check(t.Context(), p); failure == nil || failure.Family != "ipv6" || failure.Table != "nat" {
		t.Fatalf("IPv6 failure %+v, want an IPv6 nat jump", failure)
	}
}

// ip6Missing fails every ip6tables jump check.
type ip6Missing struct{ *fakeRunner }

func (r *ip6Missing) Run(ctx context.Context, stdin, name string, args ...string) error {
	if name == "ip6tables" && slices.Contains(args, "-C") {
		return errors.New("rule missing")
	}
	return r.fakeRunner.Run(ctx, stdin, name, args...)
}

func TestProbeIPv6(t *testing.T) {
	kernel := filepath.Join(t.TempDir(), "if_inet6")
	if err := os.WriteFile(kernel, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f := func(r Runner) *Firewall {
		return &Firewall{Run: r, IPTables: "iptables", Restore: "iptables-restore", IP6Tables: "ip6tables", Restore6: "ip6tables-restore", KernelIPv6: kernel}
	}
	r := &fakeRunner{deleted: map[string]int{}}
	if err := f(r).ProbeIPv6(t.Context(), model.InterceptTProxy); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(r.calls, "ip6tables -w -t mangle -X KEENPROXY_PROBE6") || !slices.Contains(r.calls, "ip6tables -w -t nat -X KEENPROXY_PROBE6") {
		t.Errorf("probe chains not removed: %q", r.calls)
	}
	if err := (&Firewall{Run: r}).ProbeIPv6(t.Context(), model.InterceptRedirect); !errors.Is(err, ErrNoIP6Tables) {
		t.Errorf("without ip6tables: %v", err)
	}
	missing := f(r)
	missing.KernelIPv6 = filepath.Join(t.TempDir(), "absent")
	if err := missing.ProbeIPv6(t.Context(), model.InterceptRedirect); err == nil || !strings.Contains(err.Error(), "kernel") {
		t.Errorf("without kernel IPv6: %v", err)
	}
	failing := f(failRestore{r})
	if err := failing.ProbeIPv6(t.Context(), model.InterceptTProxy); err == nil {
		t.Error("a restore failure must disable IPv6")
	}
}

// failRestore rejects every restore, as a kernel without the IPv6 NAT target does.
type failRestore struct{ *fakeRunner }

func (r failRestore) Run(ctx context.Context, stdin, name string, args ...string) error {
	if strings.HasSuffix(name, "-restore") {
		return errors.New("ip6tables-restore: line 3 failed")
	}
	return r.fakeRunner.Run(ctx, stdin, name, args...)
}
