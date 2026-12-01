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

// kernelWithIPv6 returns a file standing in for /proc/net/if_inet6.
func kernelWithIPv6(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "if_inet6")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func dualFirewall(t *testing.T, r Runner) *Firewall {
	t.Helper()
	return &Firewall{Run: r, IPTables: "iptables", Restore: "iptables-restore",
		IP6Tables: "ip6tables", Restore6: "ip6tables-restore", KernelIPv6: kernelWithIPv6(t)}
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
-A KEENPROXY_TCP -m addrtype --dst-type LOCAL -j RETURN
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
-A KEENPROXY_UDP -m addrtype --dst-type LOCAL -j RETURN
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
		kernel      bool
		wantIPv6Ops bool
	}{
		{"enabled", true, "ip6tables", true, true},
		{"config off", false, "ip6tables", true, false},
		{"ip6tables missing", true, "", true, false},
		{"kernel without IPv6", true, "ip6tables", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &fakeRunner{deleted: map[string]int{}}
			f := dualFirewall(t, r)
			f.IP6Tables = tc.ip6tables
			if !tc.kernel {
				f.KernelIPv6 = filepath.Join(t.TempDir(), "absent")
			}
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
	f := dualFirewall(t, r)
	p := dualPlan(model.InterceptRedirect)
	failure := f.Check(t.Context(), p)
	if failure == nil || failure.Family != "" {
		t.Fatalf("IPv4 failure first, got %+v", failure)
	}
	r.missing = nil
	f.Run = &ip6Missing{fakeRunner: r}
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

// rejectIPv6Plan accepts the IPv6 probe but rejects installing an IPv6 plan,
// as a kernel missing a module that only the real plan uses would.
type rejectIPv6Plan struct {
	*fakeRunner
	ipv4Fails bool
}

func (r rejectIPv6Plan) Run(ctx context.Context, stdin, name string, args ...string) error {
	if name == "ip6tables-restore" && strings.Contains(stdin, "KEENPROXY_") ||
		r.ipv4Fails && name == "iptables-restore" {
		_ = r.fakeRunner.Run(ctx, stdin, name, args...)
		return errors.New(name + ": line 4 failed")
	}
	return r.fakeRunner.Run(ctx, stdin, name, args...)
}

func TestIPv6FailureLeavesIPv4Interception(t *testing.T) {
	for _, op := range []string{"apply", "protect", "protected apply"} {
		t.Run(op, func(t *testing.T) {
			r := &fakeRunner{deleted: map[string]int{}}
			f := dualFirewall(t, rejectIPv6Plan{fakeRunner: r})
			p := dualPlan(model.InterceptTProxy)
			var err error
			switch op {
			case "apply":
				err = f.Apply(t.Context(), p)
			case "protect":
				err = f.Protect(t.Context(), p)
			default:
				_, err = f.ApplyProtected(t.Context(), p)
			}
			if err != nil {
				t.Fatalf("an IPv6 failure broke IPv4: %v", err)
			}
			if f.IPv6Err() == nil {
				t.Fatal("IPv6 failure not recorded")
			}
			r.calls = nil
			if err := f.Apply(t.Context(), p); err != nil {
				t.Fatal(err)
			}
			if slices.ContainsFunc(r.calls, func(c string) bool { return strings.HasPrefix(c, "ip6tables") }) {
				t.Errorf("IPv6 still touched after its failure: %q", r.calls)
			}
		})
	}
	f := dualFirewall(t, rejectIPv6Plan{fakeRunner: &fakeRunner{deleted: map[string]int{}}, ipv4Fails: true})
	if err := f.Apply(t.Context(), dualPlan(model.InterceptRedirect)); err == nil {
		t.Error("an IPv4 failure must still fail the apply")
	}
}

func TestProbeIPv6LoadsTheWholePlan(t *testing.T) {
	var probe string
	r := &recordingRestore{fakeRunner: &fakeRunner{deleted: map[string]int{}}, input: &probe}
	if probe := dualFirewall(t, r).ProbeIPv6(t.Context(), model.InterceptTProxy); probe.Err != nil || probe.TProxy || probe.NATErr != nil {
		t.Fatal(probe)
	}
	for _, rule := range []string{"-j REDIRECT", "-j TPROXY", "--reject-with icmp6-port-unreachable",
		"--ctstate DNAT", "--ctorigdstport 853", "-j DROP", "-m addrtype --dst-type LOCAL"} {
		if !strings.Contains(probe, rule) {
			t.Errorf("probe lacks %q:\n%s", rule, probe)
		}
	}
	if strings.Contains(probe, "KEENPROXY_") || strings.Contains(probe, "PREROUTING") {
		t.Errorf("probe touches owned chains or hooks:\n%s", probe)
	}
	for _, chain := range []string{"nat -X KPPROBE6_TCP", "nat -X KPPROBE6_DNS", "mangle -X KPPROBE6_UDP", "filter -X KPPROBE6_DNS_GUARD"} {
		if !slices.Contains(r.calls, "ip6tables -w -t "+chain) {
			t.Errorf("probe chain %s not removed: %q", chain, r.calls)
		}
	}
}

type recordingRestore struct {
	*fakeRunner
	input *string
}

func (r *recordingRestore) Run(ctx context.Context, stdin, name string, args ...string) error {
	if strings.HasSuffix(name, "-restore") {
		*r.input = stdin
	}
	return r.fakeRunner.Run(ctx, stdin, name, args...)
}

func TestProbeIPv6Failures(t *testing.T) {
	r := &fakeRunner{deleted: map[string]int{}}
	if err := (&Firewall{Run: r}).ProbeIPv6(t.Context(), model.InterceptRedirect).Err; !errors.Is(err, ErrNoIP6Tables) {
		t.Errorf("without ip6tables: %v", err)
	}
	missing := dualFirewall(t, r)
	missing.KernelIPv6 = filepath.Join(t.TempDir(), "absent")
	if err := missing.ProbeIPv6(t.Context(), model.InterceptRedirect).Err; !errors.Is(err, ErrNoKernelIPv6) {
		t.Errorf("without kernel IPv6: %v", err)
	}
	if err := dualFirewall(t, failRestore{r}).ProbeIPv6(t.Context(), model.InterceptTProxy).Err; !errors.Is(err, ErrIPv6Targets) {
		t.Errorf("a restore failure must disable IPv6: %v", err)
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

// ip6tables on a kernel whose IPv6 is compiled out cannot open its tables;
// the startup detach must not fail on it.
func TestDetachTreatsMissingIPv6FamilyAsDetached(t *testing.T) {
	dir := t.TempDir()
	write := func(name, script string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	iptables := write("iptables", "printf 'iptables: Bad rule (does a matching rule exist in that chain?).\\n' >&2\nexit 1\n")
	ip6tables := write("ip6tables", "printf 'ip6tables v1.8.10 (legacy): can'\\''t initialize ip6tables table `nat'\\'': Address family not supported by protocol\\n' >&2\nexit 3\n")
	f := &Firewall{Run: ExecRunner{}, IPTables: iptables, IP6Tables: ip6tables, Restore6: ip6tables, KernelIPv6: kernelWithIPv6(t)}
	if err := f.Detach(t.Context(), Plan{Mode: model.InterceptTProxy, IPv6: true}); err != nil {
		t.Fatalf("missing IPv6 family should count as detached: %v", err)
	}
}

// noNAT6 rejects the ip6tables nat table, as KeeneticOS does.
type noNAT6 struct {
	*fakeRunner
	input *string
}

func (r noNAT6) Run(ctx context.Context, stdin, name string, args ...string) error {
	if strings.HasPrefix(name, "ip6tables") && (strings.Contains(stdin, "*nat") || slices.Contains(args, "nat")) {
		return errors.New("ip6tables-restore: can't initialize ip6tables table `nat': Table does not exist")
	}
	if strings.HasSuffix(name, "-restore") {
		*r.input = stdin
	}
	return r.fakeRunner.Run(ctx, stdin, name, args...)
}

func TestProbeIPv6FallsBackToTProxyWithoutNAT(t *testing.T) {
	for _, mode := range []model.InterceptMode{model.InterceptRedirect, model.InterceptTProxy} {
		var probe string
		r := noNAT6{&fakeRunner{deleted: map[string]int{}}, &probe}
		result := dualFirewall(t, r).ProbeIPv6(t.Context(), mode)
		if result.Err != nil || !result.TProxy || FailureClass(result.NATErr) != FailNoNATTable {
			t.Fatalf("%s: %+v (nat class %q)", mode, result, FailureClass(result.NATErr))
		}
		for _, rule := range []string{"-p tcp -m tcp --dport 53 -j TPROXY --on-port 5354", "-p udp -m udp --dport 53 -j TPROXY --on-port 5354",
			"-p tcp -j TPROXY --on-port 7902", "-m mark --mark 0x2000/0x2000 -j RETURN"} {
			if !strings.Contains(probe, rule) {
				t.Errorf("%s: probe lacks %q:\n%s", mode, rule, probe)
			}
		}
		if strings.Contains(probe, "*nat") {
			t.Errorf("%s: probe without nat still uses it:\n%s", mode, probe)
		}
	}
}

func TestTProxy6InterceptsWithoutNAT(t *testing.T) {
	p := dualPlan(model.InterceptRedirect)
	p.TProxy6 = true
	if got, want := p.Render(), testPlan(model.InterceptRedirect).Render(); got != want {
		t.Errorf("TProxy6 changed IPv4 rules:\n%s", got)
	}
	v6 := p.only(true)
	for _, j := range v6.Jumps() {
		if j.Table == "nat" {
			t.Errorf("IPv6 jump into nat: %v", j)
		}
	}
	if !slices.Contains(v6.Jumps(), Jump{"mangle", "PREROUTING", ChainUDP}) {
		t.Errorf("IPv6 mangle jump missing: %v", v6.Jumps())
	}
	rules := v6.Render()
	dns := strings.Index(rules, "-A KEENPROXY_UDP -i br0 -s fd00:7::/64 -p udp -m udp --dport 53 -j TPROXY --on-port 5354 --on-ip ::1 --tproxy-mark 0x2000/0x2000")
	bypass := strings.Index(rules, "-A KEENPROXY_UDP -d fc00::/7 -j RETURN")
	excluded := strings.Index(rules, "-A KEENPROXY_UDP -i br0 -s fd00:7::88/128 -j RETURN")
	if excluded < 0 || dns < excluded || bypass < dns {
		t.Errorf("want excluded, then DNS, then the bypass of the router's ULA resolver:\n%s", rules)
	}
	for _, rule := range []string{"-s fd00:7::/64 -p tcp -m tcp --dport 53 -j TPROXY --on-port 5354",
		"-s fd00:7::/64 -p tcp -j TPROXY --on-port 7902", "-m addrtype --dst-type LOCAL -j RETURN"} {
		if !strings.Contains(rules, rule) {
			t.Errorf("rules lack %q:\n%s", rule, rules)
		}
	}
	// Redirect mode intercepts no other UDP, as with IPv4.
	if strings.Contains(rules, "-p udp -j TPROXY") || strings.Contains(rules, "*nat") {
		t.Errorf("redirect mode rules:\n%s", rules)
	}
	p.Mode = model.InterceptTProxy
	if rules := p.only(true).Render(); !strings.Contains(rules, "-s fd00:7::/64 -p udp -j TPROXY --on-port 7902") {
		t.Errorf("TPROXY mode lacks IPv6 UDP:\n%s", rules)
	}
}
