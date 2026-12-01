package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/devices"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

// ip6Runner accepts every command and can reject ip6tables-restore, as a
// kernel without IPv6 NAT does.
type ip6Runner struct {
	rejectRestore6 bool
	calls          []string
}

func (r *ip6Runner) Run(_ context.Context, _ string, name string, args ...string) error {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	if r.rejectRestore6 && name == "ip6tables-restore" {
		return errors.New("ip6tables-restore: line 3 failed")
	}
	return nil
}

func ipv6Daemon(t *testing.T, runner netfilter.Runner, ip6tables string) *Daemon {
	t.Helper()
	kernel := filepath.Join(t.TempDir(), "if_inet6")
	if err := os.WriteFile(kernel, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A client policy follows the device's IPv4 neighbor entry.
	arp := filepath.Join(t.TempDir(), "arp")
	if err := os.WriteFile(arp, []byte("IP address HW type Flags HW address Mask Device\n192.168.1.10 0x1 0x2 02:00:00:00:00:10 * br-lan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := New(Options{
		ARPPath:  arp,
		Firewall: &netfilter.Firewall{Run: runner, IPTables: "iptables", Restore: "iptables-restore", IP6Tables: ip6tables, Restore6: "ip6tables-restore", KernelIPv6: kernel},
		Neighbors6: func(string) (map[string][]netip.Addr, error) {
			return map[string][]netip.Addr{"02:00:00:00:00:10": {netip.MustParseAddr("2001:db8:1::10")}}, nil
		},
		Interfaces: func() []devices.InterfaceAddrs {
			return []devices.InterfaceAddrs{{netip.MustParsePrefix("192.168.1.1/24"), netip.MustParsePrefix("2001:db8:1::1/64")}}
		},
		OpenWrt: true,
	})
	d.cfg = &model.Config{Networks: []model.Network{{Name: "LAN", CIDR: "192.168.1.0/24", Mode: model.ModeSplit}},
		Clients: []model.Client{{Name: "Phone", MAC: "02:00:00:00:00:10", Mode: model.ModeFull, Target: model.TargetDirect}}}
	d.cfg.Defaults()
	d.cfg.LAN.Interface = "br-lan"
	return d
}

func compileForTest(t *testing.T, d *Daemon) compile.Output {
	t.Helper()
	d.neighbors = d.readNeighbors(d.cfg)
	d.addrs6 = d.readAddresses6(d.cfg)
	out, err := compile.Compile(d.runtimeCompileInputLocked(d.cfg))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestIPv6InterceptionFollowsTheRouterAndSettings(t *testing.T) {
	t.Run("on", func(t *testing.T) {
		d := ipv6Daemon(t, &ip6Runner{}, "ip6tables")
		out := compileForTest(t, d)
		if state, _ := d.ipv6State(d.cfg); state != IPv6On || !out.Plan.IPv6 {
			t.Fatalf("state %q, plan IPv6 %v", state, out.Plan.IPv6)
		}
		for _, want := range []string{"2001:db8:1::/64", "2001:db8:1::10/128"} {
			if !slices.Contains(out.Plan.Sources, netip.MustParsePrefix(want)) {
				t.Errorf("sources %v lack %s", out.Plan.Sources, want)
			}
		}
	})
	for _, tc := range []struct {
		name, ip6tables, state, reason string
		reject                         bool
		setting                        string
	}{
		{name: "no ip6tables", state: IPv6Unavailable, reason: IPv6NoTools},
		{name: "no IPv6 NAT", ip6tables: "ip6tables", reject: true, state: IPv6Unavailable, reason: IPv6NoTargets},
		{name: "turned off", ip6tables: "ip6tables", setting: model.IPv6Off, state: IPv6Off},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &ip6Runner{rejectRestore6: tc.reject}
			d := ipv6Daemon(t, runner, tc.ip6tables)
			d.cfg.Intercept.IPv6 = tc.setting
			out := compileForTest(t, d)
			state, reason := d.ipv6State(d.cfg)
			if state != tc.state || reason != tc.reason {
				t.Fatalf("state %q (%s), want %q (%s)", state, reason, tc.state, tc.reason)
			}
			// IPv4 interception continues without any IPv6 rules.
			if out.Plan.IPv6 || !slices.Contains(out.Plan.Sources, netip.MustParsePrefix("192.168.1.0/24")) ||
				slices.ContainsFunc(out.Plan.Sources, func(p netip.Prefix) bool { return p.Addr().Is6() }) {
				t.Errorf("plan %+v", out.Plan)
			}
			if tc.setting == model.IPv6Off && slices.ContainsFunc(runner.calls, func(c string) bool { return strings.HasPrefix(c, "ip6tables") }) {
				t.Errorf("IPv6 probed although turned off: %q", runner.calls)
			}
		})
	}
}

func TestIPv6DefaultsToOnOnlyOnOpenWrt(t *testing.T) {
	for _, tc := range []struct {
		name          string
		openWrt       bool
		setting       string
		state, reason string
	}{
		{"OpenWrt auto", true, "", IPv6On, ""},
		{"OpenWrt explicit auto", true, model.IPv6Auto, IPv6On, ""},
		{"Keenetic default", false, "", IPv6Off, IPv6DefaultOff},
		{"Keenetic auto", false, model.IPv6Auto, IPv6Off, IPv6DefaultOff},
		{"Keenetic opts in", false, model.IPv6On, IPv6On, ""},
		{"OpenWrt off", true, model.IPv6Off, IPv6Off, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := ipv6Daemon(t, &ip6Runner{}, "ip6tables")
			d.opt.OpenWrt = tc.openWrt
			d.cfg.Intercept.IPv6 = tc.setting
			out := compileForTest(t, d)
			state, reason := d.ipv6State(d.cfg)
			if state != tc.state || reason != tc.reason || out.Plan.IPv6 != (tc.state == IPv6On) {
				t.Errorf("state %q (%s), plan IPv6 %v; want %q (%s)", state, reason, out.Plan.IPv6, tc.state, tc.reason)
			}
		})
	}
}

// ip6PlanRunner accepts the IPv6 probe but rejects installing a real IPv6
// plan, as a kernel missing a module only the real rules use would.
type ip6PlanRunner struct{ ip6Runner }

func (r *ip6PlanRunner) Run(ctx context.Context, input string, name string, args ...string) error {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	if name == "ip6tables-restore" && strings.Contains(input, "KEENPROXY_") {
		return errors.New("ip6tables-restore: line 9 failed")
	}
	if slices.Contains(args, "-D") {
		return errors.New("Bad rule (does a matching rule exist in that chain?)")
	}
	return nil
}

func TestIPv6RuleFailureKeepsIPv4AndTurnsIPv6Off(t *testing.T) {
	runner := &ip6PlanRunner{}
	d := ipv6Daemon(t, runner, "ip6tables")
	out := compileForTest(t, d)
	if !out.Plan.IPv6 {
		t.Fatal("the probe passed, so IPv6 should be planned")
	}
	if err := d.opt.Firewall.Apply(t.Context(), out.Plan); err != nil {
		t.Fatalf("IPv4 interception failed with IPv6: %v", err)
	}
	if state, reason := d.ipv6State(d.cfg); state != IPv6Unavailable || reason != IPv6NoTargets {
		t.Errorf("state %q (%s), want unavailable (no_targets)", state, reason)
	}
	if out := compileForTest(t, d); out.Plan.IPv6 {
		t.Error("the next compilation still plans IPv6")
	}
}

// keeneticRunner rejects the ip6tables nat table, as KeeneticOS does.
type keeneticRunner struct{ ip6Runner }

func (r *keeneticRunner) Run(ctx context.Context, input string, name string, args ...string) error {
	if strings.HasPrefix(name, "ip6tables") && (strings.Contains(input, "*nat") || slices.Contains(args, "nat")) {
		return errors.New("can't initialize ip6tables table `nat': Table does not exist")
	}
	return r.ip6Runner.Run(ctx, input, name, args...)
}

func TestIPv6WithoutNATUsesTProxy(t *testing.T) {
	d := ipv6Daemon(t, &keeneticRunner{}, "ip6tables")
	d.opt.OpenWrt = false
	d.cfg.Intercept.IPv6 = model.IPv6On
	out := compileForTest(t, d)
	if state, _ := d.ipv6State(d.cfg); state != IPv6On || !out.Plan.IPv6 || !out.Plan.TProxy6 {
		t.Fatalf("state %q, plan IPv6 %v TProxy6 %v", state, out.Plan.IPv6, out.Plan.TProxy6)
	}
	// IPv6 TCP needs a TPROXY inbound that also accepts TCP, even in redirect mode.
	var sb struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(out.SingBox, &sb); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(sb.Inbounds, func(in map[string]any) bool { return in["type"] == "tproxy" && in["network"] == nil }) {
		t.Errorf("no TCP+UDP TPROXY inbound: %v", sb.Inbounds)
	}
}
