package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/devices"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

// unloadedTProxy is KeeneticOS before the firmware TPROXY module loads: no
// ip6tables nat table and no TPROXY target.
type unloadedTProxy struct {
	keeneticRunner
	loaded bool
}

func (r *unloadedTProxy) Run(ctx context.Context, input string, name string, args ...string) error {
	if !r.loaded && strings.HasPrefix(name, "ip6tables") && strings.Contains(input, "TPROXY") {
		return errors.New("ip6tables-restore: line 4 failed")
	}
	return r.keeneticRunner.Run(ctx, input, name, args...)
}

func TestTProxyAutoloadLoadsTheModuleAndEnablesIPv6(t *testing.T) {
	runner := &unloadedTProxy{}
	d := ipv6Daemon(t, runner, "ip6tables")
	d.opt.OpenWrt = false
	d.opt.ConfigPath = filepath.Join(t.TempDir(), "config.yaml")
	d.cfg.Intercept.IPv6 = model.IPv6On
	d.startupBlocked = make(chan struct{}) // no engine in this test: skip re-apply
	loads := 0
	tproxyModuleState = func() netfilter.TProxyModule { return netfilter.TProxyModule{Present: true, Loaded: runner.loaded} }
	loadTProxyModule = func() error { loads++; runner.loaded = true; return nil }
	t.Cleanup(func() { tproxyModuleState, loadTProxyModule = netfilter.TProxyModuleState, netfilter.LoadTProxyModule })

	if state, reason := d.ipv6State(d.cfg); state != IPv6Unavailable || reason != IPv6NoTargets {
		t.Fatalf("before: %s %s", state, reason)
	}
	if err := d.SetTProxyAutoload(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if !d.tproxyAutoload() || loads != 1 {
		t.Fatalf("autoload %v, loads %d", d.tproxyAutoload(), loads)
	}
	// The cached probe is retried with the module loaded.
	if state, _ := d.ipv6State(d.cfg); state != IPv6On || !d.ipv6TProxy(d.cfg) {
		t.Fatalf("after: %s", state)
	}

	// A restart loads the module again while the opt-in exists.
	runner.loaded = false
	d.autoloadTProxyLocked()
	if loads != 2 {
		t.Errorf("startup loads %d, want 2", loads)
	}
	if err := d.SetTProxyAutoload(t.Context(), false); err != nil || d.tproxyAutoload() {
		t.Fatalf("disable: %v, autoload %v", err, d.tproxyAutoload())
	}
	if _, err := os.Stat(d.tproxyAutoloadPath()); !os.IsNotExist(err) {
		t.Errorf("marker remains: %v", err)
	}
	runner.loaded = false
	d.autoloadTProxyLocked()
	if loads != 2 {
		t.Error("loaded without the opt-in")
	}
}

// keeneticFirewall models KeeneticOS: IPv4 commands go to the recovery
// model; ip6tables has no nat table and no TPROXY target until the module
// loads.
type keeneticFirewall struct {
	*applyCancellationFirewall
	tproxyLoaded bool
}

func (r *keeneticFirewall) Run(ctx context.Context, input, name string, args ...string) error {
	if !strings.HasPrefix(name, "ip6tables") {
		return r.applyCancellationFirewall.Run(ctx, input, name, args...)
	}
	if slices.Contains(args, "-D") {
		if slices.Contains(args, "nat") {
			return &exec.ExitError{Stderr: []byte("can't initialize ip6tables table `nat': Table does not exist")}
		}
		return &exec.ExitError{Stderr: []byte("Bad rule (does a matching rule exist in that chain?)")}
	}
	if strings.Contains(input, "*nat") || slices.Contains(args, "nat") {
		return errors.New("can't initialize ip6tables table `nat': Table does not exist")
	}
	if strings.Contains(input, "TPROXY") && !r.tproxyLoaded {
		return errors.New("ip6tables-restore: line 4 failed")
	}
	return ctx.Err()
}

// The re-apply after loading the module belongs to the daemon: closing the
// page cannot interrupt it, and a failure restores the previous plan. Here
// the new plan fails for real: an unprivileged test cannot open the TPROXY
// inbound that IPv6 TCP now needs.
func TestTProxyLoadFailureRestoresThePreviousPlan(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.DNS.Listen = "0.0.0.0:0" // the TPROXY path needs a dual-stack frontend
	cfg.Intercept.IPv6 = model.IPv6On
	cfg.Connections = []model.Connection{{ID: "saved", Type: model.ConnLink, Link: "socks5://saved.example.test:1080"}}
	cfg.Networks = []model.Network{{CIDR: "192.0.2.0/24", Mode: model.ModeFull, Target: "saved"}}
	path := writeSavedConfig(t, cfg)
	kernel := filepath.Join(t.TempDir(), "if_inet6")
	if err := os.WriteFile(kernel, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runner := &keeneticFirewall{applyCancellationFirewall: newRecoveryTestFirewall()}
	tproxyModuleState = func() netfilter.TProxyModule {
		return netfilter.TProxyModule{Present: true, Loaded: runner.tproxyLoaded}
	}
	loadTProxyModule = func() error {
		runner.tproxyLoaded = true
		cancel() // the page closes once the module has loaded
		return nil
	}
	t.Cleanup(func() { tproxyModuleState, loadTProxyModule = netfilter.TProxyModuleState, netfilter.LoadTProxyModule })
	d := New(Options{
		ConfigPath: path, RuleSetDir: t.TempDir(), ARPPath: filepath.Join(t.TempDir(), "arp"),
		Firewall: &netfilter.Firewall{Run: runner, IPTables: "iptables", Restore: "iptables-restore",
			IP6Tables: "ip6tables", Restore6: "ip6tables-restore", KernelIPv6: kernel},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), WatchInterval: time.Hour, SingBoxLog: os.DevNull,
		DeviceNames: func(context.Context, map[string]netip.Addr) map[string]devices.Name { return nil },
		Neighbors6:  func(string) (map[string][]netip.Addr, error) { return nil, nil },
		Interfaces: func() []devices.InterfaceAddrs {
			return []devices.InterfaceAddrs{{netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("2001:db8:2::1/64")}}
		},
	})
	runDaemon(t, d, 768*memoryMiB)
	if st := d.Status(t.Context()); st.IPv6 != IPv6Unavailable || !st.Firewall {
		t.Fatalf("before: IPv6 %s, firewall %v", st.IPv6, st.Firewall)
	}

	err := d.SetTProxyAutoload(ctx, true)
	if err == nil || errors.Is(err, context.Canceled) || ctx.Err() == nil {
		t.Fatalf("want the new plan's own failure after the request ended, got %v", err)
	}
	st := d.Status(t.Context())
	if !st.Firewall || !st.CoreRunning || st.IPv6 != IPv6Unavailable || d.plan.IPv6 ||
		!runner.jumps[[3]string{"nat", "PREROUTING", netfilter.ChainTCP}] || !runner.jumps[[3]string{"nat", "PREROUTING", netfilter.ChainDNS}] {
		t.Fatalf("previous plan not restored: firewall %v, core %v, %+v", st.Firewall, st.CoreRunning, st.IPv6Detail)
	}
	lastAudit(t, d, "previous configuration restored")
	if !d.tproxyAutoload() {
		t.Error("the module loaded, so the opt-in should stay")
	}
}

func TestWatchdogRestoresARemovedPolicyRoute(t *testing.T) {
	d := ipv6Daemon(t, &keeneticRunner{}, "ip6tables")
	d.opt.OpenWrt = false
	d.cfg.Intercept.IPv6 = model.IPv6On
	out := compileForTest(t, d)
	d.setFirewallPlan(out.Plan)
	d.planOn, d.routeOn = true, true
	d.route = netfilter.TProxyRoute{Mark: 0x2000, Table: 120, IPv6: true, IPv6Only: true}
	present, applied := false, 0
	tproxyRoutePresent = func(netfilter.TProxyRoute) (bool, error) { return present, nil }
	applyTProxyRoute = func(r netfilter.TProxyRoute) error {
		if !r.IPv6Only {
			t.Error("redirect mode restored an IPv4 rule")
		}
		applied++
		present = true
		return nil
	}
	t.Cleanup(func() {
		tproxyRoutePresent, applyTProxyRoute = netfilter.TProxyRoute.Present, netfilter.TProxyRoute.Apply
	})

	if st := d.Status(t.Context()); st.IPv6 != IPv6Degraded || st.IPv6Detail.Failure != netfilter.FailRouteMissing {
		t.Fatalf("missing route: %+v", st.IPv6Detail)
	}
	d.watch(t.Context())
	if applied != 1 {
		t.Fatalf("route applied %d times", applied)
	}
	lastAudit(t, d, RouteRestoredAction)
	if st := d.Status(t.Context()); st.IPv6 != IPv6On {
		t.Fatalf("after repair: %+v", st.IPv6Detail)
	}
	d.watch(t.Context())
	if applied != 1 {
		t.Error("a present route was applied again")
	}
}
