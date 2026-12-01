package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
