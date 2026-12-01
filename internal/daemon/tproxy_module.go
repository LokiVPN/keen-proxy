package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

// TProxyAutoloadAction journals changes to the TPROXY module opt-in.
const TProxyAutoloadAction = "TPROXY module autoload"

// Firmware module hooks; tests replace them.
var (
	tproxyModuleState = netfilter.TProxyModuleState
	loadTProxyModule  = netfilter.LoadTProxyModule
)

// tproxyAutoloadPath is the opt-in marker: while it exists, the daemon loads
// the firmware TPROXY module at startup. It lives next to the configuration
// and is not part of it, so draft/Apply never touches it.
func (d *Daemon) tproxyAutoloadPath() string { return d.opt.ConfigPath + ".autoload-tproxy" }

func (d *Daemon) tproxyAutoload() bool {
	if d.opt.ConfigPath == "" {
		return false
	}
	info, err := os.Lstat(d.tproxyAutoloadPath())
	return err == nil && info.Mode().IsRegular()
}

// autoloadTProxyLocked loads the module at startup when the opt-in exists,
// before the IPv6 probe and TPROXY preflight look for the target.
func (d *Daemon) autoloadTProxyLocked() {
	if !d.tproxyAutoload() {
		return
	}
	if m := tproxyModuleState(); !m.Present || m.Loaded {
		return
	}
	if err := loadTProxyModule(); err != nil {
		d.log.Warn("TPROXY module autoload failed", "err", err)
		d.audit("system", TProxyAutoloadAction, "xt_TPROXY", "error", "autoload: "+err.Error())
		return
	}
	d.log.Info("TPROXY module loaded from firmware at startup")
}

// SetTProxyAutoload saves or removes the opt-in. Enabling loads the module
// now and re-applies the running configuration, so IPv6 interception can
// start without a restart. Disabling never unloads the module.
func (d *Daemon) SetTProxyAutoload(ctx context.Context, enabled bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	by, from := applyActor(ctx)
	err := d.setTProxyAutoloadLocked(ctx, enabled)
	result, details := "ok", fmt.Sprintf("enabled=%t", enabled)
	if err != nil {
		result, details = "error", details+": "+err.Error()
	}
	d.audit(by, TProxyAutoloadAction, "xt_TPROXY", result, details+from)
	return err
}

func (d *Daemon) setTProxyAutoloadLocked(ctx context.Context, enabled bool) error {
	if err := d.applyAdmissionLocked(ctx); err != nil {
		return err
	}
	if d.opt.ConfigPath == "" {
		return errors.New("no configuration path")
	}
	if !enabled {
		if err := os.Remove(d.tproxyAutoloadPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	m := tproxyModuleState()
	if !m.Present {
		return netfilter.ErrNoTProxyModule
	}
	if err := os.WriteFile(d.tproxyAutoloadPath(), nil, 0o600); err != nil {
		return err
	}
	if m.Loaded {
		return nil
	}
	if err := loadTProxyModule(); err != nil {
		return err
	}
	// The IPv6 probe result is cached; the target exists now.
	d.ipv6Probe = nil
	if d.cfg == nil || d.startupBlocked != nil {
		return nil
	}
	d.addrs6 = d.readAddresses6(d.cfg)
	return d.applyLocked(ctx, d.cfg)
}
