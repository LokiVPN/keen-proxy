package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

// TProxyAutoloadAction journals changes to the TPROXY module opt-in.
const TProxyAutoloadAction = "TPROXY module autoload"

// Firmware module and policy route hooks; tests replace them.
var (
	tproxyModuleState  = netfilter.TProxyModuleState
	loadTProxyModule   = netfilter.LoadTProxyModule
	applyTProxyRoute   = netfilter.TProxyRoute.Apply
	tproxyRoutePresent = netfilter.TProxyRoute.Present
)

// RouteRestoredAction journals a policy route the watchdog put back.
const RouteRestoredAction = "TPROXY policy route restored"

// routeMissingLocked reports an applied TPROXY policy route that the
// firmware removed. Without it, packets TPROXY marked are dropped: TCP and
// DNS of participating devices stop while iptables still look healthy.
func (d *Daemon) routeMissingLocked() bool {
	if !d.routeOn || d.routeRelease != nil {
		return false
	}
	present, err := tproxyRoutePresent(d.route)
	return err == nil && !present
}

// checkRouteLocked restores a removed policy route; Apply is idempotent.
func (d *Daemon) checkRouteLocked() {
	if !d.routeMissingLocked() {
		return
	}
	apply := applyTProxyRoute
	if d.opt.OwnershipPath != "" {
		apply = func(route netfilter.TProxyRoute) error {
			return netfilter.InstallTrackedRoute(netfilter.RouteStatePath(d.opt.OwnershipPath), route)
		}
	}
	if err := apply(d.route); err != nil {
		d.log.Error("restore TPROXY policy route", "err", err)
		return
	}
	d.log.Warn("TPROXY policy route was removed and has been restored")
	d.audit("watchdog", RouteRestoredAction, "firewall", "warn", "policy route restored")
}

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
	if !m.Loaded {
		if err := loadTProxyModule(); err != nil {
			return err
		}
	}
	// Save the opt-in only for a module that loads, so the page never
	// claims a startup load that failed.
	if err := os.WriteFile(d.tproxyAutoloadPath(), nil, 0o600); err != nil {
		return err
	}
	return d.reprobeIPv6Locked()
}

// reprobeIPv6Locked retries a failed IPv6 probe now that the TPROXY target
// may exist, and re-applies the running configuration. Like Apply, the
// daemon owns this work once it starts: a canceled request cannot interrupt
// it, and a failure restores the previous probe result and plan, so IPv4
// interception stays in place.
func (d *Daemon) reprobeIPv6Locked() error {
	previous, previousPlan := d.ipv6Probe, d.plan
	if d.cfg == nil || d.startupBlocked != nil {
		d.ipv6Probe = nil
		return nil
	}
	if probe, ok := previous[d.cfg.Intercept.Mode]; !ok || probe.Err == nil {
		return nil // IPv6 is off or already intercepted
	}
	d.ipv6Probe = nil
	ctx, cancel := context.WithTimeout(context.Background(), applyRuntimeTimeout)
	defer cancel()
	d.addrs6 = d.readAddresses6(d.cfg)
	err := d.applyLocked(ctx, d.cfg)
	if err == nil {
		return nil
	}
	d.log.Error("re-applying after loading the TPROXY module failed, restoring the previous plan", "err", err)
	details := err.Error()
	restore := journalRestoreFailure(err)
	var rollbackRestore *journal.RestoreDiagnostic
	d.ipv6Probe = previous
	d.addrs6 = d.readAddresses6(d.cfg)
	rollbackCtx, cancelRollback := context.WithTimeout(context.Background(), applyRuntimeTimeout)
	defer cancelRollback()
	if rbErr := d.applyLocked(rollbackCtx, d.cfg); rbErr != nil {
		d.log.Error("rollback also failed", "err", rbErr)
		details += "; rollback also failed: " + rbErr.Error()
		rollbackRestore = journalRestoreFailure(rbErr)
		if guardErr := d.protectPreviousPlan(previousPlan); guardErr != nil {
			details += "; previous sources could not be guarded: " + guardErr.Error()
		}
	} else {
		details += "; previous configuration restored"
	}
	entry := journal.Entry{Actor: "system", Action: "Configuration apply failed", Target: "config", Result: "error", Details: details}
	if restore != nil || rollbackRestore != nil {
		entry.FirewallApply = &journal.FirewallApplyDiagnostic{Restore: restore, RollbackRestore: rollbackRestore}
	}
	d.auditEntry(entry)
	return err
}
