package daemon

import (
	"context"
	"slices"
	"time"
)

// NotifyFirewallChange schedules a check without blocking firmware callbacks.
// Repeated events coalesce; a change during a repair leaves one pending check.
func (d *Daemon) NotifyFirewallChange() {
	select {
	case d.firewallWake <- struct{}{}:
	default:
	}
}

// runWatchdog serializes event recovery and periodic neighbor/firewall checks.
// The ticker is retained even when no platform event source is available.
func (d *Daemon) runWatchdog(ctx context.Context) {
	tick := time.NewTicker(d.opt.WatchInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			d.watch(ctx)
		case <-d.firewallWake:
			d.checkFirewallEvent(ctx)
		}
	}
}

// checkFirewallEvent repairs rules after a firmware rebuild. A WAN
// reconnect also rebuilds the tables, so a changed router address takes the
// full refresh path instead of waiting for the next watchdog tick.
func (d *Daemon) checkFirewallEvent(ctx context.Context) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !slices.Equal(d.readLocal4(), d.local4) {
		d.watchLocked(ctx, "netfilter_hook")
		return
	}
	d.checkFirewall(ctx, "netfilter_hook")
}
