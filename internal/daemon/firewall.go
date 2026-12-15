package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

const firewallVerifyRetryDelay = 250 * time.Millisecond

// fenceApplyLocked closes the input and forwarding paths before watched files
// or sockets are changed. Keep all transitional scopes until a verified path
// is ready, including a candidate whose rollback has started.
func (d *Daemon) fenceApplyLocked(ctx context.Context, next netfilter.Plan) error {
	if d.confirmedPlan == nil && !d.planOn && !d.planPending && d.planGuard == nil && len(d.applyFence) == 0 {
		if d.opt.OwnershipPath != "" {
			return netfilter.SaveApplyScope(netfilter.ApplyScopePath(d.opt.OwnershipPath), []netfilter.Plan{d.opt.Firewall.ApplyScope(next)})
		}
		return nil
	}
	add := func(plan netfilter.Plan) {
		plan = d.opt.Firewall.ApplyScope(plan)
		if len(plan.Sources) != 0 && !slices.ContainsFunc(d.applyFence, func(existing netfilter.Plan) bool {
			return reflect.DeepEqual(existing, plan)
		}) {
			d.applyFence = append(d.applyFence, plan)
		}
	}
	if d.confirmedPlan != nil {
		add(*d.confirmedPlan)
	}
	if d.planGuard != nil {
		add(*d.planGuard)
	}
	add(d.plan)
	add(next)
	d.fenceReady = false
	if d.opt.OwnershipPath != "" {
		if err := netfilter.SaveApplyScope(netfilter.ApplyScopePath(d.opt.OwnershipPath), d.applyFence); err != nil {
			return err
		}
	}
	return d.opt.Firewall.FenceApply(ctx, d.applyFence)
}

func (d *Daemon) releaseApplyFenceLocked(ctx context.Context) error {
	if len(d.applyFence) == 0 {
		d.fenceReady = false
		return nil
	}
	ipv6 := slices.ContainsFunc(d.applyFence, func(p netfilter.Plan) bool { return p.IPv6 })
	if err := d.opt.Firewall.UnfenceApply(ctx, ipv6); err != nil {
		return errors.Join(err, d.opt.Firewall.FenceApply(ctx, d.applyFence))
	}
	d.applyFence, d.fenceReady = nil, false
	return nil
}

// setFirewallPlan uses the live DNS binding for redirection and recovery.
func (d *Daemon) setFirewallPlan(plan netfilter.Plan) {
	if d.dns != nil {
		plan.DNSListen = netip.MustParseAddrPort(d.dns.Addr())
	}
	d.plan = plan
}

// installFirewall installs a plan during Apply or a neighbor update. Guarded
// installs always verify their handoff before reporting success.
func (d *Daemon) installFirewall(ctx context.Context) error {
	after, err := d.applyFirewallOrBlock6(ctx, false)
	if d.cfg != nil {
		d.noteIPv6Locked(d.ipv6StatusLocked(d.cfg))
	}
	if after != nil {
		return errors.Join(fmt.Errorf("verify guarded interception: %s", after.Error), err)
	}
	return err
}

// applyFirewallOrBlock6 applies the plan. When IPv6 interception cannot be
// installed, during Apply or a watchdog repair alike, it blocks IPv6 for VPN
// devices instead, with the LAN prefixes the block allows, and journals that.
func (d *Daemon) applyFirewallOrBlock6(ctx context.Context, verify bool) (*netfilter.CheckFailure, error) {
	after, err := d.applyFirewall(ctx, verify)
	if err == nil && after == nil && d.cfg != nil && d.plan.IPv6 && d.opt.Firewall.IPv6Err() != nil {
		d.addrs6 = d.readAddresses6(d.cfg)
		if out, cerr := d.compileRuntimeLocked(); cerr == nil {
			d.setFirewallPlan(out.Plan)
			after, err = d.applyFirewall(ctx, verify)
		}
		d.noteIPv6Locked(d.ipv6StatusLocked(d.cfg))
	}
	if err == nil && after == nil {
		if d.fenceReady {
			if d.opt.OwnershipPath != "" {
				if err := d.opt.Firewall.ReconcileInterception(ctx, d.plan); err != nil {
					d.planOn, d.planPending = false, true
					return nil, fmt.Errorf("reconcile owned interception hooks: %w", err)
				}
				var keep *netfilter.TProxyRoute
				if d.routeOn {
					if present, err := tproxyRoutePresent(d.route); !present || err != nil {
						d.planOn, d.planPending = false, true
						return nil, errors.Join(errors.New("replacement policy route is not verified"), err)
					}
					keep = &d.route
				}
				if err := netfilter.CleanTrackedRoutes(netfilter.RouteStatePath(d.opt.OwnershipPath), keep); err != nil {
					d.planOn, d.planPending = false, true
					return nil, err
				}
				if keep != nil {
					if present, err := tproxyRoutePresent(*keep); !present || err != nil {
						d.planOn, d.planPending = false, true
						return nil, errors.Join(errors.New("replacement policy route is not verified after cleanup"), err)
					}
				}
				if err := netfilter.SaveApplyScope(netfilter.ApplyScopePath(d.opt.OwnershipPath), []netfilter.Plan{d.opt.Firewall.ApplyScope(d.plan)}); err != nil {
					d.planOn, d.planPending = false, true
					return nil, err
				}
			}
			if err := d.releaseApplyFenceLocked(ctx); err != nil {
				d.planOn, d.planPending = false, true
				return nil, err
			}
		}
		confirmed := d.plan
		d.confirmedPlan = &confirmed
	}
	return after, err
}

// applyFirewall keeps the guard plan until final verification succeeds. A
// failed install stays pending even when residual entry jumps pass checks.
func (d *Daemon) applyFirewall(ctx context.Context, verify bool) (*netfilter.CheckFailure, error) {
	f := d.opt.Firewall
	guarded := d.planGuard != nil
	var after *netfilter.CheckFailure
	var err error
	if !guarded {
		err = f.Apply(ctx, d.plan)
	} else if err = d.armFirewallGuard(ctx, d.plan.DNSListen); err == nil {
		after, err = f.ApplyProtected(ctx, d.plan)
	}
	if err != nil {
		d.planPending = true
		return after, err
	}
	if after == nil && (verify || guarded || len(d.applyFence) != 0 || d.startingInterception && d.opt.OpenWrt) {
		after = f.Check(ctx, d.plan)
	}
	if guarded {
		if after == nil {
			after, err = f.ReleaseProtection(ctx, d.plan)
		}
		if after == nil && err == nil && d.planGuard.IPv6 && !d.plan.IPv6 {
			err = f.RetireIPv6Filter(ctx)
		}
		if after != nil || err != nil {
			d.planOn, d.planPending = false, true
			return after, errors.Join(err, d.armFirewallGuard(ctx, d.plan.DNSListen))
		}
	}
	if after != nil {
		d.planOn, d.planPending = false, true
		return after, nil
	}
	d.planOn, d.planPending, d.planGuard = true, false, nil
	d.notePortForwardsLocked()
	return after, nil
}

// notePortForwardsLocked logs when the IPv4 port-forward exemptions are
// dropped because their rules cannot be loaded, and when they return.
func (d *Daemon) notePortForwardsLocked() {
	class := d.opt.Firewall.PortForwardFailure()
	if class == d.portForwardNoted {
		return
	}
	if class != "" {
		d.log.Warn("IPv4 port-forward exemptions unavailable, interception continues without them", "reason", class)
	} else {
		d.log.Info("IPv4 port-forward exemptions installed")
	}
	d.portForwardNoted = class
}

// protectPreviousPlan uses the last known protected sources when a normal
// rollback cannot restore its runtime dependencies or interception rules.
func (d *Daemon) protectPreviousPlan(previous netfilter.Plan) error {
	if !d.requestFirewallGuard(previous) {
		return nil
	}
	return d.armFirewallGuard(context.Background(), netip.AddrPort{})
}

// requestFirewallGuard retains the last protected sources until verification.
func (d *Daemon) requestFirewallGuard(previous netfilter.Plan) bool {
	if d.planGuard == nil {
		if len(previous.Sources) == 0 {
			return false
		}
		d.planGuard = &previous
	}
	d.planOn = false
	return true
}

// armFirewallGuard installs the actual drops. The desired plan and shared
// filter jumps alone cannot prove that a previous guard write succeeded.
func (d *Daemon) armFirewallGuard(ctx context.Context, frontend netip.AddrPort) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	guard := *d.planGuard
	guard.DNSListen = frontend
	if err := d.opt.Firewall.Protect(ctx, guard); err != nil {
		return fmt.Errorf("install firewall guard: %w", err)
	}
	return nil
}

func (d *Daemon) detachStartupJumps() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// After a crash the old mode is unknown. TPROXY's plan includes the entry
	// jumps shared with REDIRECT, and Detach leaves all chains and routes alone.
	return d.opt.Firewall.Detach(ctx, netfilter.Plan{Mode: model.InterceptTProxy, IPv6: true})
}

// checkFirewall runs under d.mu. A guard can be maintained even when the
// saved interception plan is waiting on its runtime dependencies.
func (d *Daemon) checkFirewall(ctx context.Context, trigger string) {
	if ctx.Err() != nil {
		return
	}
	if len(d.applyFence) != 0 {
		if err := d.opt.Firewall.FenceApply(ctx, d.applyFence); err != nil {
			d.log.Error("maintain apply fence", "trigger", trigger, "err", err)
			return
		}
		if !d.fenceReady {
			if d.planGuard != nil {
				if err := d.armFirewallGuard(ctx, netip.AddrPort{}); err != nil {
					d.log.Error("maintain firewall guard", "trigger", trigger, "err", err)
				}
			}
			return
		}
	}
	if !d.planOn && !d.planPending {
		if d.planGuard != nil {
			if err := d.armFirewallGuard(ctx, netip.AddrPort{}); err != nil && ctx.Err() == nil {
				d.log.Error("maintain firewall guard", "trigger", trigger, "err", err)
			}
		}
		return
	}
	// A failed IPv6 block installation is retried here, with backoff, by
	// both the watchdog and the firmware hook, not only by the next Apply.
	if d.opt.Firewall.RetryBlock6(ctx, d.plan) && d.cfg != nil {
		d.noteIPv6Locked(d.ipv6StatusLocked(d.cfg))
	}
	started := time.Now()
	before := d.opt.Firewall.Check(ctx, d.plan)
	if ctx.Err() != nil || (before == nil && !d.planPending) {
		return
	}
	if d.planGuard == nil && before != nil && before.Table == "nat" && before.Target == netfilter.ChainDNS {
		if d.requestFirewallGuard(d.plan) {
			d.planPending = true
		}
	}

	event := &journal.FirewallEvent{Trigger: trigger, Before: journalFirewallCheck(before)}
	d.repairFirewall(ctx, event)
	if ctx.Err() != nil {
		return
	}
	if event.Outcome == "restored" {
		d.restored++
	}
	duration := time.Since(started).Milliseconds()
	event.DurationMS = &duration
	d.recordFirewallRecovery(event)
}

// repairFirewall gives a firmware rebuild one bounded retry if rules disappear
// between installation and verification. The caller records the final outcome.
func (d *Daemon) repairFirewall(ctx context.Context, event *journal.FirewallEvent) {
	d.applyAndVerifyFirewall(ctx, event)
	if event.Outcome != "verify_failed" || ctx.Err() != nil {
		return
	}
	timer := time.NewTimer(firewallVerifyRetryDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
		if ctx.Err() == nil {
			d.applyAndVerifyFirewall(ctx, event)
		}
	}
}

func (d *Daemon) applyAndVerifyFirewall(ctx context.Context, event *journal.FirewallEvent) {
	after, err := d.applyFirewallOrBlock6(ctx, true)
	event.After, event.ApplyError, event.Restore, event.Insert = journalFirewallCheck(after), "", nil, nil
	event.Outcome = "restored"
	if err != nil {
		event.Outcome, event.ApplyError = "apply_failed", err.Error()
		event.Restore = journalRestoreFailure(err)
		event.Insert = journalInsertFailure(err)
	}
	if after != nil {
		event.Outcome = "verify_failed"
	}
}

func journalFirewallCheck(failure *netfilter.CheckFailure) *journal.FirewallCheck {
	if failure == nil {
		return nil
	}
	check := journal.FirewallCheck(*failure)
	return &check
}

// journalInsertFailure keeps the failed jump insertion apart from the probe
// in Before; the raw command error stays in ApplyError.
func journalInsertFailure(err error) *journal.FirewallCheck {
	var f *netfilter.JumpInsertFailure
	if !errors.As(err, &f) {
		return nil
	}
	return &journal.FirewallCheck{
		Family: f.Family, Table: f.Table, Chain: f.From, Target: f.To,
		ExitCode: f.ExitCode, Reason: f.Reason,
	}
}

func journalRestoreFailure(err error) *journal.RestoreDiagnostic {
	var f *netfilter.RestoreFailure
	if !errors.As(err, &f) {
		return nil
	}
	return &journal.RestoreDiagnostic{
		Wait: f.Wait, ExitCode: f.ExitCode, Line: f.Line, Table: f.Table,
		Operation: f.Operation, Chain: f.Chain, Target: f.Target,
	}
}

func (d *Daemon) recordFirewallRecovery(event *journal.FirewallEvent) {
	details := fmt.Sprintf("trigger: %s; check and recovery: %d ms; outcome: %s; verified restorations since start: %d", event.Trigger, *event.DurationMS, event.Outcome, d.restored)
	if event.Before != nil {
		details += "; before: " + event.Before.String()
	}
	if event.ApplyError != "" {
		details += "; apply: " + event.ApplyError
	}
	if event.After != nil {
		details += "; after: " + event.After.String()
	}
	action, result := "Interception rules not restored", "error"
	if event.Outcome == "restored" {
		action, result = "Interception rules restored", "warn"
	} else {
		d.log.Error("rule restoration failed", "trigger", event.Trigger, "details", details)
	}
	d.auditEntry(journal.Entry{
		Actor: "watchdog", Action: action, Target: "firewall", Result: result,
		Details: details, Firewall: event,
	})
}
