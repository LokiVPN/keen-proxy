package daemon

import (
	"context"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

const (
	probeReportCycle    = 3 * time.Hour
	probeReportInterval = 10 * time.Minute // minimum between attempts, including manual refreshes
	probeReportWait     = 10 * time.Minute // maximum wait for fresh node checks
	// PasarGuard grants last 15 minutes. Budget from before the subscription
	// GET and leave a margin for the provider's clock and issuance rounding.
	probeReportGrantBudget = 14 * time.Minute
)

// subscriptionReporting is local to one applied source. A zero next time
// leaves discovery to ordinary refreshes. Grants exist only in pending work.
type subscriptionReporting struct {
	active    bool
	next      time.Time
	attempted time.Time
	pending   *pendingProbeReport
}

// staggerProbeReport spreads discovery across installations and saved sources.
func staggerProbeReport(now time.Time) time.Time {
	return now.Add(time.Minute + rand.N(4*time.Minute))
}

// activeProbeReportSources collects managed references in enabled policies.
// Keep ordinary subscription refreshes independent of reporting eligibility.
func activeProbeReportSources(cfg *model.Config) map[string]bool {
	if cfg.Paused || len(cfg.Subscriptions) == 0 {
		return nil
	}
	sources := make(map[string]bool)
	add := func(target string) {
		if id, _, ok := model.ParseManagedTarget(target); ok {
			sources[id] = true
		}
	}
	splitUsesTarget := cfg.ActiveProviderRules() != nil
	for _, group := range cfg.Groups {
		splitUsesTarget = splitUsesTarget || !group.Disabled && group.Target == model.TargetVPN
	}
	var fullNetwork, splitNetwork, profileDefault, split bool
	for _, network := range cfg.Networks {
		switch network.Mode {
		case model.ModeFull:
			fullNetwork = true
			add(network.Target)
		case model.ModeSplit:
			splitNetwork = true
			profileDefault = profileDefault || network.Default == model.DefaultProfile
			if splitUsesTarget || network.Default == model.DefaultProfile {
				add(network.Target)
			}
			add(network.Default)
		}
	}
	split = splitNetwork
	for _, client := range cfg.Clients {
		full := client.Mode == model.ModeFull || client.Mode == model.ModeInherit && fullNetwork
		clientSplit := client.Mode == model.ModeSplit || client.Mode == model.ModeInherit && splitNetwork
		if full || clientSplit && (splitUsesTarget || profileDefault) {
			add(client.Target)
		}
		split = split || clientSplit
	}
	if split {
		for _, group := range cfg.Groups {
			if !group.Disabled {
				add(group.Target)
			}
		}
	}
	return sources
}

func (r *subscriptionReporting) due(now time.Time) bool {
	return r.active && !r.next.IsZero() && !now.Before(r.next)
}

// noteFetch replaces consent and invalidates any older delivery. A failed
// periodic GET is tried again on its normal cycle.
func (r *subscriptionReporting) noteFetch(attempt subscriptionAttempt) {
	r.pending = nil
	if attempt.result.State == subscription.StateReady {
		r.next = time.Time{}
		if attempt.result.ProbeReportRequested {
			r.next = attempt.at.Add(probeReportCycle)
		}
	} else if r.due(attempt.at) {
		r.next = attempt.at.Add(probeReportCycle)
	}
}

// pendingProbeReport binds node checks to the lines and grant of one GET.
// A check captures this delivery when it starts, even if node identities
// survive a refresh or move to different lines in the next delivery.
type pendingProbeReport struct {
	report    subscription.ProbeReport
	lines     map[string]int
	waitUntil time.Time
	expires   time.Time
	cancel    context.CancelFunc // set by the worker when it claims the send
}

// queueProbeReportLocked uses only the delivery just activated by the worker.
func (d *Daemon) queueProbeReportLocked(id string, attempt subscriptionAttempt) {
	state := d.subscriptions.states[id]
	result := attempt.result
	if !state.reporting.active || !result.ProbeReportRequested || attempt.at.Sub(state.reporting.attempted) < probeReportInterval {
		return
	}
	if result.ProbeReportURL == "" {
		d.audit("system", "Subscription probe report skipped", id, "warn", "provider did not supply a usable HTTPS grant")
		return
	}
	pending := &pendingProbeReport{
		report:    subscription.ProbeReport{URL: result.ProbeReportURL, Results: make(map[int]subscription.ProbeResult)},
		lines:     make(map[string]int, len(result.Nodes)),
		waitUntil: attempt.at.Add(probeReportWait),
		expires:   attempt.started.Add(probeReportGrantBudget),
	}
	for _, node := range result.Nodes {
		pending.lines[node.ID] = node.Line
	}
	state.reporting.pending = pending
	d.subscriptions.states[id] = state
	wakeSubscriptionWorker(d.subscriptions.probeWake)
}

// dueProbeReportLocked claims a full report, or a partial report once its wait
// expires. The context limits both manifest GET and POST to this delivery.
func (d *Daemon) dueProbeReportLocked(ctx context.Context, now time.Time) (string, *pendingProbeReport, context.Context) {
	for id, state := range d.subscriptions.states {
		pending := state.reporting.pending
		if pending == nil || pending.cancel != nil {
			continue
		}
		expired := !now.Before(pending.expires)
		count := len(pending.report.Results)
		if !expired && count < len(pending.lines) && now.Before(pending.waitUntil) {
			continue
		}
		if expired || count == 0 {
			state.reporting.pending = nil
			d.subscriptions.states[id] = state
			reason := "no fresh node checks"
			if expired {
				reason = "local grant window elapsed"
			}
			d.audit("system", "Subscription probe report skipped", id, "warn", reason)
			continue
		}
		var sendCtx context.Context
		sendCtx, pending.cancel = context.WithTimeout(ctx, pending.expires.Sub(now))
		state.reporting.attempted = now
		d.subscriptions.states[id] = state
		return id, pending, sendCtx
	}
	return "", nil, nil
}

// probeReportWakeIn keeps the minute tick for ordinary refreshes and wakes
// sooner for staggered discovery or a pending report's deadline.
func (d *Daemon) probeReportWakeInLocked(now time.Time) time.Duration {
	wait := time.Minute
	for _, state := range d.subscriptions.states {
		if state.reporting.active && state.request == nil && !state.reporting.next.IsZero() {
			wait = min(wait, state.reporting.next.Sub(now))
		}
		if p := state.reporting.pending; p != nil && p.cancel == nil {
			wait = min(wait, p.waitUntil.Sub(now), p.expires.Sub(now))
		}
	}
	return wait
}

// record adds only observations from actual checks of this delivery's nodes.
// Local engine and cancellation failures are untested, with no verdict.
func (p *pendingProbeReport) record(nodeID string, result DiagnosticResult, now time.Time) bool {
	line, ok := p.lines[nodeID]
	if !ok || p.cancel != nil || !now.Before(p.waitUntil) || !now.Before(p.expires) {
		return false
	}
	var observation subscription.ProbeResult
	switch {
	case result.OK:
		observation = subscription.ProbeResult{Verdict: "ok", DelayMS: min(result.Latency, 120_000)}
	case result.Error == "check timed out":
		observation.Verdict = "timeout"
	case result.Error == "" || result.Error == "check cancelled" || result.Error == "subscription node is not running" || result.Error == "subscription node test could not start":
		return false
	default:
		observation.Verdict = "network_error"
	}
	p.report.Results[line] = observation
	return len(p.report.Results) == len(p.lines)
}

// sendProbeReport performs one exchange outside d.mu and retires its grant.
func (d *Daemon) sendProbeReport(ctx context.Context, id string, pending *pendingProbeReport) {
	defer pending.cancel()
	accepted, err := d.subscriptions.fetcher.SendProbeReport(ctx, pending.report)
	d.mu.Lock()
	defer d.mu.Unlock()
	state := d.subscriptions.states[id]
	if state.reporting.pending != pending {
		return // superseded by a committed configuration change
	}
	state.reporting.pending = nil
	d.subscriptions.states[id] = state
	if err != nil {
		d.audit("system", "Subscription probe report failed", id, "warn", err.Error())
		return
	}
	d.audit("system", "Subscription probe report sent", id, "ok", fmt.Sprintf("%d of %d results accepted", accepted, len(pending.report.Results)))
}
