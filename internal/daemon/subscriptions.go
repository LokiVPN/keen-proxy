package daemon

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

const (
	subscriptionPending         = "pending"
	subscriptionActivationError = "activation_error"
	subscriptionPreviewTTL      = 5 * time.Minute
	subscriptionPreviewLimit    = 4
	subscriptionRefreshDefault  = 12 * time.Hour
)

// SubscriptionNodeStatus displays opaque node identity and observed health.
type SubscriptionNodeStatus struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Health     string     `json:"health"`
	Checking   bool       `json:"checking,omitempty"`
	CheckedAt  *time.Time `json:"checked_at,omitempty"`
	LatencyMS  *int64     `json:"latency_ms,omitempty"`
	CheckError string     `json:"check_error,omitempty"`
}

// SubscriptionStatus is the public view of one preview or applied source.
// Download settings, device identity, and connection credentials stay private.
type SubscriptionStatus struct {
	ID              string                     `json:"id"`
	State           string                     `json:"state"`
	Metadata        subscription.Metadata      `json:"metadata"`
	Nodes           []SubscriptionNodeStatus   `json:"nodes"`
	Skipped         int                        `json:"skipped,omitempty"`
	Error           string                     `json:"error,omitempty"`
	LastAttempt     *time.Time                 `json:"last_attempt,omitempty"`
	LastSuccess     *time.Time                 `json:"last_success,omitempty"`
	NextRefresh     *time.Time                 `json:"next_refresh,omitempty"`
	Refreshing      bool                       `json:"refreshing,omitempty"`
	ActiveNode      string                     `json:"active_node,omitempty"`
	LastSwitch      *time.Time                 `json:"last_switch,omitempty"`
	SwitchReason    string                     `json:"switch_reason,omitempty"`
	Unavailable     bool                       `json:"unavailable,omitempty"`
	CheckProgress   *SubscriptionCheckProgress `json:"check_progress,omitempty"`
	BalanceEligible *int                       `json:"balance_eligible,omitempty"`
	// Fallback echoes the configured reserve used while no node answers.
	Fallback string `json:"fallback,omitempty"`
	// RulesError tells why the latest provider-rules update of the configured
	// source failed, as a fixed English message.
	RulesError string `json:"rules_error,omitempty"`
	// RulesState is the provider-rules state of the configured source, as
	// ProviderRules reports it; empty for other sources.
	RulesState ProviderRulesState `json:"rules_state,omitempty"`
	// RulesRetry is when geo files the rules lack are downloaded again.
	RulesRetry *time.Time `json:"rules_retry,omitempty"`
	// RulesWithheld records the last successful fetch's rule availability,
	// including while rule evaluation is disabled.
	RulesWithheld bool `json:"-"`
}

// SubscriptionPreviewDetails adds the parsed routing summary for setup. It
// describes what the provider sent before geodata or rules are evaluated.
type SubscriptionPreviewDetails struct {
	Status    SubscriptionStatus
	Routing   *subscription.RoutingSummary
	PreviewID uint64 `json:"-"`
}

// subscriptionRuntime separates downloads from the state committed under d.mu.
type subscriptionRuntime struct {
	directory          string
	fetcher            *subscription.Fetcher
	now                func() time.Time
	slot               chan struct{}
	wake               chan struct{}
	probeWake          chan struct{}
	preferCatalogCheck bool

	// geoDestination tells whether a geo file download may connect to an
	// address: publicDestination, which tests serving geo files on loopback
	// replace.
	geoDestination func(netip.AddrPort) bool
	// geoTunnel returns the dialer of the subscription's tunnel that carries
	// a geo file download after the direct path failed, or nil when no
	// tunnel is running. Tests replace it.
	geoTunnel func(source string) geoDialer

	states       map[string]appliedSubscription
	previews     map[subscription.Source]subscriptionAttempt
	previewSeq   uint64
	selectors    []compile.SubscriptionSelector
	balances     []compile.SubscriptionBalance
	members      []string
	generation   uint64
	activeProbes []subscriptionProbeRun
	savedPath    string
}

type appliedSubscription struct {
	source      subscription.Source
	snapshot    subscriptionSnapshot
	attempt     subscriptionAttempt
	next        time.Time
	failures    int
	request     *subscriptionRefresh
	unavailable bool
	checks      subscriptionChecks
	// A probe started against an older catalog can finish after a refresh or
	// Apply, including when the core stayed in place.
	probeEpoch *byte
	// rulesRetry is when the worker downloads the geo files that partial
	// provider rules lack; rulesFailures counts the retries for backoff.
	rulesRetry    time.Time
	rulesFailures int
	reporting     subscriptionReporting
}

type subscriptionAttempt struct {
	result    subscription.Result
	started   time.Time // before the GET that may issue a short-lived grant
	at        time.Time
	previewID uint64 // zero for an attempt that cannot be confirmed by setup
	// rules is the provider-rules state built from result for the configured
	// source; nil when this attempt did not evaluate rules.
	rules *rulesSnapshot
	// rulesBase is the snapshot an Apply used while evaluating this attempt.
	rulesBase *rulesSnapshot
}

// subscriptionRefresh identifies one in-flight download even if an Apply
// removes and re-adds the same source settings before the request returns.
type subscriptionRefresh struct {
	source subscription.Source
	// reportOnly is cleared under d.mu when a manual refresh joins this GET.
	reportOnly bool
	cancel     context.CancelFunc
	// rules asks the download to evaluate provider rules from previous;
	// rulesOnly downloads only the geo files that previous lacks.
	rules, rulesOnly bool
	previous         *rulesSnapshot
}

func newSubscriptionRuntime(ruleSetDir string) subscriptionRuntime {
	dir := filepath.Join(filepath.Dir(ruleSetDir), "subscriptions")
	return subscriptionRuntime{
		directory: dir,
		fetcher:   subscription.NewFetcher(filepath.Join(dir, "identity"), nil),
		now:       time.Now,
		slot:      make(chan struct{}, 1),
		wake:      make(chan struct{}, 1),
		probeWake: make(chan struct{}, 1),
		previews:  make(map[subscription.Source]subscriptionAttempt),

		geoDestination: publicDestination,
	}
}

// PreviewSubscriptionDetails checks provider data and caches usable previews
// for Apply without modifying applied sources.
func (d *Daemon) PreviewSubscriptionDetails(ctx context.Context, source subscription.Source) SubscriptionPreviewDetails {
	attempt := d.fetchSubscription(ctx, source, true)
	status := attempt.previewStatus(source.ID)
	if status.State == subscription.StateReady {
		switch {
		case attempt.result.RoutingError != "":
			status.RulesState = ProviderRulesFailed
		case attempt.result.Routing != nil:
			status.RulesState = ProviderRulesPending
		default:
			status.RulesState = ProviderRulesWithheld
		}
	}
	return SubscriptionPreviewDetails{
		Status: status, Routing: attempt.result.RoutingSummary, PreviewID: attempt.previewID,
	}
}

// cacheSubscriptionPreview publishes the check before releasing the fetch
// slot, so a later check cannot be overwritten by an older response.
func (d *Daemon) cacheSubscriptionPreview(source subscription.Source, attempt subscriptionAttempt) subscriptionAttempt {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.expireSubscriptionPreviewsLocked(attempt.at)
	identity := subscriptionIdentity(source)
	old, exists := d.subscriptions.previews[identity]
	if attempt.result.State != subscription.StateReady {
		if exists {
			// A failed check revokes setup confirmation. Ordinary Apply can
			// still use a previously validated catalog as before.
			old.previewID = 0
			d.subscriptions.previews[identity] = old
		}
		return attempt
	}
	if !exists && len(d.subscriptions.previews) >= subscriptionPreviewLimit {
		var oldest subscription.Source
		var first time.Time
		for key, preview := range d.subscriptions.previews {
			if first.IsZero() || preview.at.Before(first) {
				oldest, first = key, preview.at
			}
		}
		delete(d.subscriptions.previews, oldest)
	}
	d.subscriptions.previewSeq++
	attempt.previewID = d.subscriptions.previewSeq
	cached := attempt
	cached.result.RoutingSummary = nil
	cached.result.ProbeReportURL = ""
	d.subscriptions.previews[identity] = cached
	return attempt
}

func (attempt subscriptionAttempt) previewStatus(id string) SubscriptionStatus {
	status := SubscriptionStatus{
		ID: id, State: attempt.result.State, Metadata: subscriptionMetadata(attempt.result.Metadata),
		Nodes: make([]SubscriptionNodeStatus, 0, len(attempt.result.Nodes)), Error: attempt.result.Error,
		Skipped: attempt.result.Skipped, LastAttempt: &attempt.at,
	}
	for _, node := range attempt.result.Nodes {
		status.Nodes = append(status.Nodes, SubscriptionNodeStatus{ID: node.ID, Name: node.Name, Health: "unknown"})
	}
	return status
}

// Subscriptions reports applied sources in configuration order.
func (d *Daemon) Subscriptions() []SubscriptionStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]SubscriptionStatus, 0, len(d.subscriptions.states))
	if d.cfg == nil {
		return out
	}
	for _, source := range d.cfg.Subscriptions {
		state, exists := d.subscriptions.states[source.ID]
		snapshot, latest := state.snapshot, state.attempt
		status := SubscriptionStatus{
			ID: source.ID, State: subscriptionPending, Metadata: statusMetadata(snapshot.Metadata, latest.result.Metadata),
			Nodes: make([]SubscriptionNodeStatus, 0, len(snapshot.Nodes)), Skipped: snapshot.Skipped,
			Unavailable: len(snapshot.Nodes) == 0, Fallback: source.Fallback,
			RulesWithheld: snapshot.RulesWithheld,
		}
		if !latest.at.IsZero() {
			status.State, status.Error, status.LastAttempt = latest.result.State, latest.result.Error, &latest.at
			if latest.result.Skipped != 0 {
				status.Skipped = latest.result.Skipped
			}
		}
		if !snapshot.LastSuccess.IsZero() {
			status.LastSuccess = &snapshot.LastSuccess
		}
		status.Refreshing = exists && (state.next.IsZero() || state.request != nil && !state.request.rulesOnly)
		if next := state.next; !status.Refreshing && !next.IsZero() {
			status.NextRefresh = &next
		}
		if source.ID == providerRulesSource(d.cfg) {
			if snapshot.Rules != nil {
				status.RulesError = snapshot.Rules.Error
			}
			status.RulesState = snapshot.Rules.state()
			if retry := state.rulesRetry; snapshot.Rules.retryable() && !retry.IsZero() {
				status.RulesRetry = &retry
			}
			if status.RulesState == ProviderRulesFailed && status.RulesError == "" {
				status.RulesError = "No provider rules are available"
			}
		}
		if !snapshot.Selection.At.IsZero() {
			status.LastSwitch = &snapshot.Selection.At
			status.SwitchReason = snapshot.Selection.Reason
		}
		if slices.ContainsFunc(d.subscriptions.selectors, func(selector compile.SubscriptionSelector) bool {
			return selector.SourceID == source.ID
		}) {
			status.ActiveNode = snapshot.Selection.Node
			status.Unavailable = status.Unavailable || state.unavailable
		}
		if state.checks.sweep.Total != 0 {
			progress := state.checks.sweep
			status.CheckProgress = &progress
		}
		eligible := 0
		for _, node := range snapshot.Nodes {
			h := d.health[model.ManagedTarget(source.ID, node.ID)]
			status.Nodes = append(status.Nodes, subscriptionNodeStatus(node, h, state.checks.pending[node.ID] != 0))
			if h != nil && h.known && h.ok {
				eligible++
			}
		}
		if slices.ContainsFunc(d.subscriptions.balances, func(balance compile.SubscriptionBalance) bool {
			return balance.SourceID == source.ID
		}) {
			status.BalanceEligible = &eligible
		}
		out = append(out, status)
	}
	return out
}

func subscriptionMetadata(metadata subscription.Metadata) subscription.Metadata {
	if metadata.Usage != nil {
		usage := *metadata.Usage
		metadata.Usage = &usage
	}
	return metadata
}

// statusMetadata retains the last accepted facts whenever an unsuccessful
// refresh omits them. A failure can supply an expiry, but it does not replace
// the accepted byte counters and quota with a possibly partial report.
func statusMetadata(saved, latest subscription.Metadata) subscription.Metadata {
	metadata := subscriptionMetadata(subscription.Metadata{
		Title:               cmp.Or(latest.Title, saved.Title),
		Announce:            cmp.Or(latest.Announce, saved.Announce),
		SupportURL:          cmp.Or(latest.SupportURL, saved.SupportURL),
		ProfileURL:          cmp.Or(latest.ProfileURL, saved.ProfileURL),
		UpdateIntervalHours: cmp.Or(latest.UpdateIntervalHours, saved.UpdateIntervalHours),
		Usage:               cmp.Or(saved.Usage, latest.Usage),
	})
	if latest.Usage != nil && latest.Usage.Expire > 0 {
		metadata.Usage.Expire = latest.Usage.Expire
	}
	return metadata
}

func subscriptionNodeHealth(h *health) string {
	switch {
	case h == nil || !h.known:
		return "unknown"
	case h.ok:
		return "available"
	default:
		return "unavailable"
	}
}

// RefreshSubscriptionIfCurrent queues a browser request against the exact
// configuration it displayed, including the subscription link for the ID.
// Requests for the same source coalesce while a download is in flight.
func (d *Daemon) RefreshSubscriptionIfCurrent(id, revision string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.matchesConfigRevisionLocked(revision) {
		return model.ErrConfigChanged
	}
	if !d.refreshSubscriptionLocked(id) {
		return errors.New("subscription is not applied")
	}
	return nil
}

func (d *Daemon) refreshSubscriptionLocked(id string) bool {
	state, exists := d.subscriptions.states[id]
	if !exists || d.closed {
		return false
	}
	// A geo file retry in flight does not fetch the subscription.
	if state.request == nil || state.request.rulesOnly {
		state.next = time.Time{}
		d.subscriptions.states[id] = state
		wakeSubscriptionWorker(d.subscriptions.wake)
	} else {
		state.request.reportOnly = false
	}
	return true
}

func wakeSubscriptionWorker(wake chan struct{}) {
	select {
	case wake <- struct{}{}:
	default:
	}
}

func (d *Daemon) expireSubscriptionPreviewsLocked(now time.Time) {
	for source, preview := range d.subscriptions.previews {
		if now.Sub(preview.at) >= subscriptionPreviewTTL {
			delete(d.subscriptions.previews, source)
		}
	}
}

// checkedPreviewLocked validates both cache identity and provider expiry at
// the point of use. A usable node catalog alone does not imply eligibility.
func (d *Daemon) checkedPreviewLocked(check subscription.PreviewRef, now time.Time) (subscriptionAttempt, error) {
	attempt, ok := d.subscriptions.previews[check.Source]
	if !ok || attempt.previewID != check.ID || now.Sub(attempt.at) >= subscriptionPreviewTTL {
		return subscriptionAttempt{}, subscription.ErrPreviewChanged
	}
	if usage := attempt.result.Metadata.Usage; usage != nil && usage.Expire > 0 && usage.Expire <= now.Unix() {
		return subscriptionAttempt{}, subscription.ErrPreviewChanged
	}
	return attempt, nil
}

// applyWithSubscriptions obtains missing candidates, and the provider rules of
// a new candidate for the configured source, outside the Apply lock and
// rechecks them against the configuration that is active when Apply acquires it.
func (d *Daemon) applyWithSubscriptions(ctx context.Context, cfg *model.Config, conditions applyConditions) error {
	candidates := make(map[subscription.Source]subscriptionAttempt)
	checked := conditions.checked
	var checkedSource subscription.Source
	if checked != nil {
		checkedSource = checked.Source
	}
	for {
		d.mu.Lock()
		if err := d.applyAdmissionLocked(ctx); err != nil {
			d.mu.Unlock()
			return err
		}
		// Hash the same configuration representation returned by Config.
		if conditions.revision != "" && !d.matchesConfigRevisionLocked(conditions.revision) {
			d.mu.Unlock()
			return model.ErrConfigChanged
		}
		now := time.Now()
		d.expireSubscriptionPreviewsLocked(now)
		if checked != nil {
			attempt, err := d.checkedPreviewLocked(*checked, now)
			if err != nil {
				d.mu.Unlock()
				return err
			}
			if _, exists := candidates[checkedSource]; !exists {
				candidates[checkedSource] = attempt
			}
		}
		source, missing := d.missingSubscriptionLocked(cfg, candidates)
		if id := conditions.requireRulesFrom; id != "" && d.providerRulesWithheldLocked(id, candidates) {
			d.mu.Unlock()
			return subscription.ErrRulesWithheld
		}
		if !missing {
			identity, pending := d.pendingProviderRulesLocked(cfg, candidates, checkedSource)
			if !pending {
				err := d.applyConfigLocked(ctx, cfg, true, candidates, checked)
				d.mu.Unlock()
				return err
			}
			var previous *rulesSnapshot
			if state := d.subscriptions.states[identity.ID]; subscriptionIdentity(state.source) == identity {
				previous = state.snapshot.Rules
			}
			d.mu.Unlock()
			candidate := candidates[identity]
			geoCtx, cancel := applyGeoContext(ctx)
			candidate.rules = d.evaluateProviderRules(geoCtx, identity.ID, candidate.result, previous)
			cancel()
			candidate.rulesBase = previous
			candidates[identity] = candidate
			continue
		}
		d.mu.Unlock()
		attempt := d.fetchSubscription(ctx, source, false)
		if attempt.result.State != subscription.StateReady {
			message := attempt.result.Error
			if message == "" {
				message = "no usable subscription nodes"
			}
			err := fmt.Errorf("subscription %q: %s", source.ID, message)
			by, from := applyActor(ctx)
			d.audit(by, "Configuration rejected", "config", "error", err.Error()+from)
			return err
		}
		candidates[subscriptionIdentity(source)] = attempt
	}
}

// providerRulesWithheldLocked checks the applied snapshot and any candidate
// fetched during Apply before committing a selection or switch edit.
func (d *Daemon) providerRulesWithheldLocked(id string, candidates map[subscription.Source]subscriptionAttempt) bool {
	snapshot := d.subscriptions.states[id].snapshot
	if snapshot.RulesWithheld || snapshot.Rules.state() == ProviderRulesWithheld {
		return true
	}
	for source, candidate := range candidates {
		if source.ID == id && candidate.result.Routing == nil && candidate.result.RoutingError == "" {
			return true
		}
	}
	return false
}

func (d *Daemon) missingSubscriptionLocked(cfg *model.Config, candidates map[subscription.Source]subscriptionAttempt) (subscription.Source, bool) {
	for _, source := range cfg.Subscriptions {
		identity := subscriptionIdentity(source)
		if subscriptionIdentity(d.subscriptions.states[source.ID].source) == identity {
			continue
		}
		if _, exists := candidates[identity]; !exists {
			if preview, ok := d.subscriptions.previews[identity]; ok {
				candidates[identity] = preview
			} else {
				return source, true
			}
		}
	}
	return subscription.Source{}, false
}

// pendingProviderRulesLocked finds the candidate of the configured rules source
// whose rules this Apply has not evaluated yet. Reconfirming the same link
// evaluates the checked candidate. Other unchanged sources use the worker.
func (d *Daemon) pendingProviderRulesLocked(cfg *model.Config, candidates map[subscription.Source]subscriptionAttempt, checked subscription.Source) (subscription.Source, bool) {
	id := providerRulesSource(cfg)
	for _, source := range cfg.Subscriptions {
		identity := subscriptionIdentity(source)
		if source.ID != id || (subscriptionIdentity(d.subscriptions.states[id].source) == identity && identity != checked) {
			continue
		}
		if candidate, ok := candidates[identity]; ok && candidate.rules == nil {
			return identity, true
		}
	}
	return subscription.Source{}, false
}

func (d *Daemon) subscriptionDraftLocked(cfg *model.Config, candidates map[subscription.Source]subscriptionAttempt, checked subscription.Source) map[string]appliedSubscription {
	if len(cfg.Subscriptions) == 0 {
		return nil
	}
	reportSources := activeProbeReportSources(cfg)
	states := make(map[string]appliedSubscription, len(cfg.Subscriptions))
	for _, source := range cfg.Subscriptions {
		state := d.subscriptions.states[source.ID]
		identity := subscriptionIdentity(source)
		replaced := subscriptionIdentity(state.source) != identity
		if replaced {
			state = appliedSubscription{snapshot: subscriptionSnapshot{Selection: state.snapshot.Selection}}
		}
		state.source = source
		rearmReporting := !state.reporting.active
		state.reporting.active = reportSources[source.ID]
		if candidate, ok := candidates[identity]; ok && (replaced || identity == checked) {
			// A retry can complete the rules while confirmation evaluates
			// an older snapshot. Keep that success if the lookup failed.
			current := state.snapshot.Rules
			if !replaced && candidate.rules != nil && candidate.rules.Error != "" &&
				current != candidate.rulesBase && current.complete() && current.HWIDFingerprint == candidate.result.HWIDFingerprint {
				// A different profile's failure remains relevant to this check.
				if !reflect.DeepEqual(current.Profile, candidate.result.Routing) {
					current = keptRules(current, candidate.rules.Error)
				}
				candidate.rules = current
			}
			previousEpoch := state.probeEpoch
			state.request = nil
			state.recordAttempt(candidate)
			state.accept(candidate)
			state.reporting.noteFetch(candidate)
			// Once accepted, acquire a new grant from the saved source.
			rearmReporting = true
			if state.probeEpoch != previousEpoch {
				// Keep the running queue available to a rollback.
				state.checks.pending = maps.Clone(state.checks.pending)
				state.checks.retain(state.snapshot.Nodes)
			}
		}
		if !state.reporting.active {
			state.reporting.pending = nil
			if state.request != nil && state.request.reportOnly {
				state.request = nil
			}
		} else if rearmReporting && !state.reporting.next.IsZero() {
			state.reporting.next = staggerProbeReport(d.subscriptions.now())
		}
		syncProviderRules(cfg, &state)
		if replaced || identity == checked {
			state.scheduleRulesRetry(time.Now())
		}
		states[source.ID] = state
	}
	return states
}

// cancelSupersededSubscriptionWorkLocked runs after configuration activation.
// A failed draft leaves the old refresh and delivery available for rollback.
func (d *Daemon) cancelSupersededSubscriptionWorkLocked(previous map[string]appliedSubscription) {
	for id, old := range previous {
		state := d.subscriptions.states[id]
		if req := old.request; req != nil && req != state.request && req.cancel != nil {
			req.cancel()
		}
		if p := old.reporting.pending; p != nil && p != state.reporting.pending && p.cancel != nil {
			p.cancel()
		}
	}
}

// fetchSubscription serializes direct downloads and bounds concurrent validation.
func (d *Daemon) fetchSubscription(ctx context.Context, source subscription.Source, preview bool) subscriptionAttempt {
	select {
	case d.subscriptions.slot <- struct{}{}:
	case <-ctx.Done():
		return subscriptionAttempt{result: subscription.Result{State: subscription.StateNetworkError, Error: "subscription fetch cancelled", Transient: true}, at: d.subscriptions.now()}
	}
	defer func() { <-d.subscriptions.slot }()
	started := d.subscriptions.now()
	result := d.subscriptions.fetcher.Fetch(ctx, source)
	if result.State == subscription.StateReady {
		var skipped int
		result.Nodes, skipped = supportedSubscriptionNodes(ctx, result.Nodes)
		result.Skipped += skipped
		if len(result.Nodes) == 0 {
			result.State, result.Error = subscription.StateUnsupported, "no subscription nodes are supported by this build"
		}
	}
	attempt := subscriptionAttempt{result: result, started: started, at: d.subscriptions.now()}
	if preview {
		return d.cacheSubscriptionPreview(source, attempt)
	}
	return attempt
}

// supportedSubscriptionNodes validates the common case in one engine instance.
// A mixed list can still use supported nodes on builds with a smaller registry.
func supportedSubscriptionNodes(ctx context.Context, nodes []subscription.Node) ([]subscription.Node, int) {
	if len(nodes) == 0 || validSubscriptionNodes(ctx, nodes) {
		return nodes, 0
	}
	accepted := make([]subscription.Node, 0, len(nodes))
	for i, node := range nodes {
		if ctx.Err() == nil && validSubscriptionNodes(ctx, nodes[i:i+1]) {
			accepted = append(accepted, node)
		}
	}
	return accepted, len(nodes) - len(accepted)
}

func validSubscriptionNodes(ctx context.Context, nodes []subscription.Node) bool {
	cfg := &model.Config{Connections: make([]model.Connection, 0, len(nodes))}
	for _, node := range nodes {
		_, _, valid := model.ParseManagedTarget(model.ManagedTarget("source", node.ID))
		if !valid || node.ID == "auto" {
			return false
		}
		cfg.Connections = append(cfg.Connections, model.Connection{ID: node.ID, Type: model.ConnLink, Link: node.Link})
	}
	raw, err := compile.ConnectionValidationConfig(cfg)
	return err == nil && engine.Validate(ctx, raw) == nil
}

// runSubscriptions owns scheduled downloads. Only activation and status updates
// take d.mu, so a slow provider cannot hold up configuration or interception.
func (d *Daemon) runSubscriptions(ctx context.Context) {
	for ctx.Err() == nil {
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			return
		}
		now := d.subscriptions.now()
		d.expireSubscriptionPreviewsLocked(now)
		if d.applyAdmissionLocked(ctx) != nil {
			d.mu.Unlock()
			// A lock owned by the installer can disappear without a daemon event.
			select {
			case <-ctx.Done():
			case <-d.subscriptions.wake:
			case <-time.After(time.Second):
			}
			continue
		}
		if id, report, sendCtx := d.dueProbeReportLocked(ctx, now); report != nil {
			d.mu.Unlock()
			d.sendProbeReport(sendCtx, id, report)
			continue
		}
		if request := d.nextSubscriptionRefreshLocked(now); request != nil {
			d.mu.Unlock()
			d.runSubscriptionRequest(ctx, request)
			continue
		}
		wait := d.probeReportWakeInLocked(now)
		d.mu.Unlock()
		tick := time.NewTimer(wait)
		select {
		case <-ctx.Done():
		case <-d.subscriptions.wake:
		case <-tick.C:
		}
		tick.Stop()
	}
}

// runSubscriptionRequest performs one claimed request: downloads run without
// d.mu and the result is committed under it.
func (d *Daemon) runSubscriptionRequest(ctx context.Context, request *subscriptionRefresh) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		id := request.source.ID
		if state := d.subscriptions.states[id]; state.request == request {
			state.request = nil
			d.subscriptions.states[id] = state
		}
	}()
	d.mu.Lock()
	if state := d.subscriptions.states[request.source.ID]; state.request != request || d.applyAdmissionLocked(ctx) != nil {
		d.mu.Unlock()
		return
	}
	request.cancel = cancel
	d.mu.Unlock()

	if request.rulesOnly {
		rules := d.evaluateProviderRules(ctx, request.source.ID, subscription.Result{
			Routing: request.previous.Profile, HWIDFingerprint: request.previous.HWIDFingerprint,
		}, request.previous)
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.applyAdmissionLocked(ctx) == nil {
			d.finishProviderRulesRetryLocked(request, rules)
		}
		return
	}
	attempt := d.fetchSubscription(ctx, request.source, false)
	if request.rules && attempt.result.State == subscription.StateReady {
		attempt.rules = d.evaluateProviderRules(ctx, request.source.ID, attempt.result, request.previous)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.applyAdmissionLocked(ctx) == nil {
		d.finishSubscriptionRefreshLocked(request, attempt)
	}
}

// nextSubscriptionRefreshLocked shares one worker between manual, scheduled,
// and report-driven GETs. Existing refreshes and rule retries go first.
func (d *Daemon) nextSubscriptionRefreshLocked(now time.Time) *subscriptionRefresh {
	if d.cfg == nil || d.closed || d.startupBlocked != nil {
		return nil
	}
	var request *subscriptionRefresh
	for _, source := range d.cfg.Subscriptions {
		state := d.subscriptions.states[source.ID]
		if state.request != nil {
			continue
		}
		rulesSource := source.ID == providerRulesSource(d.cfg)
		regular := !now.Before(state.next)
		switch {
		case regular || request == nil && state.reporting.due(now):
			request = &subscriptionRefresh{source: source}
			request.reportOnly = !regular
			if rulesSource {
				request.rules, request.previous = true, state.snapshot.Rules
			}
		case rulesSource && state.snapshot.Rules.retryable() && !now.Before(state.rulesRetry):
			request = &subscriptionRefresh{source: source, rulesOnly: true, previous: state.snapshot.Rules}
		default:
			continue
		}
		if !request.reportOnly {
			break
		}
	}
	if request != nil {
		state := d.subscriptions.states[request.source.ID]
		state.request = request
		d.subscriptions.states[request.source.ID] = state
	}
	return request
}

func (d *Daemon) finishSubscriptionRefreshLocked(request *subscriptionRefresh, attempt subscriptionAttempt) {
	id := request.source.ID
	previous := d.subscriptions.states[id]
	if previous.request != request {
		return
	}
	state := previous
	state.request = nil
	state.reporting.noteFetch(attempt)
	if attempt.result.State != subscription.StateReady {
		d.rejectSubscriptionRefreshLocked(state, request, attempt)
		return
	}

	state.recordAttempt(attempt)
	state.accept(attempt)
	if request.reportOnly {
		state.next = previous.next
	}
	// Apply may have turned provider rules off or on during the download.
	syncProviderRules(d.cfg, &state)
	if attempt.rules != nil {
		state.scheduleRulesRetry(time.Now())
	}
	sameNodes := previous.probeEpoch == state.probeEpoch
	// Rule changes reach the core through the same path as node changes.
	coreChanged := !sameNodes || !sameProviderRules(previous.snapshot.Rules, state.snapshot.Rules)
	before, err := d.activateSubscriptionStateLocked(id, state, coreChanged)
	if err != nil {
		restored := d.subscriptions.states[id]
		restored.request, restored.reporting = nil, state.reporting
		d.rejectSubscriptionRefreshLocked(restored, request, subscriptionAttempt{at: attempt.at, result: subscription.Result{
			State: subscriptionActivationError, Error: "subscription update could not be activated or saved",
		}})
		return
	}
	d.cancelSubscriptionProbesLocked(false)
	if sameNodes {
		d.reorderSubscriptionCandidatesLocked(id, state.snapshot.Nodes)
	} else {
		state = d.subscriptions.states[id]
		state.checks.retain(state.snapshot.Nodes)
		d.subscriptions.states[id] = state
		d.stats.RetainSubscriptionNodes(d.subscriptions.members)
		wakeSubscriptionWorker(d.subscriptions.probeWake)
	}
	d.auditSubscriptionSelectionsLocked(before)
	d.queueProbeReportLocked(id, attempt)
	d.audit("system", "Subscription refreshed", id, "ok", fmt.Sprintf("%d usable nodes", len(state.snapshot.Nodes)))
}

// A report-only failure leaves ordinary refresh timing and status intact.
func (d *Daemon) rejectSubscriptionRefreshLocked(state appliedSubscription, request *subscriptionRefresh, attempt subscriptionAttempt) {
	id := request.source.ID
	if request.reportOnly {
		d.audit("system", "Subscription probe report refresh failed", id, "warn", attempt.result.State)
	} else {
		state.recordAttempt(attempt)
		if state.failures <= 1 || attempt.result.State == subscriptionActivationError {
			d.audit("system", "Subscription refresh failed", id, "warn", attempt.result.State)
		}
	}
	d.subscriptions.states[id] = state
}

// activateSubscriptionStateLocked publishes state for id, reconciles the core
// when coreChanged and saves the snapshots. On failure it restores the
// previous states, health and balance sessions and returns the error; before
// holds the states as they were.
func (d *Daemon) activateSubscriptionStateLocked(id string, state appliedSubscription, coreChanged bool) (before map[string]appliedSubscription, err error) {
	before = maps.Clone(d.subscriptions.states)
	previousHealth := maps.Clone(d.health)
	d.subscriptions.states[id] = state
	var restoreBalanceSessions func()
	if coreChanged {
		restoreBalanceSessions = d.eng.SubscriptionBalanceCheckpoint()
		err = d.applySubscriptionCoreLocked()
	}
	if err == nil {
		err = d.saveSubscriptionSnapshotsLocked(d.cfg)
	}
	if err != nil {
		d.subscriptions.states = before
		d.health = previousHealth
		if coreChanged {
			restoreBalanceSessions()
			if rollback := d.applySubscriptionCoreLocked(); rollback != nil {
				d.audit("system", "Subscription rollback failed", id, "error", "previous subscription runtime could not be restored")
			}
		}
	} else if coreChanged {
		d.commitDomainCacheLocked()
	}
	return before, err
}

// applySubscriptionCoreLocked reconciles the core with the subscription
// state. Managed nodes do not change firewall exemptions or DNS, but provider
// rules live in rule-set files, which are written before the core reads them.
func (d *Daemon) applySubscriptionCoreLocked() error {
	out, err := d.compileLocked()
	if err != nil {
		return err
	}
	d.warnDroppedProviderEntries(out)
	_, err = d.applyCoreLocked(out)
	return err
}

// Canonical node identity covers all dial settings, so a reorder or display
// change has no effect on compiled configuration or active connections.
func equalSubscriptionNodes(a, b []subscription.Node) bool {
	if len(a) != len(b) {
		return false
	}
	ids := make(map[string]bool, len(a))
	for _, node := range a {
		ids[node.ID] = true
	}
	for _, node := range b {
		if !ids[node.ID] {
			return false
		}
	}
	return true
}

func (s *appliedSubscription) recordAttempt(attempt subscriptionAttempt) {
	attempt.result.Nodes, attempt.rules, attempt.rulesBase = nil, nil, nil
	attempt.result.ProbeReportURL = ""
	s.attempt = attempt
	interval := subscriptionRefreshInterval(attempt.result.Metadata)
	if attempt.result.Metadata.UpdateIntervalHours == 0 {
		interval = subscriptionRefreshInterval(s.snapshot.Metadata)
	}
	switch attempt.result.State {
	case subscription.StateNetworkError, subscriptionActivationError:
		s.failures = min(s.failures+1, 10)
		interval = min(interval, time.Minute<<(s.failures-1))
	default:
		s.failures = 0
	}
	s.next = attempt.at.Add(interval)
}

func (s *appliedSubscription) accept(attempt subscriptionAttempt) {
	result := attempt.result
	if s.probeEpoch == nil || !equalSubscriptionNodes(s.snapshot.Nodes, result.Nodes) {
		s.probeEpoch = new(byte)
	}
	s.snapshot.Nodes = result.Nodes
	s.snapshot.Metadata = result.Metadata
	s.snapshot.LinksChecked = true
	s.snapshot.HWIDFingerprint = result.HWIDFingerprint
	s.snapshot.RulesWithheld = result.Routing == nil && result.RoutingError == ""
	s.snapshot.Skipped = result.Skipped
	s.snapshot.LastSuccess = attempt.at
	if attempt.rules != nil {
		s.snapshot.Rules = attempt.rules
	}
	s.next = attempt.at.Add(subscriptionRefreshInterval(result.Metadata))
}

// sameProviderRules compares the rules in use, ignoring download records and
// failures that do not change routing.
func sameProviderRules(a, b *rulesSnapshot) bool {
	var x, y *compile.ProviderRules
	if a != nil {
		x = a.Built
	}
	if b != nil {
		y = b.Built
	}
	return reflect.DeepEqual(x, y)
}

func subscriptionRefreshInterval(metadata subscription.Metadata) time.Duration {
	if metadata.UpdateIntervalHours == 0 {
		return subscriptionRefreshDefault
	}
	return time.Duration(max(1, min(metadata.UpdateIntervalHours, 168))) * time.Hour
}

func (d *Daemon) subscriptionCompileInputLocked() map[string][]subscription.Node {
	if len(d.subscriptions.states) == 0 {
		return nil
	}
	out := make(map[string][]subscription.Node, len(d.subscriptions.states))
	for id, state := range d.subscriptions.states {
		out[id] = state.snapshot.Nodes
	}
	return out
}

var errSubscriptionSnapshot = errors.New("subscription snapshot could not be saved")
