package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/stats"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
	"github.com/ordo-systems/keen-proxy/internal/ui"
)

func TestOverviewKeepsDeviceStatusAfterDisablingTheNewDeviceDefault(t *testing.T) {
	provider := new(subscriptionTestProvider)
	provider.response.Store(&subscriptionTestResponse{body: subscriptionFirst, title: "Office subscription"})
	d, cfg := newSubscriptionTestDaemon(t, provider)
	cfg.RouteHomeThroughSubscription("sample", netip.MustParsePrefix("192.0.2.0/24"))
	const mac = "02:00:00:00:00:25"
	d.neighbors = map[string]netip.Addr{mac: netip.MustParseAddr("192.0.2.25"), "02:00:00:00:00:26": netip.MustParseAddr("198.51.100.26")}
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	h := ui.New(overviewTestDeps{d: d}, ui.Options{Role: func(*http.Request) ui.Role { return ui.RoleManage }})
	page := httptest.NewRecorder()
	h.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/devices", nil))
	_, displayed, _ := strings.Cut(page.Body.String(), `name="displayed" value="`)
	displayed, _, _ = strings.Cut(displayed, `"`)
	if page.Code != http.StatusOK || displayed == "" || !strings.Contains(page.Body.String(), `name="split" value="`+mac+`" checked`) {
		t.Fatal("the Devices page did not offer the inherited VPN-on row")
	}
	form := url.Values{"rev": {ui.Revision(d.Config())}, "displayed": {displayed}, "split": {mac}}
	r := httptest.NewRequest(http.MethodPost, "/devices", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	saved := httptest.NewRecorder()
	h.ServeHTTP(saved, r)
	applied := d.Config()
	if saved.Code != http.StatusSeeOther || applied.Networks[0].Mode != model.ModeOff ||
		!slices.ContainsFunc(applied.Clients, func(cl model.Client) bool { return cl.MAC == mac && cl.Mode == model.ModeSplit }) {
		t.Fatalf("turning the new-device default off failed to pin the existing device, HTTP %d", saved.Code)
	}
	state := d.subscriptions.states["sample"]
	tag := model.ManagedTarget("sample", state.snapshot.Selection.Node)
	d.health[tag] = &health{known: true, ok: true, checked: time.Now(), latency: 42 * time.Millisecond}
	for _, tc := range []struct {
		name, status, detail string
		unavailable          bool
		expires              time.Time
	}{
		{"active", "Working", "Current connection", false, time.Now().Add(90 * 24 * time.Hour)},
		{"unavailable", "No connection", "No subscription node is available.", true, time.Now().Add(90 * 24 * time.Hour)},
		{"expired", "Subscription expired", "Current connection", false, time.Now().Add(-time.Hour)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state.unavailable = tc.unavailable
			state.snapshot.Metadata.Usage = &subscription.Usage{Expire: tc.expires.Unix()}
			d.subscriptions.states["sample"] = state
			page := viewOverview(t, d)
			banner, _, _ := strings.Cut(page, `aria-label="KeenProxy sections"`)
			if !strings.Contains(banner, ">"+tc.status+"</span>") || !strings.Contains(page, tc.detail) ||
				!strings.Contains(page, "KeenProxy handles 1 of 2 devices") || !strings.Contains(page, "New devices connect directly by default.") ||
				strings.Contains(banner, "Home VPN off") {
				t.Errorf("Overview lost the %s path or the separate new-device default", tc.name)
			}
		})
	}
	t.Run("different explicit device paths", func(t *testing.T) {
		d.neighbors["02:00:00:00:00:26"] = netip.MustParseAddr("192.0.2.26")
		applied.Connections = []model.Connection{{ID: "spare", Type: model.ConnLink, Link: "socks5://spare.example.test:1080"}}
		for i := range applied.Clients {
			if applied.Clients[i].MAC == "02:00:00:00:00:26" {
				applied.Clients[i].Mode, applied.Clients[i].Target = model.ModeFull, "spare"
			}
		}
		if err := d.Apply(t.Context(), applied); err != nil {
			t.Fatal(err)
		}
		page := viewOverview(t, d)
		banner, _, _ := strings.Cut(page, `aria-label="KeenProxy sections"`)
		if !strings.Contains(banner, ">Device-specific routing</span>") || !strings.Contains(page, "KeenProxy handles 2 of 2 devices") ||
			!strings.Contains(page, "New devices connect directly by default.") || strings.Contains(page, "Current connection:") {
			t.Error("Overview presented two device-specific routes as one connection")
		}
	})
}

func TestOverviewRedactsLegacySubscriptionSnapshot(t *testing.T) {
	const privateLink = "https://provider.example/catalog?account=synthetic-token&device=router"
	const echoedLink = "https://provider.example/catalog?device=router&account=synthetic-token"
	const redirectedPath = "https://provider.example/catalog/legacy-private-path"
	source := subscription.Source{ID: "sample", URL: privateLink}
	d := newOverviewTestDaemon(t, source)
	provider := new(subscriptionTestProvider)
	provider.response.Store(&subscriptionTestResponse{body: subscriptionFirst + "\n" + subscriptionSecond})
	d.subscriptions.fetcher = subscription.NewFetcher("", provider)
	result := d.subscriptions.fetcher.Fetch(t.Context(), source)
	if result.State != subscription.StateReady || len(result.Nodes) != 2 {
		t.Fatal("fixture did not produce two valid node IDs")
	}
	nodes := result.Nodes
	nodes[0].Name = "First " + echoedLink
	lastSuccess := time.Now().Add(-time.Hour)
	snapshot := subscriptionSnapshot{
		Nodes: nodes, LastSuccess: lastSuccess,
		Metadata: subscription.Metadata{
			Title: "Test VPN " + echoedLink, Announce: "Maintenance " + echoedLink,
			SupportURL: "https://help.example/?next=" + url.QueryEscape(echoedLink),
			ProfileURL: redirectedPath,
			Usage:      &subscription.Usage{Total: 200 << 30, Expire: time.Now().Add(48 * time.Hour).Unix()},
		},
	}
	file := d.subscriptionSnapshotPath(d.cfg)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]subscriptionSnapshot{subscriptionFingerprint(source): snapshot})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	d.loadSubscriptionSnapshotsLocked(t.Context(), d.cfg)
	status := d.Subscriptions()[0]
	if len(status.Nodes) != 2 || status.Nodes[0].ID != nodes[0].ID || status.Nodes[1].Name != "Second" ||
		status.LastSuccess == nil || !status.LastSuccess.Equal(lastSuccess) || status.Metadata.Usage.Expire != snapshot.Metadata.Usage.Expire {
		t.Fatal("restoring the snapshot changed usable nodes or the last update and expiry")
	}
	if status.Metadata.SupportURL != "" || status.Metadata.ProfileURL != "" {
		t.Error("restoring the snapshot exposed an unverified metadata link")
	}
	if restored := d.subscriptionCompileInputLocked()[source.ID]; len(restored) != 2 || restored[0].Link != nodes[0].Link {
		t.Error("sanitizing the snapshot changed its routing data")
	}
	page := viewOverview(t, d)
	for _, want := range []string{"Test VPN [redacted]", "Maintenance [redacted]", "First [redacted]", "Second"} {
		if !strings.Contains(page, want) {
			t.Errorf("view overview is missing safe text %q", want)
		}
	}
	if strings.Contains(page, "synthetic-token") || strings.Contains(page, "legacy-private-path") || provider.requests.Load() != 1 {
		t.Error("view overview exposed a cached credential or fetched the provider again")
	}
}

func TestRoutingHidesLegacyRulesWithoutVerifiedHWID(t *testing.T) {
	source := subscription.Source{ID: "sample", URL: "https://fixture.example/catalog", SendHWID: true}
	var hwid string
	transport := diagnosticTransport(func(req *http.Request) (*http.Response, error) {
		hwid = req.Header.Get("X-HWID")
		return &http.Response{
			StatusCode: http.StatusOK, Header: make(http.Header),
			Body: io.NopCloser(strings.NewReader(subscriptionFirst)),
		}, nil
	})
	original := filepath.Join(t.TempDir(), "identity")
	result := subscription.NewFetcher(original, transport).Fetch(t.Context(), source)
	if result.State != subscription.StateReady || hwid == "" {
		t.Fatal("fixture did not produce a catalog with an HWID")
	}
	ref := "geosite:archived-device-" + hwid
	result.Nodes[0].Name = "Archived node " + hwid
	if result.HWIDFingerprint == "" || strings.Contains(result.HWIDFingerprint, hwid) {
		t.Fatal("fetch did not provide an opaque identity fingerprint")
	}
	for _, name := range []string{"missing", "different", "legacy without proof", "rules from another identity"} {
		t.Run(name, func(t *testing.T) {
			d := newOverviewTestDaemon(t, source)
			identity := filepath.Join(t.TempDir(), "identity")
			catalogFingerprint, rulesFingerprint := result.HWIDFingerprint, result.HWIDFingerprint
			var title, nodeName string
			switch name {
			case "different":
				if err := os.WriteFile(identity, []byte(strings.Repeat("b", 32)), 0o600); err != nil {
					t.Fatal(err)
				}
			case "legacy without proof":
				identity = original
				catalogFingerprint, rulesFingerprint = "", ""
			case "rules from another identity":
				identity = original
				rulesFingerprint = "different-fingerprint"
				title, nodeName = "Archived provider [redacted]", "Archived node [redacted]"
			}
			raw, err := json.Marshal(map[string]subscriptionSnapshot{
				subscriptionFingerprint(source): {
					Nodes: result.Nodes, LastSuccess: time.Now(), RulesWithheld: true,
					HWIDFingerprint: catalogFingerprint,
					Metadata:        subscription.Metadata{Title: "Archived provider " + hwid},
					Rules: &rulesSnapshot{HWIDFingerprint: rulesFingerprint, Built: &compile.ProviderRules{
						RouteOrder: "block-direct-proxy",
						Rules: []compile.ProviderRule{{Key: "proxy:" + ref, Source: ref, Label: hwid,
							Action: "proxy", Kind: "site", Suffix: []string{"fixture-only.example"}}},
					}},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			d.subscriptions.fetcher = subscription.NewFetcher(identity, transport)
			path := d.subscriptionSnapshotPath(d.cfg)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			d.loadSubscriptionSnapshotsLocked(t.Context(), d.cfg)
			rules, _, state := d.ProviderRules()
			if state != ProviderRulesPending || len(rules.Rules) != 0 {
				t.Errorf("restored unverified rules with state %q and %d rule rows", state, len(rules.Rules))
			}
			status := d.Subscriptions()[0]
			if len(status.Nodes) != 1 || status.Metadata.Title != title || status.Nodes[0].Name != nodeName ||
				!status.RulesWithheld || !status.Refreshing {
				t.Error("restore should retain the catalog and withholding, drop unverified text and queue a fresh evaluation")
			}
			for _, role := range []ui.Role{ui.RoleView, ui.RoleManage} {
				page := ui.New(overviewTestDeps{d: d}, ui.Options{Role: func(*http.Request) ui.Role { return role }})
				w := httptest.NewRecorder()
				page.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/routing", nil))
				if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Provider rules are pending evaluation.") {
					t.Errorf("routing did not render pending rules for role %v", role)
				}
				if strings.Contains(w.Body.String(), hwid) || strings.Contains(w.Body.String(), `name="rule"`) {
					t.Errorf("routing rendered an unverified label or key for role %v", role)
				}
			}
		})
	}
}

func TestOverviewKeepsExpiryAfterFailedSubscriptionRefresh(t *testing.T) {
	source := subscription.Source{ID: "sample", URL: "https://provider.example/catalog"}
	d := newOverviewTestDaemon(t, source)
	now := time.Now()
	lastSuccess := now.Add(-24 * time.Hour)
	expiry := now.Add(-time.Hour).Unix()
	request := &subscriptionRefresh{source: source}
	d.subscriptions.states = map[string]appliedSubscription{source.ID: {
		source: source, request: request,
		snapshot: subscriptionSnapshot{
			LastSuccess: lastSuccess, Nodes: []subscription.Node{{ID: "123456789abcdef0123456789abcdef0", Name: "Cached node"}},
			Metadata: subscription.Metadata{
				Title: "Cached VPN", ProfileURL: "https://account.example/renew",
				Usage: &subscription.Usage{Total: 200 << 30, Expire: expiry},
			},
		},
	}}
	d.finishSubscriptionRefreshLocked(request, subscriptionAttempt{at: now, result: subscription.Result{
		State: subscription.StateHTTPError, Error: "Synthetic provider error",
		Metadata: subscription.Metadata{Announce: "Provider notice"},
	}})
	status := d.Subscriptions()[0]
	if status.State != subscription.StateHTTPError || len(status.Nodes) != 1 || status.LastSuccess == nil || !status.LastSuccess.Equal(lastSuccess) ||
		status.Metadata.Usage == nil || status.Metadata.Usage.Expire != expiry {
		t.Error("a failed refresh discarded cached subscription facts")
	}
	page := viewOverview(t, d)
	for _, want := range []string{">Expired</span>", "Last update failed", `href="https://account.example/renew"`, "Provider notice", "Cached VPN"} {
		if !strings.Contains(page, want) {
			t.Errorf("view overview is missing %q after a failed refresh", want)
		}
	}
	if strings.Contains(page, ">Active</span>") || strings.Contains(page, "Synthetic provider error") {
		t.Error("the page presented a failed refresh as active or printed a raw error")
	}

	state := d.subscriptions.states[source.ID]
	state.request = request
	d.subscriptions.states[source.ID] = state
	d.finishSubscriptionRefreshLocked(request, subscriptionAttempt{at: now.Add(time.Second), result: subscription.Result{
		State:    subscription.StateHTTPError,
		Metadata: subscription.Metadata{Usage: &subscription.Usage{Download: 100}},
	}})
	if usage := d.Subscriptions()[0].Metadata.Usage; usage == nil || usage.Expire != expiry || usage.Total != 200<<30 {
		t.Error("partial usage from a failed refresh erased the last accepted quota or expiry")
	}
}

func TestRoutingStatusChecksTheRunningEngine(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.Connections = []model.Connection{{ID: "local-egress", Type: model.ConnSingBox, Outbound: map[string]any{"type": "direct"}}}
	cfg.Networks = []model.Network{{Name: "Home", CIDR: "192.0.2.0/24", Mode: model.ModeFull, Target: "local-egress"}}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{})
	t.Cleanup(d.shutdown)
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	d.neighbors = map[string]netip.Addr{"02:00:00:00:00:01": netip.MustParseAddr("192.0.2.2")}
	if status := d.RoutingStatus(); !status.Ready || status.Devices != 1 || status.ManagedDevices != 1 || status.TargetClasses["local-egress"] != stats.TargetDirect {
		t.Fatal("the running core and covered device should be visible with the custom direct target")
	}
	if err := d.eng.Close(); err != nil {
		t.Fatal(err)
	}
	if status := d.RoutingStatus(); !d.planOn || d.planPending || status.Ready || status.ManagedDevices != 0 {
		t.Fatal("the installed plan reported readiness with no running engine")
	}
}

func TestOverviewUsesStaticLeavesOfRawGroups(t *testing.T) {
	const target = "test-route"
	for _, tc := range []struct {
		name, banner, detail, summary string
		direct, mixed, roundRobin     bool
	}{
		{"five selectors ending in direct", "Direct connection", "routes directly", "Direct connection", true, false, false},
		{"mixed round robin", "Connection routing", "Traffic follows connection Test route", "Traffic follows connection Test route", false, true, true},
		{"mixed selector", "Connection routing", "Traffic follows connection Test route", "Traffic follows connection Test route", false, true, false},
		{"pure tunnel selector", "Working", "Test route", "All traffic through VPN", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdMemoryLimit(t)
			cfg := quietConfig(t)
			cfg.Networks = []model.Network{{Name: "Home", CIDR: "192.0.2.0/24", Mode: model.ModeFull, Target: target}}
			if tc.direct {
				id := target
				for i := 1; i <= 5; i++ {
					next := fmt.Sprintf("selector-%d", i)
					if i == 5 {
						next = model.TargetDirect
					}
					cfg.Connections = append(cfg.Connections, model.Connection{ID: id, Name: "Test route", Type: model.ConnSingBox,
						Outbound: map[string]any{"type": "selector", "outbounds": []string{next}}})
					id = next
				}
			} else {
				group := map[string]any{"type": "selector", "outbounds": []string{"vpn"}}
				if tc.mixed {
					group["outbounds"] = []string{model.TargetDirect, "vpn"}
					if tc.roundRobin {
						group["type"], group["mode"], group["url"] = "urltest", "round_robin", "http://127.0.0.1:1/generate_204"
					} else {
						group["default"] = "vpn"
					}
				}
				cfg.Connections = []model.Connection{
					{ID: "vpn", Type: model.ConnLink, Link: subscriptionFirst},
					{ID: target, Name: "Test route", Type: model.ConnSingBox, Outbound: group},
				}
			}
			d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{})
			t.Cleanup(d.shutdown)
			if err := d.Apply(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			d.neighbors = map[string]netip.Addr{"02:00:00:00:00:01": netip.MustParseAddr("192.0.2.2")}
			d.health[target] = &health{known: true, ok: true, checked: time.Now(), latency: 35 * time.Millisecond}
			page := viewOverview(t, d)
			banner, _, _ := strings.Cut(page, `aria-label="KeenProxy sections"`)
			if !strings.Contains(banner, ">"+tc.banner+"</span>") || !strings.Contains(banner, tc.detail) ||
				!strings.Contains(page, `<p class="clip">`+tc.summary) || !strings.Contains(page, "KeenProxy handles 1 of 1 devices") {
				t.Errorf("overview did not show %q with summary %q for the configured leaves", tc.banner, tc.summary)
			}
			if tc.mixed && (strings.Contains(page, "All traffic through VPN") || strings.Contains(page, "Direct connection") ||
				strings.Contains(page, "New devices connect directly by default")) {
				t.Error("mixed target was presented as one type of route")
			}

			d.mu.Lock()
			d.health[target].record(false, 0, "probe failed", time.Now())
			d.mu.Unlock()
			page = viewOverview(t, d)
			banner, _, _ = strings.Cut(page, `aria-label="KeenProxy sections"`)
			if !strings.Contains(banner, `>No connection</span>`) || !strings.Contains(banner, "The main connection is unavailable.") {
				t.Error("overview did not warn about the failed main-connection probe")
			}
			if !strings.Contains(page, `<p class="clip">`+tc.summary) || !strings.Contains(page, "KeenProxy handles 1 of 1 devices") {
				t.Error("the failed probe changed the routing summary or device coverage")
			}
		})
	}
}

func TestOverviewBlockingPaths(t *testing.T) {
	const sourceID = "sample"
	auto := model.ManagedTarget(sourceID, "auto")
	for _, tc := range []struct {
		name, target, reserve, connectionFallback, detail string
	}{
		{"named block reserve", auto, "reject", "", "No subscription node is available."},
		{"built-in block fallback", auto, model.TargetBlock, "", "No subscription node is available."},
		{"block-only selector", "blocking-group", "", "", "The main connection is unavailable."},
		{"blocked active primary with direct failover", "reject", "", model.TargetDirect, "The main connection is unavailable."},
		{"blocked active reserve with direct failover", auto, "reject", model.TargetDirect, "No subscription node is available."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdMemoryLimit(t)
			cfg := quietConfig(t)
			cfg.Networks = []model.Network{{Name: "Home", CIDR: "192.0.2.0/24", Mode: model.ModeFull, Target: tc.target}}
			cfg.Connections = []model.Connection{
				{ID: "reject", Type: model.ConnSingBox, Fallback: tc.connectionFallback, Outbound: map[string]any{"type": "block"}},
				{ID: "blocking-group", Type: model.ConnSingBox, Outbound: map[string]any{
					"type": "selector", "outbounds": []string{"reject"},
				}},
			}
			if tc.target == auto {
				cfg.Subscriptions = []subscription.Source{{ID: sourceID, URL: "https://provider.example/catalog", Fallback: tc.reserve}}
			}
			d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{})
			t.Cleanup(d.shutdown)
			// A saved source can start with no catalog or probe results.
			d.loadSubscriptionSnapshotsLocked(t.Context(), cfg)
			if err := d.Apply(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			page := viewOverview(t, d)
			_, banner, _ := strings.Cut(page, `<div class="overview-status">`)
			banner, _, _ = strings.Cut(banner, `</div>`)
			if !strings.Contains(banner, `class="chip warn">No connection</span>`) || !strings.Contains(banner, tc.detail+"</p>") {
				t.Errorf("overview should show the outage before probing the blocking path, got %s", banner)
			}
		})
	}
}

func newOverviewTestDaemon(t *testing.T, source subscription.Source) *Daemon {
	t.Helper()
	d := New(Options{RuleSetDir: filepath.Join(t.TempDir(), "rules")})
	d.cfg = &model.Config{Subscriptions: []subscription.Source{source}}
	d.cfg.RouteHomeThroughSubscription(source.ID, netip.MustParsePrefix("192.0.2.0/24"))
	return d
}

func viewOverview(t *testing.T, d *Daemon) string {
	t.Helper()
	page := ui.New(overviewTestDeps{d: d}, ui.Options{Role: func(*http.Request) ui.Role { return ui.RoleView }})
	w := httptest.NewRecorder()
	page.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "View only") {
		t.Fatalf("view account's overview returned HTTP %d", w.Code)
	}
	return w.Body.String()
}

type overviewTestDeps struct {
	ui.Deps
	d *Daemon
}

func (v overviewTestDeps) Config() *model.Config          { return v.d.Config() }
func (v overviewTestDeps) BrokenConfig() *ui.BrokenConfig { return nil }
func (v overviewTestDeps) GroupOverlaps(cfg *model.Config) []ui.GroupOverlap {
	var out []ui.GroupOverlap
	for _, o := range v.d.GroupOverlaps(cfg) {
		out = append(out, ui.GroupOverlap{Group: o.Group, Other: o.Other, Provider: o.Provider, Wins: o.Wins, Count: o.Count, Example: o.Example})
	}
	return out
}
func (v overviewTestDeps) Devices() []ui.DiscoveredDevice {
	var result []ui.DiscoveredDevice
	for _, device := range v.d.Devices() {
		result = append(result, ui.DiscoveredDevice{MAC: device.MAC, IP: device.IP, Name: device.Hostname})
	}
	return result
}

func (v overviewTestDeps) Apply(ctx context.Context, cfg *model.Config, revision string) error {
	return v.d.ApplyIfCurrent(ctx, cfg, revision)
}

func (v overviewTestDeps) OverviewStatus() ui.OverviewStatus {
	routing := v.d.RoutingStatus()
	status := ui.OverviewStatus{Ready: routing.Ready, Devices: routing.Devices, ManagedDevices: routing.ManagedDevices,
		HomeTargets: routing.HomeTargets,
		Connections: make(map[string]ui.ConnectionStatus)}
	for id, probe := range routing.Health {
		status.Connections[id] = ui.ConnectionStatus{Checked: !probe.Checked.IsZero(), Available: probe.OK, LatencyMS: probe.Latency}
	}
	for id, failover := range routing.Failover {
		connection := status.Connections[id]
		connection.Active = failover.Active
		connection.ActiveClass = routing.ActiveTargetClasses[id]
		status.Connections[id] = connection
	}
	for id, class := range routing.TargetClasses {
		connection := status.Connections[id]
		connection.Class = class
		status.Connections[id] = connection
	}
	return status
}
func (v overviewTestDeps) TrafficSeries() []stats.Point { return nil }

func (v overviewTestDeps) Subscriptions() []ui.AppliedSubscription {
	statuses := v.d.Subscriptions()
	var subs []ui.AppliedSubscription
	for _, status := range statuses {
		sub := ui.AppliedSubscription{
			ID: status.ID, State: status.State, Metadata: status.Metadata, Unavailable: status.Unavailable,
			ActiveNode: status.ActiveNode, SwitchReason: status.SwitchReason,
			RulesState: string(status.RulesState), RulesWithheld: status.RulesWithheld,
		}
		if status.LastSuccess != nil {
			sub.LastSuccess = *status.LastSuccess
		}
		for _, node := range status.Nodes {
			sub.Nodes = append(sub.Nodes, ui.SubscriptionNode{ID: node.ID, Name: node.Name, Health: node.Health, LatencyMS: node.LatencyMS})
		}
		subs = append(subs, sub)
	}
	return subs
}

func (v overviewTestDeps) ProviderRules() ui.RoutingRules {
	rules, settings, state := v.d.ProviderRules()
	result := ui.RoutingRules{State: string(state), HasProfile: rules.RouteOrder != "", GlobalProxy: rules.GlobalProxy}
	if settings != nil {
		result.Source = settings.Source
	}
	for _, rule := range rules.Rules {
		result.Rules = append(result.Rules, ui.RoutingRule{
			Key: rule.Key, Source: rule.Source, Action: rule.Action, Kind: rule.Kind, Unavailable: rule.Unavailable,
		})
	}
	return result
}
