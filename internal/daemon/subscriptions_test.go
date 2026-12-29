package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/stats"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

const subscriptionFirst = "vless://11111111-2222-3333-4444-555555555555@127.0.0.1:12340?encryption=none#First"
const subscriptionSecond = "vless://11111111-2222-3333-4444-555555555555@127.0.0.1:12341?encryption=none#Second"

func refreshAppliedSubscription(t *testing.T, d *Daemon, id string) {
	t.Helper()
	if err := d.RefreshSubscriptionIfCurrent(id, model.ConfigRevision(d.Config())); err != nil {
		t.Fatalf("refresh subscription %q: %v", id, err)
	}
}

func TestPageSubscriptionRefreshRequiresCurrentConfig(t *testing.T) {
	const first, second = "sample", "other"
	next := time.Now().Add(time.Hour)
	d := &Daemon{
		cfg: &model.Config{Subscriptions: []subscription.Source{
			{ID: first, URL: "https://provider.example/saved"},
			{ID: second, URL: "https://other.example/saved"},
		}},
		subscriptions: subscriptionRuntime{
			states: map[string]appliedSubscription{first: {next: next}, second: {next: next}},
			wake:   make(chan struct{}, 1),
		},
	}
	checkScheduled := func(got SubscriptionStatus) {
		t.Helper()
		if got.NextRefresh == nil || !got.NextRefresh.Equal(next) || got.Refreshing {
			t.Fatalf("source %q lost its scheduled refresh: %+v", got.ID, got)
		}
	}
	rev := model.ConfigRevision(d.Config())
	d.cfg.Subscriptions[1].URL = "https://other.example/replaced"
	if err := d.RefreshSubscriptionIfCurrent(second, rev); !errors.Is(err, model.ErrConfigChanged) {
		t.Fatalf("stale refresh returned %v", err)
	}
	for _, got := range d.Subscriptions() {
		checkScheduled(got)
	}
	if len(d.subscriptions.wake) != 0 {
		t.Fatal("stale form woke the refresh worker")
	}
	if err := d.RefreshSubscriptionIfCurrent(second, model.ConfigRevision(d.Config())); err != nil {
		t.Fatal(err)
	}
	statuses := d.Subscriptions()
	checkScheduled(statuses[0])
	if secondStatus := statuses[1]; secondStatus.ID != second || secondStatus.NextRefresh != nil || !secondStatus.Refreshing || len(d.subscriptions.wake) != 1 {
		t.Fatalf("current form did not queue the second source: %+v", secondStatus)
	}
}

type subscriptionTestResponse struct {
	body, title string
	headers     http.Header
}

type subscriptionTestProvider struct {
	response atomic.Pointer[subscriptionTestResponse]
	requests atomic.Int32
}

func (p *subscriptionTestProvider) RoundTrip(*http.Request) (*http.Response, error) {
	p.requests.Add(1)
	r := p.response.Load()
	headers := r.headers.Clone()
	if headers == nil {
		headers = make(http.Header)
	}
	headers.Set("profile-title", r.title)
	return &http.Response{StatusCode: http.StatusOK, Header: headers, Body: io.NopCloser(strings.NewReader(r.body))}, nil
}

func newSubscriptionTestDaemon(t *testing.T, provider http.RoundTripper) (*Daemon, *model.Config) {
	t.Helper()
	holdMemoryLimit(t)
	base := quietConfig(t)
	base.Failover.URL = "https://127.0.0.1:12342/"
	path := writeSavedConfig(t, base)
	d := newMemoryDaemon(t, path, &gateRunner{})
	d.subscriptions.fetcher = subscription.NewFetcher(filepath.Join(t.TempDir(), "identity"), provider)
	t.Cleanup(d.shutdown)
	base.Subscriptions = []subscription.Source{{ID: "sample", URL: "https://provider.example/sample-private-token"}}
	base.Groups = []model.Group{{Name: "Video", Target: "subscription:sample:auto", Entries: []string{"video.example"}}}
	return d, base
}

func runSubscriptionTestWorker(t *testing.T, d *Daemon) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.runSubscriptions(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

func awaitSubscriptionStatus(t *testing.T, d *Daemon, check func(SubscriptionStatus) bool) SubscriptionStatus {
	t.Helper()
	var status []SubscriptionStatus
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		status = d.Subscriptions()
		if len(status) == 1 && check(status[0]) {
			return status[0]
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("unexpected subscription status: %+v", status)
	return SubscriptionStatus{}
}

func requireSubscriptionSelection(t *testing.T, d *Daemon, tag string) context.Context {
	t.Helper()
	out, ctx, ok := d.eng.Outbound("subscription:sample:auto")
	if !ok {
		t.Fatal("automatic route selector is absent")
	}
	if got := stats.Resolve(out).Tag(); got != tag {
		t.Fatalf("automatic route selects %q, want %q", got, tag)
	}
	return ctx
}

func TestSubscriptionPreviewApplyRefreshAndRestart(t *testing.T) {
	const account = "https://provider.example/account"
	provider := new(subscriptionTestProvider)
	provider.response.Store(&subscriptionTestResponse{body: subscriptionFirst + "\n" + subscriptionSecond, title: "Test provider"})
	d, cfg := newSubscriptionTestDaemon(t, provider)
	source := cfg.Subscriptions[0]
	preview := d.PreviewSubscriptionDetails(t.Context(), source).Status
	if preview.State != "ready" || len(preview.Nodes) != 2 || preview.Nodes[0].Name != "First" || len(d.Subscriptions()) != 0 {
		t.Fatalf("preview did not return two draft-only nodes: %+v", preview)
	}
	cfg.Groups = append(cfg.Groups, model.Group{Name: "Pinned", Target: model.ManagedTarget(source.ID, preview.Nodes[1].ID), Entries: []string{"pin.example"}})
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if got := provider.requests.Load(); got != 1 {
		t.Fatalf("Apply did not reuse the validated preview, requests=%d", got)
	}
	first := model.ManagedTarget(source.ID, preview.Nodes[0].ID)
	engineCtx := requireSubscriptionSelection(t, d, first)
	saved, err := os.ReadFile(d.opt.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	runSubscriptionTestWorker(t, d)
	provider.response.Store(&subscriptionTestResponse{body: subscriptionSecond + "\n" + subscriptionFirst, title: "Updated notice",
		headers: http.Header{"Profile-Web-Page-Url": {account}}})
	refreshAppliedSubscription(t, d, source.ID)
	beforeFailure := awaitSubscriptionStatus(t, d, func(got SubscriptionStatus) bool {
		return got.State == "ready" && got.Metadata.Title == "Updated notice"
	})
	if beforeFailure.Nodes[0].Name != "Second" || beforeFailure.ActiveNode != preview.Nodes[0].ID || requireSubscriptionSelection(t, d, first) != engineCtx {
		t.Fatalf("refresh did not preserve the active engine and expose provider order: %+v", beforeFailure)
	}

	provider.response.Store(&subscriptionTestResponse{headers: http.Header{"X-Hwid-Max-Devices-Reached": []string{"true"}}})
	refreshAppliedSubscription(t, d, source.ID)
	afterFailure := awaitSubscriptionStatus(t, d, func(got SubscriptionStatus) bool { return got.State == "hwid_limit" })
	if len(afterFailure.Nodes) != 2 || afterFailure.LastSuccess == nil || !afterFailure.LastSuccess.Equal(*beforeFailure.LastSuccess) {
		t.Fatalf("device-limit response discarded the last working snapshot: %+v", afterFailure)
	}
	if raw, err := os.ReadFile(d.opt.ConfigPath); err != nil || !bytes.Equal(saved, raw) {
		t.Fatal("refresh changed the saved YAML")
	}
	file := d.subscriptionSnapshotPath(cfg)
	info, err := os.Stat(file)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot is missing or publicly readable: %v, %v", info, err)
	}

	d.shutdown()
	reopened := New(d.opt)
	t.Cleanup(reopened.shutdown)
	if _, err := reopened.startLocked(t.Context()); err != nil {
		t.Fatal(err)
	}
	got := reopened.Subscriptions()
	if len(got) != 1 || got[0].State != "ready" || got[0].ActiveNode != preview.Nodes[0].ID || got[0].Metadata.Title != "Updated notice" || got[0].Metadata.ProfileURL != account {
		t.Fatalf("last usable snapshot and active selection were not restored: %+v", got)
	}
	requireSubscriptionSelection(t, reopened, first)
}

func TestSubscriptionFailoverWaitsForFailureAndStaysOnReplacement(t *testing.T) {
	provider := new(subscriptionTestProvider)
	provider.response.Store(&subscriptionTestResponse{body: subscriptionFirst + "\n" + subscriptionSecond})
	d, cfg := newSubscriptionTestDaemon(t, provider)
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	nodes := d.Subscriptions()[0].Nodes
	first, second := model.ManagedTarget("sample", nodes[0].ID), model.ManagedTarget("sample", nodes[1].ID)
	originalCtx := requireSubscriptionSelection(t, d, first)

	now := time.Now()
	d.health[first], d.health[second] = &health{}, &health{}
	d.health[first].record(false, 0, "unavailable", now)
	d.health[second].record(true, time.Millisecond, "", now)
	d.switchSubscriptionsLocked(now.Add(59 * time.Second))
	requireSubscriptionSelection(t, d, first)
	d.switchSubscriptionsLocked(now.Add(60 * time.Second))
	requireSubscriptionSelection(t, d, first)
	d.health[second].record(true, time.Millisecond, "", now.Add(time.Minute))
	d.switchSubscriptionsLocked(now.Add(60 * time.Second))
	if requireSubscriptionSelection(t, d, second) != originalCtx {
		t.Fatal("live failover restarted the core")
	}
	status := d.Subscriptions()[0]
	if status.ActiveNode != nodes[1].ID || status.SwitchReason != "failure" || status.LastSwitch == nil || status.Unavailable {
		t.Fatalf("successful failover status: %+v", status)
	}

	d.health[first].record(true, time.Millisecond, "", now.Add(time.Minute))
	d.switchSubscriptionsLocked(now.Add(10 * time.Minute))
	requireSubscriptionSelection(t, d, second)
	d.health[first].record(false, 0, "unavailable", now.Add(11*time.Minute))
	d.health[second].record(false, 0, "unavailable", now.Add(11*time.Minute))
	d.switchSubscriptionsLocked(now.Add(12 * time.Minute))
	requireSubscriptionSelection(t, d, second)
	if !d.Subscriptions()[0].Unavailable {
		t.Fatal("all candidates are down but automatic route is advertised as available")
	}
}

func TestSubscriptionRefreshStorageFailurePreservesRunningSnapshot(t *testing.T) {
	provider := new(subscriptionTestProvider)
	provider.response.Store(&subscriptionTestResponse{body: subscriptionFirst})
	d, cfg := newSubscriptionTestDaemon(t, provider)
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	before := d.Subscriptions()[0]
	path := d.subscriptionSnapshotPath(cfg)
	if err := os.Rename(path, path+".before"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	provider.response.Store(&subscriptionTestResponse{body: subscriptionSecond})
	runSubscriptionTestWorker(t, d)
	refreshAppliedSubscription(t, d, "sample")
	after := awaitSubscriptionStatus(t, d, func(got SubscriptionStatus) bool { return got.State == "activation_error" })
	if len(after.Nodes) != 1 || after.Nodes[0].ID != before.ActiveNode || !after.LastSuccess.Equal(*before.LastSuccess) {
		t.Fatalf("uncommitted candidate leaked into applied status: %+v", after)
	}
	requireSubscriptionSelection(t, d, model.ManagedTarget("sample", before.ActiveNode))
}

func TestSubscriptionSnapshotKeepsTwoSavedGenerations(t *testing.T) {
	provider := new(subscriptionTestProvider)
	provider.response.Store(&subscriptionTestResponse{body: subscriptionFirst})
	d, cfg := newSubscriptionTestDaemon(t, provider)
	var paths []string
	for _, endpoint := range []string{"first", "second", "third"} {
		cfg.Subscriptions[0].URL = "https://provider.example/" + endpoint
		if err := d.Apply(t.Context(), cfg); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, d.subscriptionSnapshotPath(cfg))
		cfg = d.Config()
	}
	if _, err := os.Stat(paths[0]); !os.IsNotExist(err) {
		t.Fatalf("oldest private snapshot survived two config saves: %v", err)
	}
	for _, path := range paths[1:] {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("snapshot for current or previous YAML was lost: %v", err)
		}
	}
}

func TestSubscriptionProbeBatchPrioritizesActiveAndPinnedNodes(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	d.cfg = &model.Config{Failover: model.Failover{Interval: 15}}
	now := time.Now()
	tags := make([]string, 47)
	for i := range tags {
		tags[i] = model.ManagedTarget("sample", fmt.Sprintf("%032x", i+1))
	}
	_, activeID, _ := model.ParseManagedTarget(tags[46])
	d.subscriptions.states = map[string]appliedSubscription{
		"sample": {snapshot: subscriptionSnapshot{Selection: subscriptionSelection{Node: activeID}}},
	}
	d.subscriptions.members = tags
	d.subscriptions.selectors = []compile.SubscriptionSelector{{SourceID: "sample", Candidates: tags}}
	d.cfg.Groups = []model.Group{{Name: "Pinned", Target: tags[45]}}
	batch, _ := d.subscriptionProbeBatchLocked(now)
	if !slices.Equal(batch, []string{tags[46], tags[45], tags[0], tags[1]}) {
		t.Fatalf("expected a bounded batch prioritizing active, pinned and provider order: %v", batch)
	}
	for _, tag := range batch {
		d.health[tag] = &health{checked: now, known: true}
	}
	batch, _ = d.subscriptionProbeBatchLocked(now)
	if !slices.Equal(batch, tags[2:6]) {
		t.Fatalf("healthy probe cadence starved untouched candidates: %v", batch)
	}
}

func TestSubscriptionRefreshIgnoresReplacedSource(t *testing.T) {
	provider := new(subscriptionTestProvider)
	provider.response.Store(&subscriptionTestResponse{body: subscriptionFirst})
	d, cfg := newSubscriptionTestDaemon(t, provider)
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	refreshAppliedSubscription(t, d, "sample")
	d.mu.Lock()
	request := d.nextSubscriptionRefreshLocked(time.Now())
	d.mu.Unlock()
	if request == nil {
		t.Fatal("scheduled refresh was not claimed by the worker")
	}
	stale := d.fetchSubscription(t.Context(), request.source, false)

	cfg = d.Config()
	cfg.Subscriptions[0].URL = "https://provider.example/replacement"
	provider.response.Store(&subscriptionTestResponse{body: subscriptionSecond})
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.finishSubscriptionRefreshLocked(request, stale)
	d.mu.Unlock()
	got := d.Subscriptions()[0]
	if len(got.Nodes) != 1 || got.Nodes[0].Name != "Second" {
		t.Fatalf("old provider overrode the replacement configuration: %+v", got)
	}
}

func TestSubscriptionRefreshReconcilesTheCoreWithoutFirewallOrDNS(t *testing.T) {
	provider := new(subscriptionTestProvider)
	provider.response.Store(&subscriptionTestResponse{body: subscriptionFirst})
	d, cfg := newSubscriptionTestDaemon(t, provider)
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	dns := d.dns
	active := model.ManagedTarget("sample", d.Subscriptions()[0].ActiveNode)
	before := requireSubscriptionSelection(t, d, active)
	// Simulate an existing firewall that cannot be reinstalled during refresh.
	d.opt.Firewall.Run = &gateRunner{fail: true}
	provider.response.Store(&subscriptionTestResponse{body: subscriptionFirst + "\n" + subscriptionSecond})
	runSubscriptionTestWorker(t, d)
	refreshAppliedSubscription(t, d, "sample")
	got := awaitSubscriptionStatus(t, d, func(status SubscriptionStatus) bool {
		return len(status.Nodes) == 2 || status.State == "activation_error"
	})
	if got.State != "ready" || len(got.Nodes) != 2 || d.dns != dns {
		t.Fatalf("refresh depended on or replaced unrelated runtime services: %+v", got)
	}
	if requireSubscriptionSelection(t, d, active) == before {
		t.Fatal("changed outbound set was not activated")
	}
}

func TestSubscriptionRemovalBlocksUntilReplacementResponds(t *testing.T) {
	provider := new(subscriptionTestProvider)
	provider.response.Store(&subscriptionTestResponse{body: subscriptionFirst + "\n" + subscriptionSecond})
	d, cfg := newSubscriptionTestDaemon(t, provider)
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	second := model.ManagedTarget("sample", d.Subscriptions()[0].Nodes[1].ID)
	provider.response.Store(&subscriptionTestResponse{body: subscriptionSecond})
	runSubscriptionTestWorker(t, d)
	refreshAppliedSubscription(t, d, "sample")
	got := awaitSubscriptionStatus(t, d, func(status SubscriptionStatus) bool { return len(status.Nodes) == 1 })
	if got.ActiveNode != "" || !got.Unavailable || got.SwitchReason != "removed" {
		t.Fatalf("removed active did not leave an unavailable selector: %+v", got)
	}
	requireSubscriptionSelection(t, d, model.TargetBlock)

	// Any later core reconciliation (an Apply, a refresh activation, a
	// watchdog recompile) keeps the block: no unchecked node takes over.
	d.mu.Lock()
	out, err := d.compileLocked()
	if err == nil {
		_, err = d.applyCoreLocked(out)
	}
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	requireSubscriptionSelection(t, d, model.TargetBlock)
	if got := d.Subscriptions()[0]; got.ActiveNode != "" || !got.Unavailable || got.SwitchReason != "removed" {
		t.Fatalf("a recompile replaced the block with an unchecked node: %+v", got)
	}

	now := time.Now()
	d.mu.Lock()
	d.health[second] = &health{}
	d.health[second].record(true, time.Millisecond, "", now)
	d.switchSubscriptionsLocked(now)
	d.mu.Unlock()
	requireSubscriptionSelection(t, d, second)
	if got := d.Subscriptions()[0]; got.Unavailable || got.SwitchReason != "removed" {
		t.Fatalf("verified replacement did not clear the unavailable state: %+v", got)
	}
}

func TestSubscriptionRefreshRejectsOnlyMissingPinnedGroup(t *testing.T) {
	firstPort, firstHits := useLocalDiagnosticSOCKS(t)
	otherPort, otherHits := useLocalDiagnosticSOCKS(t)
	firstLink := fmt.Sprintf("socks5://127.0.0.1:%d#First", firstPort)
	otherLink := fmt.Sprintf("socks5://127.0.0.1:%d#Other", otherPort)
	provider := new(subscriptionTestProvider)
	provider.response.Store(&subscriptionTestResponse{body: firstLink + "\n" + otherLink})
	d, cfg := newSubscriptionTestDaemon(t, provider)
	source := cfg.Subscriptions[0]
	preview := d.PreviewSubscriptionDetails(t.Context(), source).Status
	if len(preview.Nodes) != 2 {
		t.Fatalf("expected two supported nodes: %+v", preview)
	}
	pin := model.ManagedTarget(source.ID, preview.Nodes[0].ID)
	other := model.ManagedTarget(source.ID, preview.Nodes[1].ID)
	cfg.Subscriptions[0].Fallback = model.TargetDirect
	cfg.Networks = []model.Network{{Name: "Test LAN", CIDR: "127.0.0.1/32", Mode: model.ModeSplit}}
	cfg.Groups = []model.Group{
		{ID: "before-pin", Name: "Earlier rule", Target: model.TargetDirect, Entries: []string{"203.0.113.70"}},
		{ID: "strict", Name: "Strict pin", Target: pin, NoFallback: true, Entries: []string{"203.0.113.70/31", "pin.example"}},
		{Name: "Ordinary pin", Target: pin, Entries: []string{"203.0.113.73"}},
		{Name: "Other node", Target: other, Entries: []string{"203.0.113.74"}},
	}
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	client := netip.MustParseAddr("127.0.0.1")
	if decision := d.CheckAddress(client, "pin.example"); decision.Target != pin {
		t.Fatalf("the available pin reports %+v", decision)
	}
	reserve := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(reserve.Close)
	request := subscriptionRouteRequests(t, d, reserve, "203.0.113.71")
	if got, err := request("203.0.113.71"); err != nil || got != http.StatusNoContent || firstHits.Load() != 1 {
		t.Fatalf("the initial pin did not reach its node: status=%d err=%v hits=%d", got, err, firstHits.Load())
	}

	d.observeDomain("pin.example.", dnsAnswer(t, "pin.example. 60 IN A 203.0.113.72"))
	d.flushDomains()
	provider.response.Store(&subscriptionTestResponse{body: otherLink})
	runSubscriptionTestWorker(t, d)
	refreshAppliedSubscription(t, d, source.ID)
	status := awaitSubscriptionStatus(t, d, func(status SubscriptionStatus) bool {
		return status.State == "activation_error" || len(status.Nodes) == 1
	})
	if status.State != "ready" || len(status.Nodes) != 1 || status.Nodes[0].ID != preview.Nodes[1].ID {
		t.Fatalf("replacement snapshot was not activated: %+v", status)
	}
	for _, host := range []string{"pin.example", "203.0.113.71"} {
		if decision := d.CheckAddress(client, host); decision.Target != model.TargetBlock || decision.Steps[0].Group != "strict" {
			t.Errorf("address check for %s after refresh: %+v", host, decision)
		}
	}
	if decision := compile.CheckAddress(compile.Input{Config: d.Config()}, client, "pin.example", nil); decision.Target != model.TargetBlock {
		t.Errorf("address check without a snapshot: %+v", decision)
	}
	request = subscriptionRouteRequests(t, d, reserve, "203.0.113.70", "203.0.113.71", "203.0.113.72", "203.0.113.73", "203.0.113.74")
	for _, dest := range []string{"203.0.113.71", "203.0.113.72"} {
		if got, err := request(dest); !subscriptionRouteClosed(err) {
			t.Errorf("the missing pin did not close the connection to %s: status=%d err=%v", dest, got, err)
		}
	}
	for dest, want := range map[string]int{"203.0.113.70": http.StatusOK, "203.0.113.73": http.StatusOK, "203.0.113.74": http.StatusNoContent} {
		if got, err := request(dest); err != nil || got != want {
			t.Errorf("control route to %s: status=%d err=%v, want %d", dest, got, err, want)
		}
	}
	if got := firstHits.Load(); got != 1 {
		t.Errorf("the removed node accepted %d connections, want only the request before refresh", got)
	}
	if got := otherHits.Load(); got != 1 {
		t.Errorf("the other node handled %d requests, want one control request", got)
	}
}

func TestUnavailablePinnedGroupDoesNotUseDirectReserve(t *testing.T) {
	failed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	failedDial := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := failed.Accept()
		if err == nil {
			failedDial <- struct{}{}
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() { _ = failed.Close(); <-done })
	provider := new(subscriptionTestProvider)
	provider.response.Store(&subscriptionTestResponse{body: "socks5://" + failed.Addr().String()})
	d, cfg := newSubscriptionTestDaemon(t, provider)
	cfg.Subscriptions[0].Fallback = model.TargetDirect
	preview := d.PreviewSubscriptionDetails(t.Context(), cfg.Subscriptions[0]).Status
	if len(preview.Nodes) != 1 {
		t.Fatalf("expected one supported node: %+v", preview)
	}
	pin := model.ManagedTarget(cfg.Subscriptions[0].ID, preview.Nodes[0].ID)
	cfg.Groups[0].Entries = []string{"203.0.113.73"}
	cfg.Groups = append(cfg.Groups, model.Group{Name: "Strict pin", Target: pin, NoFallback: true, Entries: []string{"203.0.113.71"}})
	cfg.Networks = []model.Network{{Name: "Test LAN", CIDR: "127.0.0.1/32", Mode: model.ModeSplit}}
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	requireSubscriptionSelection(t, d, pin)
	now := time.Now()
	d.mu.Lock()
	d.health[pin] = &health{}
	d.health[pin].record(false, 0, "unavailable", now)
	d.switchSubscriptionsLocked(now.Add(time.Duration(cfg.Failover.DownAfter) * time.Second))
	d.mu.Unlock()
	requireSubscriptionSelection(t, d, model.TargetDirect)

	var directHits atomic.Int32
	reserve := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		directHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(reserve.Close)
	request := subscriptionRouteRequests(t, d, reserve, "203.0.113.71", "203.0.113.73")
	if got, err := request("203.0.113.71"); !subscriptionRouteClosed(err) || directHits.Load() != 0 {
		t.Fatalf("the failed pin did not close the connection cleanly: status=%d err=%v direct hits=%d", got, err, directHits.Load())
	}
	select {
	case <-failedDial:
	default:
		t.Fatal("the strict route never tried its configured node")
	}
	if got, err := request("203.0.113.73"); err != nil || got != http.StatusOK || directHits.Load() != 1 {
		t.Fatalf("ordinary traffic did not use Direct: status=%d err=%v direct hits=%d", got, err, directHits.Load())
	}
}

func subscriptionRouteClosed(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

// subscriptionRouteRequests uses the current compiled rules, DNS sets and
// selector choices. Local inbounds and post-match dial overrides exercise
// the routes on loopback without packet interception or an external server.
func subscriptionRouteRequests(t *testing.T, d *Daemon, reserve *httptest.Server, dests ...string) func(string) (int, error) {
	t.Helper()
	d.mu.Lock()
	plan, err := d.compileRuntimeLocked()
	selected := make(map[string]string, len(plan.SubscriptionSelectors))
	for _, s := range plan.SubscriptionSelectors {
		if out, _, ok := d.eng.Outbound(s.Tag); ok {
			selected[s.Tag] = stats.Resolve(out).Tag()
		}
	}
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	var runtime map[string]any
	if err := json.Unmarshal(plan.SingBox, &runtime); err != nil {
		t.Fatal(err)
	}
	ports := make(map[string]uint16, len(dests))
	listeners := make([]net.Listener, 0, len(dests))
	inbounds := make([]map[string]any, 0, len(dests))
	for i, dest := range dests {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		listeners = append(listeners, listener)
		port := uint16(listener.Addr().(*net.TCPAddr).Port)
		ports[dest] = port
		inbounds = append(inbounds, map[string]any{
			"type": "direct", "tag": fmt.Sprintf("test-in-%d", i), "listen": "127.0.0.1", "listen_port": port,
			"network": "tcp", "override_address": dest, "override_port": 80,
		})
	}
	runtime["inbounds"] = inbounds
	runtime["log"] = map[string]any{"disabled": true}
	reserveAddr := netip.MustParseAddrPort(reserve.Listener.Addr().String())
	for _, raw := range runtime["route"].(map[string]any)["rules"].([]any) {
		rule := raw.(map[string]any)
		if rule["outbound"] != nil {
			rule["override_address"], rule["override_port"] = reserveAddr.Addr().String(), reserveAddr.Port()
		}
	}
	raw, err := json.Marshal(runtime)
	if err != nil {
		t.Fatal(err)
	}
	var core engine.Engine
	t.Cleanup(func() { _ = core.Close() })
	for _, listener := range listeners {
		_ = listener.Close()
	}
	if _, err := core.Apply(raw); err != nil {
		t.Fatal(err)
	}
	for tag, outbound := range selected {
		if !core.Select(tag, outbound) {
			t.Fatalf("could not restore selector %s to %s", tag, outbound)
		}
	}
	return func(dest string) (int, error) {
		return subscriptionRouteRequest(fmt.Sprintf("127.0.0.1:%d", ports[dest]), net.DialTimeout)
	}
}

// A rejected route can reset during connect, write or read. Return all three
// to the same caller assertion; successful control routes still require HTTP.
func subscriptionRouteRequest(address string, dial func(string, string, time.Duration) (net.Conn, error)) (int, error) {
	conn, err := dial("tcp4", address, 3*time.Second)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return 0, err
	}
	if _, err := io.WriteString(conn, "GET / HTTP/1.0\r\n\r\n"); err != nil {
		return 0, err
	}
	reader := bufio.NewReader(conn)
	// Preserve a close before any response bytes as EOF.
	if _, err := reader.Peek(1); err != nil {
		return 0, err
	}
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

func TestSubscriptionRouteConnectErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		closed bool
	}{
		{"reset", syscall.ECONNRESET, true},
		{"refused", syscall.ECONNREFUSED, false},
		{"timeout", context.DeadlineExceeded, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failure := &net.OpError{Op: "dial", Net: "tcp", Err: tc.err}
			status, err := subscriptionRouteRequest("127.0.0.1:1", func(string, string, time.Duration) (net.Conn, error) {
				return nil, failure
			})
			if status != 0 || !errors.Is(err, tc.err) || subscriptionRouteClosed(err) != tc.closed {
				t.Fatalf("dial error classification: status=%d err=%v closed=%v, want %v", status, err, subscriptionRouteClosed(err), tc.closed)
			}
		})
	}
}

func TestSubscriptionSnapshotRejectsCorruptNodeIdentity(t *testing.T) {
	for _, corrupt := range []string{"mismatched link", "duplicate ID"} {
		t.Run(corrupt, func(t *testing.T) {
			provider := new(subscriptionTestProvider)
			provider.response.Store(&subscriptionTestResponse{body: subscriptionFirst + "\n" + subscriptionSecond})
			d, cfg := newSubscriptionTestDaemon(t, provider)
			if err := d.Apply(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			path := d.subscriptionSnapshotPath(cfg)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var snapshots map[string]subscriptionSnapshot
			if err := json.Unmarshal(raw, &snapshots); err != nil {
				t.Fatal(err)
			}
			for _, snapshot := range snapshots {
				if corrupt == "mismatched link" {
					snapshot.Nodes[0].Link = snapshot.Nodes[1].Link
				} else {
					snapshot.Nodes[1] = snapshot.Nodes[0]
				}
			}
			raw, err = json.Marshal(snapshots)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}

			d.shutdown()
			reopened := New(d.opt)
			t.Cleanup(reopened.shutdown)
			if _, err := reopened.startLocked(t.Context()); err != nil {
				t.Fatal(err)
			}
			got := reopened.Subscriptions()[0]
			if got.State != "pending" || len(got.Nodes) != 0 || !got.Unavailable {
				t.Fatalf("corrupt private snapshot was reused: %+v", got)
			}
		})
	}
}

func newSubscriptionReserveDaemon(t *testing.T, body string) (*Daemon, *model.Config) {
	t.Helper()
	provider := new(subscriptionTestProvider)
	provider.response.Store(&subscriptionTestResponse{body: body})
	d, cfg := newSubscriptionTestDaemon(t, provider)
	cfg.Connections = []model.Connection{{ID: "home", Type: model.ConnLink, Link: "socks5://203.0.113.9:1080"}}
	cfg.Subscriptions[0].Fallback = "home"
	return d, cfg
}

func TestSubscriptionAllDownUsesFallback(t *testing.T) {
	d, cfg := newSubscriptionReserveDaemon(t, subscriptionFirst+"\n"+subscriptionSecond)
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	nodes := d.Subscriptions()[0].Nodes
	first, second := model.ManagedTarget("sample", nodes[0].ID), model.ManagedTarget("sample", nodes[1].ID)
	requireSubscriptionSelection(t, d, first)

	now := time.Now()
	for _, tag := range []string{first, second} {
		d.health[tag] = &health{}
		d.health[tag].record(false, 0, "unavailable", now)
	}
	d.switchSubscriptionsLocked(now.Add(59 * time.Second))
	requireSubscriptionSelection(t, d, first)
	d.switchSubscriptionsLocked(now.Add(60 * time.Second))
	requireSubscriptionSelection(t, d, "home")
	status := d.Subscriptions()[0]
	if status.SwitchReason != "fallback" || status.ActiveNode != "" || status.Fallback != "home" || status.LastSwitch == nil {
		t.Fatalf("reserve status: %+v", status)
	}
}

func TestSubscriptionReturnsFromFallbackAfterUpAfter(t *testing.T) {
	d, cfg := newSubscriptionReserveDaemon(t, subscriptionFirst+"\n"+subscriptionSecond)
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	nodes := d.Subscriptions()[0].Nodes
	first, second := model.ManagedTarget("sample", nodes[0].ID), model.ManagedTarget("sample", nodes[1].ID)
	now := time.Now()
	for _, tag := range []string{first, second} {
		d.health[tag] = &health{}
		d.health[tag].record(false, 0, "unavailable", now)
	}
	d.switchSubscriptionsLocked(now.Add(time.Minute))
	requireSubscriptionSelection(t, d, "home")

	up := now.Add(2 * time.Minute)
	d.health[second].record(true, time.Millisecond, "", up)
	upAfter := time.Duration(d.cfg.Failover.UpAfter) * time.Second
	d.health[second].record(true, time.Millisecond, "", up.Add(upAfter-time.Second))
	d.switchSubscriptionsLocked(up.Add(upAfter - time.Second))
	requireSubscriptionSelection(t, d, "home")
	d.health[second].record(true, time.Millisecond, "", up.Add(upAfter))
	d.switchSubscriptionsLocked(up.Add(upAfter))
	requireSubscriptionSelection(t, d, second)
	status := d.Subscriptions()[0]
	if status.ActiveNode != nodes[1].ID || status.SwitchReason == "fallback" || status.Unavailable {
		t.Fatalf("status after leaving the reserve: %+v", status)
	}
}

func TestSubscriptionWithoutNodesStartsOnFallback(t *testing.T) {
	d, cfg := newSubscriptionReserveDaemon(t, subscriptionFirst)
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(d.subscriptionSnapshotPath(cfg)); err != nil {
		t.Fatal(err)
	}
	d.shutdown()
	reopened := New(d.opt)
	t.Cleanup(reopened.shutdown)
	if _, err := reopened.startLocked(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := reopened.eng.Outbound("subscription:sample:auto"); ok {
		t.Fatal("a subscription without a snapshot still has a selector")
	}
	out, err := reopened.compileRuntimeLocked()
	if err != nil {
		t.Fatal(err)
	}
	var compiled struct {
		Route struct{ Rules []struct{ Outbound string } }
	}
	if err := json.Unmarshal(out.SingBox, &compiled); err != nil {
		t.Fatal(err)
	}
	reserve := 0
	for _, rule := range compiled.Route.Rules {
		switch rule.Outbound {
		case model.TargetBlock:
			t.Fatalf("group still blocks while the reserve is configured: %+v", compiled.Route.Rules)
		case "home":
			reserve++
		}
	}
	if reserve == 0 {
		t.Fatalf("no rule routes to the reserve: %+v", compiled.Route.Rules)
	}
	if got := reopened.Subscriptions()[0]; got.State != "pending" || got.Fallback != "home" {
		t.Fatalf("pending status: %+v", got)
	}
	const automatic = "subscription:sample:auto"
	result, err := reopened.DiagnosticTargetIfCurrent(t.Context(), automatic, model.ConfigRevision(reopened.Config()))
	if err != nil || !result.SkippedVPN || result.Group != automatic || result.Connection != "home" || result.Reserve != "home" || len(result.Results) != 0 {
		t.Fatalf("missing catalog did not report the active reserve, got %q, skipped %t, error %v",
			result.Connection, result.SkippedVPN, err)
	}
}

func TestSubscriptionReserveEditKeepsListAndHealth(t *testing.T) {
	provider := new(subscriptionTestProvider)
	provider.response.Store(&subscriptionTestResponse{body: subscriptionFirst + "\n" + subscriptionSecond})
	d, cfg := newSubscriptionTestDaemon(t, provider)
	cfg.Connections = []model.Connection{{ID: "home", Type: model.ConnLink, Link: "socks5://203.0.113.9:1080"}}
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	first := model.ManagedTarget("sample", d.Subscriptions()[0].Nodes[0].ID)
	d.mu.Lock()
	d.health[first] = &health{}
	d.health[first].record(true, time.Millisecond, "", time.Now())
	d.mu.Unlock()
	before := provider.requests.Load()

	next := cfg.Clone()
	next.Subscriptions[0].Fallback = "home"
	provider.response.Store(&subscriptionTestResponse{headers: http.Header{"X-Hwid-Max-Devices-Reached": []string{"true"}}})
	if err := d.Apply(t.Context(), next); err != nil {
		t.Fatalf("a reserve-only edit must not need the provider: %v", err)
	}
	d.mu.Lock()
	_, kept := d.health[first]
	d.mu.Unlock()
	status := d.Subscriptions()[0]
	if got := provider.requests.Load(); got != before || !kept || len(status.Nodes) != 2 || status.Fallback != "home" {
		t.Fatalf("requests %d->%d, health kept=%v, status=%+v", before, got, kept, status)
	}
}

func TestSubscriptionReserveIgnoresFlappingAndSurvivesRestart(t *testing.T) {
	d, cfg := newSubscriptionReserveDaemon(t, subscriptionFirst+"\n"+subscriptionSecond)
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	nodes := d.Subscriptions()[0].Nodes
	first, second := model.ManagedTarget("sample", nodes[0].ID), model.ManagedTarget("sample", nodes[1].ID)
	step := time.Duration(d.cfg.Failover.Interval) * time.Second
	now := time.Now()
	d.health[first], d.health[second] = &health{}, &health{}
	for i := range 8 {
		at := now.Add(time.Duration(i) * step)
		d.health[first].record(false, 0, "x", at)
		d.health[second].record(false, 0, "x", at)
		d.switchSubscriptionsLocked(at)
	}
	requireSubscriptionSelection(t, d, "home")
	base := now.Add(8 * step)
	for i := range 40 {
		at := base.Add(time.Duration(i) * step)
		d.health[first].record(i%2 == 0, time.Millisecond, "", at)
		d.health[second].record(i%3 == 0, time.Millisecond, "", at)
		d.switchSubscriptionsLocked(at)
		requireSubscriptionSelection(t, d, "home")
	}

	d.shutdown()
	reopened := New(d.opt)
	t.Cleanup(reopened.shutdown)
	if _, err := reopened.startLocked(t.Context()); err != nil {
		t.Fatal(err)
	}
	out, _, ok := reopened.eng.Outbound("subscription:sample:auto")
	if !ok || stats.Resolve(out).Tag() != "home" {
		t.Fatal("the reserve selection was lost across a restart")
	}
	if status := reopened.Subscriptions()[0]; status.SwitchReason != "fallback" || status.ActiveNode != "" {
		t.Fatalf("status after restart: %+v", status)
	}
}
