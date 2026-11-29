package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

const (
	probeFixtureSubscription = "/private-subscription-fixture"
	probeFixtureRoute        = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	probeFixtureSecondRoute  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

type probeFixtureGate struct {
	entered, released, canceled chan struct{}
}

func newProbeFixtureGate() *probeFixtureGate {
	return &probeFixtureGate{make(chan struct{}), make(chan struct{}), make(chan struct{})}
}

func (g *probeFixtureGate) wait(ctx context.Context) bool {
	if g == nil {
		return true
	}
	close(g.entered)
	select {
	case <-g.released:
		return true
	case <-ctx.Done():
		close(g.canceled)
		return false
	}
}

type probeFixtureOffer struct {
	get, manifest *probeFixtureGate
	fault         string
	twoNodes      bool
	reversed      bool
}

type probeFixtureDelivery struct {
	id     int32
	issued time.Time
	offer  *probeFixtureOffer
}

type probeFixturePost struct {
	delivery probeFixtureDelivery
	at       time.Time
	route    string
	verdict  string
}

type periodicProbeFixture struct {
	clock     atomic.Pointer[time.Time]
	offer     atomic.Pointer[probeFixtureOffer]
	gets      atomic.Int32
	manifests atomic.Int32
	posts     chan probeFixturePost
	provider  *httptest.Server
	report    http.RoundTripper
}

func newPeriodicProbeFixture(t *testing.T) *periodicProbeFixture {
	t.Helper()
	f := &periodicProbeFixture{posts: make(chan probeFixturePost, 10)}
	start := time.Now()
	f.clock.Store(&start)
	// The catalog points to a local endpoint that rejects every tunnel. The
	// real health worker observes a network_error without dialing public hosts.
	node, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { node.Close() })
	go func() {
		for {
			conn, err := node.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	var deliveries sync.Map
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, name := range []string{"X-Hwid", "X-Device-Os", "Authorization", "Cookie", "Referer"} {
			if r.Header.Get(name) != "" {
				t.Errorf("report carried %s", name)
			}
		}
		entry, ok := deliveries.Load(r.URL.Path)
		if !ok {
			t.Error("receiver did not recognize a grant from a subscription GET")
			http.NotFound(w, r)
			return
		}
		delivery, now := entry.(probeFixtureDelivery), f.now()
		if r.Method == http.MethodGet {
			f.manifests.Add(1)
		}
		if delivery.offer.fault == "expired at provider" || !now.Before(delivery.issued.Add(15*time.Minute)) {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodGet:
			if !delivery.offer.manifest.wait(r.Context()) {
				return
			}
			switch {
			case delivery.offer.fault == "malformed manifest":
				fmt.Fprint(w, "fixture-grant in an invalid response")
			case delivery.offer.reversed:
				fmt.Fprintf(w, `{"format":"links","routes":[{"route_id":%q,"locator":[0]},{"route_id":%q,"locator":[1]}]}`, probeFixtureSecondRoute, probeFixtureRoute)
			case delivery.offer.twoNodes:
				fmt.Fprintf(w, `{"format":"links","routes":[{"route_id":%q,"locator":[0]},{"route_id":%q,"locator":[1]}]}`, probeFixtureRoute, probeFixtureSecondRoute)
			default:
				fmt.Fprintf(w, `{"format":"links","routes":[{"route_id":%q,"locator":[0]}]}`, probeFixtureRoute)
			}
		case http.MethodPost:
			var report struct {
				Version int `json:"v"`
				Servers []struct {
					RouteID string `json:"route_id"`
					Verdict string `json:"verdict"`
				} `json:"servers"`
			}
			if err := json.NewDecoder(r.Body).Decode(&report); err != nil || report.Version != 1 || len(report.Servers) != 1 {
				t.Error("receiver did not get one measured route in the v1 report")
				http.Error(w, "invalid report", http.StatusBadRequest)
				return
			}
			result := report.Servers[0]
			f.posts <- probeFixturePost{delivery, now, result.RouteID, result.Verdict}
			fmt.Fprint(w, `{"accepted":1}`)
		default:
			t.Errorf("unexpected receiver method %s", r.Method)
			http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(receiver.Close)
	// The httptest certificate also covers example.com. Route this HTTPS host
	// to the test receiver, separate from the provider's loopback TLS origin.
	_, port, err := net.SplitHostPort(receiver.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	reportHost := "example.com:" + port
	transport := receiver.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != reportHost {
			return nil, fmt.Errorf("unexpected report destination")
		}
		return (&net.Dialer{}).DialContext(ctx, network, receiver.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)
	f.report = transport
	f.provider = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != probeFixtureSubscription || r.Header.Get("X-Hwid") == "" {
			t.Error("expected the ordinary subscription GET with its HWID")
		}
		id := f.gets.Add(1)
		first := fmt.Sprintf("vless://11111111-2222-3333-4444-555555555555@%s?encryption=none#First", node.Addr())
		if offer := f.offer.Load(); offer != nil {
			if !offer.get.wait(r.Context()) {
				return
			}
			if offer.fault == "download failed" {
				http.Error(w, "fixture failure", http.StatusServiceUnavailable)
				return
			}
			path := fmt.Sprintf("/fixture-grant-%d/report", id)
			deliveries.Store(path, probeFixtureDelivery{id, f.now(), offer})
			target := "https://" + reportHost + path
			w.Header().Set("Probe-Report", "1")
			if offer.fault == "invalid URL" {
				target = "http://" + reportHost + path
			} else {
				// Simulate a provider profile accidentally echoing the URL.
				w.Header().Set("Announce", target)
				w.Header().Set("Profile-Web-Page-Url", target)
			}
			w.Header().Set("Probe-Report-Url", target)
			if offer.twoNodes {
				second := fmt.Sprintf("vless://55555555-4444-3333-2222-111111111111@%s?encryption=none#Second", node.Addr())
				if offer.reversed {
					first, second = second, first
				}
				fmt.Fprintf(w, "%s\n%s\n", first, second)
				return
			}
		}
		http.SetCookie(w, &http.Cookie{Name: "provider", Value: "private-fixture"})
		fmt.Fprintln(w, first)
	}))
	t.Cleanup(f.provider.Close)
	return f
}

func (f *periodicProbeFixture) now() time.Time { return *f.clock.Load() }

func (f *periodicProbeFixture) advance(d *Daemon, at time.Time) {
	f.clock.Store(&at)
	wakeSubscriptionWorker(d.subscriptions.wake)
}

func (f *periodicProbeFixture) connect(d *Daemon) {
	d.subscriptions.now = f.now
	d.subscriptions.fetcher = subscription.NewFetcherWithTransports(
		filepath.Join(d.subscriptions.directory, "identity"), f.provider.Client().Transport, f.report)
}

func (f *periodicProbeFixture) seed(t *testing.T) Options {
	t.Helper()
	d, cfg := newSubscriptionTestDaemon(t, f.provider.Client().Transport)
	f.connect(d)
	cfg.Failover.Interval = 1
	cfg.Networks = []model.Network{{Name: "Home", CIDR: "192.0.2.0/24", Mode: model.ModeSplit, Target: "subscription:sample:auto"}}
	cfg.Subscriptions[0] = subscription.Source{ID: "sample", URL: f.provider.URL + probeFixtureSubscription, SendHWID: true}
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	d.shutdown()
	return d.opt
}

func (f *periodicProbeFixture) awaitPost(t *testing.T, get int32, verdict string) probeFixturePost {
	t.Helper()
	select {
	case post := <-f.posts:
		if post.delivery.id != get || !post.at.Before(post.delivery.issued.Add(15*time.Minute)) ||
			post.route != probeFixtureRoute || post.verdict != verdict {
			t.Fatalf("unexpected or expired report: %+v", post)
		}
		return post
	case <-time.After(4 * time.Second):
		t.Fatalf("no POST for subscription GET %d; GETs=%d, manifests=%d", get, f.gets.Load(), f.manifests.Load())
		return probeFixturePost{}
	}
}

func TestPeriodicProbeReportFromSavedSubscription(t *testing.T) {
	f := newPeriodicProbeFixture(t)
	opt := f.seed(t)
	f.offer.Store(&probeFixtureOffer{})
	d := New(opt)
	f.connect(d)
	stop := runDaemon(t, d, d.memoryDefault)
	start := f.now()
	active := model.ManagedTarget("sample", d.Subscriptions()[0].ActiveNode)
	engineCtx := requireSubscriptionSelection(t, d, active)

	f.advance(d, start.Add(59*time.Second))
	f.requireCounts(t, 1, 0)
	f.advance(d, start.Add(5*time.Minute))
	first := f.awaitPost(t, 2, "network_error")
	f.advance(d, first.delivery.issued.Add(probeReportCycle-time.Second))
	// Wake the scheduler just before the second cycle. Its requests also
	// carry the fake time, so an early GET cannot satisfy the next assertion.
	f.requireCounts(t, 2, 1)
	f.advance(d, first.delivery.issued.Add(probeReportCycle))
	second := f.awaitPost(t, 3, "network_error")
	if got := second.delivery.issued.Sub(first.delivery.issued); got != probeReportCycle {
		t.Fatalf("second automatic cycle started after %v, want %v", got, probeReportCycle)
	}
	if requireSubscriptionSelection(t, d, active) != engineCtx {
		t.Fatal("reporting restarted an engine with the same profile")
	}
	assertNoProbeFixtureGrant(t, d)

	stop()
	reopened := New(opt)
	f.connect(reopened)
	runDaemon(t, reopened, reopened.memoryDefault)
	f.advance(reopened, f.now().Add(5*time.Minute))
	f.awaitPost(t, 4, "network_error")
	if got := f.manifests.Load(); got != 3 {
		t.Fatalf("got %d manifest GETs for three grants", got)
	}
}

func (f *periodicProbeFixture) requireCounts(t *testing.T, downloads, manifests int32) {
	t.Helper()
	// Give the woken worker a chance to make an unwanted request. Successful
	// cycles also assert the ID and logical time of the GET that issued it.
	time.Sleep(50 * time.Millisecond)
	if gets, reads := f.gets.Load(), f.manifests.Load(); gets != downloads || reads != manifests || len(f.posts) != 0 {
		t.Fatalf("got %d subscription GETs, %d manifest GETs, %d unexpected POSTs; want %d, %d, and 0",
			gets, reads, len(f.posts), downloads, manifests)
	}
}

func assertNoProbeFixtureGrant(t *testing.T, d *Daemon) {
	t.Helper()
	raw, err := os.ReadFile(d.subscriptionSnapshotPath(d.Config()))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "fixture-grant") || strings.Contains(string(raw), probeFixtureSubscription) {
		t.Fatal("snapshot persisted a subscription request URL or report grant")
	}
	for _, secret := range []string{"fixture-grant", probeFixtureSubscription} {
		if len(d.Journal(journal.Audit).Find(journal.Query{Text: secret}, nil).Entries) != 0 {
			t.Fatal("audit recorded a subscription request URL or report grant")
		}
	}
}

func awaitProbeFixtureEvent(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(4 * time.Second):
		t.Fatalf("did not observe %s", what)
	}
}

func awaitProbeAudit(t *testing.T, d *Daemon, detail string) {
	t.Helper()
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
		if len(d.Journal(journal.Audit).Find(journal.Query{Text: detail}, nil).Entries) != 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("audit missing %q", detail)
}

func TestPeriodicProbeReportHonorsOptIn(t *testing.T) {
	f := newPeriodicProbeFixture(t)
	d := New(f.seed(t))
	f.connect(d)
	runDaemon(t, d, d.memoryDefault)
	start := f.now()

	f.advance(d, start.Add(5*time.Minute))
	awaitSubscriptionStatus(t, d, func(got SubscriptionStatus) bool {
		return got.LastSuccess != nil && got.LastSuccess.Equal(f.now())
	})
	f.advance(d, f.now().Add(probeReportCycle))
	f.requireCounts(t, 2, 0)
}

// The health worker probes only nodes that policies use. A saved source that
// no policy references still reports every cycle from its own node checks,
// and a pause stops both the extra downloads and the reports.
func TestPeriodicProbeReportChecksUnusedSubscriptionNodes(t *testing.T) {
	f := newPeriodicProbeFixture(t)
	d := New(f.seed(t))
	f.connect(d)
	runDaemon(t, d, d.memoryDefault)
	cfg := d.Config()
	cfg.Groups = nil
	cfg.Networks[0].Target = ""
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	members := len(d.subscriptions.members)
	d.mu.Unlock()
	if members != 0 {
		t.Fatalf("an unused subscription has %d nodes in the engine", members)
	}
	f.offer.Store(&probeFixtureOffer{})
	first := f.now().Add(5 * time.Minute)
	f.advance(d, first)
	f.awaitPost(t, 2, "network_error")
	f.advance(d, first.Add(probeReportCycle))
	f.awaitPost(t, 3, "network_error")

	cfg = d.Config()
	cfg.Paused = true
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	f.advance(d, first.Add(2*probeReportCycle))
	f.requireCounts(t, 3, 2)
}

func TestPeriodicProbeReportFailuresWaitForTheNextCycle(t *testing.T) {
	for _, tc := range []struct {
		name, audit string
		manifest    int32
	}{
		{"invalid URL", "provider did not supply a usable HTTPS grant", 0},
		{"expired at provider", "probe report endpoint returned HTTP 404", 1},
		{"malformed manifest", "probe report response is invalid", 1},
		{"download failed", "Subscription probe report refresh failed", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPeriodicProbeFixture(t)
			d := New(f.seed(t))
			f.connect(d)
			f.offer.Store(&probeFixtureOffer{fault: tc.name})
			runDaemon(t, d, d.memoryDefault)
			first := f.now().Add(5 * time.Minute)
			f.advance(d, first)
			awaitProbeAudit(t, d, tc.audit)
			assertNoProbeFixtureGrant(t, d)

			f.offer.Store(&probeFixtureOffer{})
			f.advance(d, first.Add(probeReportCycle-time.Second))
			f.requireCounts(t, 2, tc.manifest)
			f.advance(d, first.Add(probeReportCycle))
			f.awaitPost(t, 3, "network_error")
		})
	}
}

func TestPeriodicProbeReportSharesDownloadWithRefresh(t *testing.T) {
	f := newPeriodicProbeFixture(t)
	d := New(f.seed(t))
	f.connect(d)
	gate := newProbeFixtureGate()
	f.offer.Store(&probeFixtureOffer{get: gate})
	runDaemon(t, d, d.memoryDefault)
	cycle := f.now().Add(5 * time.Minute)
	f.advance(d, cycle)
	awaitProbeFixtureEvent(t, gate.entered, "periodic subscription GET")
	refreshAppliedSubscription(t, d, "sample")
	f.offer.Store(&probeFixtureOffer{})
	close(gate.released)
	f.awaitPost(t, 2, "network_error")
	f.requireCounts(t, 2, 1)
	if next := d.Subscriptions()[0].NextRefresh; next == nil || !next.Equal(cycle.Add(12*time.Hour)) {
		t.Fatalf("manual refresh did not share and complete the scheduled GET: %v", next)
	}
	// At this logical time both timers are due. The regular refresh claims
	// the single GET and its delivery, including the subsequent schedule.
	f.advance(d, cycle.Add(12*time.Hour))
	f.awaitPost(t, 3, "network_error")
	f.requireCounts(t, 3, 2)
}

func TestPeriodicProbeReportCancelsSupersededWork(t *testing.T) {
	t.Run("pause while downloading", func(t *testing.T) {
		f := newPeriodicProbeFixture(t)
		d := New(f.seed(t))
		f.connect(d)
		gate := newProbeFixtureGate()
		f.offer.Store(&probeFixtureOffer{get: gate})
		runDaemon(t, d, d.memoryDefault)
		f.advance(d, f.now().Add(5*time.Minute))
		awaitProbeFixtureEvent(t, gate.entered, "periodic subscription GET")
		cfg := d.Config()
		cfg.Paused = true
		if err := d.Apply(t.Context(), cfg); err != nil {
			t.Fatal(err)
		}
		awaitProbeFixtureEvent(t, gate.canceled, "canceled subscription GET")
		f.advance(d, f.now().Add(probeReportCycle))
		f.requireCounts(t, 2, 0)
		f.offer.Store(&probeFixtureOffer{})
		cfg = d.Config()
		cfg.Paused = false
		if err := d.Apply(t.Context(), cfg); err != nil {
			t.Fatal(err)
		}
		f.advance(d, f.now().Add(5*time.Minute))
		f.awaitPost(t, 3, "network_error")
	})
	t.Run("replace while reading manifest", func(t *testing.T) {
		f := newPeriodicProbeFixture(t)
		d := New(f.seed(t))
		f.connect(d)
		gate := newProbeFixtureGate()
		f.offer.Store(&probeFixtureOffer{manifest: gate})
		runDaemon(t, d, d.memoryDefault)
		f.advance(d, f.now().Add(5*time.Minute))
		awaitProbeFixtureEvent(t, gate.entered, "manifest GET")
		f.offer.Store(&probeFixtureOffer{})
		cfg := d.Config()
		cfg.Subscriptions[0].URL += "?replacement=1"
		if err := d.Apply(t.Context(), cfg); err != nil {
			t.Fatal(err)
		}
		awaitProbeFixtureEvent(t, gate.canceled, "canceled old manifest GET")
		f.requireCounts(t, 3, 1)
		f.advance(d, f.now().Add(5*time.Minute))
		f.awaitPost(t, 4, "network_error")
	})
}

func TestPeriodicProbeReportOmitsUnmeasuredRoutesAndUsesNewOrder(t *testing.T) {
	f := newPeriodicProbeFixture(t)
	f.offer.Store(&probeFixtureOffer{twoNodes: true})
	d := New(f.seed(t))
	f.connect(d)
	if _, err := d.startLocked(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.shutdown)
	// Use the same worker as Run but control exactly which checks complete.
	// Keep one target that was leased by the health worker before this GET.
	nodes := d.Subscriptions()[0].Nodes
	first, second := model.ManagedTarget("sample", nodes[0].ID), model.ManagedTarget("sample", nodes[1].ID)
	engineCtx := requireSubscriptionSelection(t, d, first)
	stale := d.subscriptionProbeTargetsLocked([]string{first})[0]
	runSubscriptionTestWorker(t, d)
	cycle := f.now().Add(5 * time.Minute)
	f.advance(d, cycle)
	awaitSubscriptionStatus(t, d, func(got SubscriptionStatus) bool { return got.LastSuccess != nil && got.LastSuccess.Equal(cycle) })
	d.mu.Lock()
	d.recordSubscriptionProbeLocked(stale, DiagnosticResult{OK: true, Latency: 22}, f.now())
	d.mu.Unlock()
	f.advance(d, cycle.Add(10*time.Minute))
	awaitProbeAudit(t, d, "no fresh node checks")
	f.requireCounts(t, 2, 0)

	// The same node is now at line 1. The other node remains unmeasured.
	d.mu.Lock()
	staleSecond := d.subscriptionProbeTargetsLocked([]string{second})[0]
	d.mu.Unlock()
	f.offer.Store(&probeFixtureOffer{twoNodes: true, reversed: true})
	cycle = cycle.Add(probeReportCycle)
	f.advance(d, cycle)
	status := awaitSubscriptionStatus(t, d, func(got SubscriptionStatus) bool { return got.LastSuccess != nil && got.LastSuccess.Equal(cycle) })
	if len(status.Nodes) != 2 {
		t.Fatalf("expected the original two node identities after reordering: %+v", status.Nodes)
	}
	if names := []string{status.Nodes[0].Name, status.Nodes[1].Name}; !slices.Equal(names, []string{"Second", "First"}) {
		t.Fatalf("unexpected delivered node order: %v", names)
	}
	d.mu.Lock()
	fresh := d.subscriptionProbeTargetsLocked([]string{first})[0]
	// The stale check can update runtime health, but cannot enter this
	// delivery's report, even after its node becomes the selected route.
	d.recordSubscriptionProbeLocked(staleSecond, DiagnosticResult{OK: true, Latency: 55}, f.now())
	d.recordSubscriptionProbeLocked(fresh, DiagnosticResult{Error: "check timed out"}, f.now().Add(-time.Minute))
	d.switchSubscriptionsLocked(f.now())
	d.mu.Unlock()
	if requireSubscriptionSelection(t, d, second) != engineCtx {
		t.Fatal("the reorder and selection changed the engine context")
	}
	f.advance(d, cycle.Add(10*time.Minute))
	f.awaitPost(t, 3, "timeout")
	f.requireCounts(t, 3, 1)
}

func TestPeriodicProbeReportDropsLocallyExpiredGrant(t *testing.T) {
	f := newPeriodicProbeFixture(t)
	d := New(f.seed(t))
	f.connect(d)
	f.offer.Store(&probeFixtureOffer{})
	if _, err := d.startLocked(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.shutdown)
	runSubscriptionTestWorker(t, d)
	cycle := f.now().Add(5 * time.Minute)
	f.advance(d, cycle)
	status := awaitSubscriptionStatus(t, d, func(got SubscriptionStatus) bool { return got.LastSuccess != nil && got.LastSuccess.Equal(cycle) })
	d.mu.Lock()
	fresh := d.subscriptionProbeTargetsLocked([]string{model.ManagedTarget("sample", status.Nodes[0].ID)})[0]
	d.recordSubscriptionProbeLocked(fresh, DiagnosticResult{OK: true, Latency: 22}, f.now())
	// Simulate a delayed worker. Even a complete report must be discarded.
	f.advance(d, cycle.Add(15*time.Minute))
	d.mu.Unlock()
	awaitProbeAudit(t, d, "local grant window elapsed")
	f.requireCounts(t, 2, 0)
}
