package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

// A geo file host the router cannot reach directly still delivers the
// provider categories through the subscription's tunnel.
func TestGeoFilesFallBackToTheSubscriptionTunnel(t *testing.T) {
	d, cfg, p := newRulesTestDaemon(t)
	d.subscriptions.geoDestination = func(netip.AddrPort) bool { return false } // the direct path is blocked
	var tunnelled []string
	d.subscriptions.geoTunnel = func(source string) geoDialer {
		return func(ctx context.Context, network, address string) (net.Conn, error) {
			tunnelled = append(tunnelled, source)
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}
	}
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	requireAppliedProviderRules(t, d)
	if len(tunnelled) != 2 || tunnelled[0] != "sample" {
		t.Fatalf("tunnel dials = %v, want one per geo file for the subscription", tunnelled)
	}
	if p.count("/geosite.dat") != 1 || p.count("/geoip.dat") != 1 {
		t.Fatalf("dat downloads: geosite %d, geoip %d", p.count("/geosite.dat"), p.count("/geoip.dat"))
	}
}

// Without a tunnel the rules stay partial and the journal names the cause of
// each attempt without the URL, which can carry a token.
func TestGeoFileFailureIsJournalledWithoutTheURL(t *testing.T) {
	d, cfg, p := newRulesTestDaemon(t)
	d.subscriptions.geoDestination = func(netip.AddrPort) bool { return false }
	d.subscriptions.geoTunnel = func(string) geoDialer { return nil }
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if _, _, state := d.ProviderRules(); state != ProviderRulesFailed && state != ProviderRulesPartial {
		t.Fatalf("rules without geo files: %s", state)
	}
	var details []string
	for _, entry := range d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries {
		if strings.HasPrefix(entry.Action, "Provider geo") {
			details = append(details, entry.Action+": "+entry.Details)
			if strings.Contains(entry.Details, p.URL) || strings.Contains(entry.Details, "127.0.0.1") {
				t.Fatalf("journal shows the address: %q", entry.Details)
			}
		}
	}
	if retry := d.Subscriptions()[0].RulesRetry; retry == nil || !retry.After(time.Now()) {
		t.Fatalf("status does not show the next geo file retry: %v", retry)
	}
	want := "direct: destination refused; tunnel: unavailable"
	if len(details) != 2 || !strings.HasSuffix(details[0], want) {
		t.Fatalf("journal = %q, want two entries ending %q", details, want)
	}
}

func TestGeoFailureClass(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{&net.OpError{Op: "dial", Err: errGeoDestination}, "destination refused"},
		{fmt.Errorf("get: %w", errGeoRedirect), "redirect refused"},
		{&net.DNSError{Err: "no such host", Name: "cdn.example"}, "dns"},
		{context.DeadlineExceeded, "timeout"},
		{&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, "connection refused"},
		{errors.New("remote error: tls: handshake failure"), "tls"},
		{errors.New("something else"), "network"},
	} {
		if got := geoFailureClass(tc.err); got != tc.want {
			t.Errorf("geoFailureClass(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestGeoTunnelTargetFollowsThePolicyOfTheSubscription(t *testing.T) {
	cfg := &model.Config{
		Networks: []model.Network{{Target: "direct"}, {Target: "subscription:other:auto"}},
		Clients:  []model.Client{{Target: "subscription:main:round-robin"}},
	}
	if got := geoTunnelTarget(cfg, "main"); got != "subscription:main:round-robin" {
		t.Fatalf("target = %q", got)
	}
	if got := geoTunnelTarget(cfg, "absent"); got != "" {
		t.Fatalf("target for an unused subscription = %q", got)
	}
}
