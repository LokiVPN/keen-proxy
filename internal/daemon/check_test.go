package daemon

import (
	"net/netip"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// The address check uses the applied configuration and the provider rules
// the daemon downloaded.
func TestCheckAddressUsesAppliedProviderRules(t *testing.T) {
	d, cfg, _ := newRulesTestDaemon(t)
	cfg.RouteHomeThroughSubscription("sample", netip.MustParsePrefix("192.0.2.0/24"))
	cfg.ProviderRules.Disabled = []string{"block:geosite:ads"}
	cfg.Groups = []model.Group{{ID: "work", Name: "Work", Target: model.TargetDirect, Entries: []string{"work.example"}}}
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	source := netip.MustParseAddr("192.0.2.40")
	if got := d.CheckAddress(source, "video.example"); got.Target != "subscription:sample:auto" || got.Steps[0].Group != "geosite:video" {
		t.Fatalf("provider proxy category = %+v", got)
	}
	if got := d.CheckAddress(source, "work.example"); got.Target != "" || got.Steps[0].Group != "work" {
		t.Fatalf("own group = %+v", got)
	}
	// The test profile says GlobalProxy false, so its default goes direct.
	if got := d.CheckAddress(source, "ads.example"); !got.Steps[0].Off || got.Target != "" || !got.Steps[1].Remaining {
		t.Fatalf("a switched-off block category = %+v, want it reported off and the profile default to apply", got)
	}
}
