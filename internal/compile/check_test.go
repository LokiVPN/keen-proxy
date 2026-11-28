package compile

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// checkTag maps a check's target to the outbound tag routeOf reports.
func checkTag(target string) string {
	switch target {
	case "":
		return "direct"
	case model.TargetBlock:
		return "reject"
	}
	return target
}

// The address check decides like the compiled sing-box rules: for each name
// it names the outbound sing-box's own matcher picks from the route.
func TestCheckAddressMatchesCompiledRouting(t *testing.T) {
	rules := testProviderRules()
	edit := func(c *model.Config) {
		c.Groups = append(c.Groups,
			model.Group{ID: "video-vpn", Name: "Video VPN", Target: model.TargetVPN, Entries: []string{"clip.example"}},
			model.Group{ID: "ads-own", Name: "Own ads", Target: model.TargetBlock, Entries: []string{"bad.bank.example"}},
			model.Group{ID: "off", Name: "Off", Target: "nl", Disabled: true, Entries: []string{"video.example"}})
		c.ProviderRules.Overrides = map[string]string{"direct:literals:site": model.TargetVPN}
	}
	cfg, out := compileProvider(t, edit, &rules)
	in := Input{Config: cfg, ProviderRules: map[string]ProviderRules{"prov": rules}, Neighbors: providerNeighbors}
	source := netip.MustParseAddr("192.168.7.50")
	for _, domain := range []string{
		"bank.example", "ads.example", "video.example", "v.example", "live.stream.example",
		"off.example", "www.both.example", "direct.example", "clip.example", "unmatched.example",
	} {
		check := CheckAddress(in, source, domain, nil)
		if got, want := checkTag(check.Target), routeOf(t, out, "192.168.7.0/24", domain); got != want {
			t.Errorf("%s: check says %s, routing sends it to %s (steps %+v)", domain, got, want, check.Steps)
		}
	}

	// Own block groups are global rules before every policy (routeOf reads
	// only the policy's rules), so check that the compiled route rejects the
	// group's set first.
	if got := CheckAddress(in, source, "bad.bank.example", nil); got.Target != model.TargetBlock || got.Steps[0].Group != "ads-own" {
		t.Errorf("an own block group = %+v", got)
	}
	blockTag := fmt.Sprintf("group-%d", slices.IndexFunc(cfg.Groups, func(g model.Group) bool { return g.ID == "ads-own" }))
	if first := routeRules(t, out); !slices.ContainsFunc(first, func(r routeRule) bool {
		return r.who == "" && slices.Contains(r.sets, blockTag) && r.to == "reject"
	}) {
		t.Errorf("no global rule rejects the own block group %s", blockTag)
	}

	check := CheckAddress(in, source, "Video.Example.", nil)
	if len(check.Steps) < 3 || !check.Steps[0].Off || check.Steps[0].Group != "off" || !check.Steps[1].Decides ||
		check.Steps[1].Group != "geosite:video" || !check.Steps[len(check.Steps)-1].Remaining {
		t.Fatalf("steps for video.example = %+v", check.Steps)
	}
	if check.Missing != 1 {
		t.Errorf("missing provider groups = %d, want the unavailable one", check.Missing)
	}
}

func TestCheckAddressPolicies(t *testing.T) {
	rules := testProviderRules()
	cfg, _ := compileProvider(t, func(c *model.Config) {
		c.Groups = append(c.Groups, model.Group{ID: "video-vpn", Name: "Video VPN", Target: model.TargetVPN, Entries: []string{"clip.example"}})
		c.Clients = []model.Client{
			{Name: "Tablet", MAC: "02:00:00:00:00:11", Mode: model.ModeSplit, Target: "nl"},
			{Name: "Laptop", MAC: "02:00:00:00:00:12", Mode: model.ModeOff},
			{Name: "TV", MAC: "02:00:00:00:00:10", Mode: model.ModeFull, Target: "nl"},
		}
	}, &rules)
	in := Input{Config: cfg, ProviderRules: map[string]ProviderRules{"prov": rules}, Neighbors: providerNeighbors}
	if got := CheckAddress(in, netip.MustParseAddr("192.168.7.105"), "clip.example", nil).Target; got != "nl" {
		t.Errorf("a device with its own target sends the vpn group to %q", got)
	}
	if got := CheckAddress(in, netip.MustParseAddr("192.168.7.106"), "clip.example", nil); got.Mode != model.ModeOff || len(got.Steps) != 0 {
		t.Errorf("a device that is off = %+v", got)
	}
	if got := CheckAddress(in, netip.MustParseAddr("192.168.7.104"), "bank.example", nil); got.Mode != model.ModeFull || got.Target != "nl" {
		t.Errorf("a full-tunnel device = %+v", got)
	}
	if got := CheckAddress(in, netip.MustParseAddr("10.9.9.9"), "clip.example", nil); got.Mode != model.ModeOff {
		t.Errorf("an address outside every policy = %+v", got)
	}
	ip := CheckAddress(in, netip.MustParseAddr("192.168.7.50"), "192.0.2.10", func(netip.Addr) []string { return []string{"RU"} })
	if ip.Target != "" || !ip.Steps[0].Decides || ip.Steps[0].Group != "geoip:direct" {
		t.Errorf("an address in the provider's direct list = %+v", ip)
	}
	abroad := CheckAddress(in, netip.MustParseAddr("192.168.7.50"), "203.0.113.7", func(netip.Addr) []string { return []string{"NL"} })
	if abroad.Target != "fi" || abroad.Steps[0].Group != "except-russia" {
		t.Errorf("an address outside Russia = %+v", abroad)
	}
}
