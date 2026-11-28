package compile

import (
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/catalog"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

// A provider group whose action the user chose routes there, and its rule
// comes before every default rule: both.example is a direct literal and a
// proxy category; choosing the VPN for the literals sends it through fi.
func TestOverriddenProviderGroupsComeFirst(t *testing.T) {
	rules := testProviderRules()
	override := func(groups map[string]string) func(*model.Config) {
		return func(c *model.Config) { c.ProviderRules.Overrides = groups }
	}
	_, out := compileProvider(t, override(map[string]string{
		"geosite:ads":          model.TargetVPN,
		"direct:literals:site": model.TargetVPN,
	}), &rules)
	for domain, want := range map[string]string{
		"video.example":    "fi",
		"ads.example":      "fi", // block by default
		"www.both.example": "fi",     // the chosen literals win over the direct default
		"direct.example":   "fi",
		"bank.example":     "direct", // own groups still come first
	} {
		if got := routeOf(t, out, "192.168.7.0/24", domain); got != want {
			t.Errorf("%s goes to %s, want %s", domain, got, want)
		}
	}

	// Between two chosen groups, RouteOrder decides as it does for defaults.
	_, out = compileProvider(t, override(map[string]string{
		"geosite:video":        model.TargetDirect,
		"direct:literals:site": model.TargetVPN,
	}), &rules)
	if got := routeOf(t, out, "192.168.7.0/24", "www.both.example"); got != "direct" {
		t.Errorf("www.both.example goes to %s, want direct by RouteOrder among chosen groups", got)
	}
	if got := routeOf(t, out, "192.168.7.0/24", "video.example"); got != "direct" {
		t.Errorf("video.example goes to %s, want the chosen direct", got)
	}

	cfg, out := compileProvider(t, override(map[string]string{"proxy:literals:ip": model.TargetBlock}), &rules)
	lines := chain(t, cfg, rules, out, "192.168.7.0/24")
	ip := strings.Join(lines, "\n")
	if strings.Index(ip, "proxy:literals:ip → reject") > strings.Index(ip, "direct:geoip:direct → direct") {
		t.Errorf("the chosen IP rule does not precede the default IP rules:\n%s", ip)
	}
}

// A group that targets vpn follows the target of each policy that routes the
// traffic: the network's, or a device's own.
func TestVPNGroupsFollowThePolicyTarget(t *testing.T) {
	_, out := compileProvider(t, func(c *model.Config) {
		c.ProviderRules = nil
		c.Groups = append(c.Groups, model.Group{ID: "video", Name: "Video", Target: model.TargetVPN, Entries: []string{"video.example"}})
		c.Networks = append(c.Networks, model.Network{Name: "Office", CIDR: "192.168.8.0/24", Mode: model.ModeSplit, Target: "nl"})
		c.Clients = []model.Client{
			{Name: "Phone", MAC: "02:00:00:00:00:10"},
			{Name: "Tablet", MAC: "02:00:00:00:00:11", Mode: model.ModeSplit, Target: "nl"},
		}
	}, nil)
	requireSingBoxAccepts(t, out)
	if got := routeOf(t, out, "192.168.7.0/24", "video.example"); got != "fi" {
		t.Errorf("home network sends the vpn group to %s, want fi", got)
	}
	if got := routeOf(t, out, "192.168.8.0/24", "video.example"); got != "nl" {
		t.Errorf("office network sends the vpn group to %s, want nl", got)
	}
	tablet := ""
	for name, raw := range out.RuleSets {
		if strings.HasPrefix(name, "clients-") && strings.Contains(string(raw), `"192.168.7.105/32"`) {
			tablet = strings.TrimSuffix(name, ".json")
		}
	}
	if tablet == "" {
		t.Fatal("the tablet has no class of its own")
	}
	if got := routeOf(t, out, tablet, "video.example"); got != "nl" {
		t.Errorf("a device with its own target sends the vpn group to %s, want nl", got)
	}
}

// A preset group routes the catalog's entries and the user's additions,
// without the entries the user excluded.
func TestPresetGroupsRouteCatalogEntries(t *testing.T) {
	steam, _ := catalog.Find("steam")
	_, out := compileProvider(t, func(c *model.Config) {
		c.ProviderRules = nil
		c.Groups = append(c.Groups, model.Group{ID: "steam", Name: "Steam", Target: "nl", Preset: "steam",
			Entries: []string{"mine.example"}, DisabledEntries: []string{steam.Domains[1]}})
	}, nil)
	for domain, want := range map[string]string{
		"cdn." + steam.Domains[0]: "nl",
		"mine.example":            "nl",
		steam.Domains[1]:          "fi", // excluded: the profile default (the target) applies
	} {
		if got := routeOf(t, out, "192.168.7.0/24", domain); got != want {
			t.Errorf("%s goes to %s, want %s", domain, got, want)
		}
	}
}
