package model

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/ordo-systems/keen-proxy/internal/catalog"
)

func TestGroupIDsAreDerivedOnceAndUnique(t *testing.T) {
	cfg, err := Parse([]byte(strings.Replace(validYAML, "networks:", `  - name: "Google services"
    target: fi
    entries: [google.com]
  - name: "Google  Services!"
    target: fi
    entries: [gstatic.com]
  - id: kept
    name: Ads copy
    target: block
    entries: [ads.example]
networks:`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, g := range cfg.Groups {
		ids = append(ids, g.ID)
	}
	want := []string{"foreign", "ads", "google-services", "google-services-2", "kept"}
	if !slices.Equal(ids, want) {
		t.Fatalf("ids = %v, want %v", ids, want)
	}
	again, err := Parse(mustMarshal(t, cfg))
	if err != nil || !slices.EqualFunc(again.Groups, cfg.Groups, func(a, b Group) bool { return a.ID == b.ID }) {
		t.Fatalf("ids changed on reload: %v", err)
	}
	cfg.Groups[1].ID = "foreign"
	cfg.Groups[2].ID = "Not Valid"
	assertInvalid(t, cfg, `duplicate id "foreign"`, `id "Not Valid" must be`)
}

func TestPresetGroupsIncludeCatalogEntries(t *testing.T) {
	youtube, _ := catalog.Find("youtube")
	g := Group{ID: "yt", Name: "YouTube", Target: TargetVPN, Preset: "youtube",
		Entries: []string{"mine.example", youtube.Domains[0]}, DisabledEntries: []string{youtube.Domains[1]}}
	var active []string
	for entry := range g.ActiveEntries() {
		active = append(active, entry)
	}
	if len(active) != len(youtube.Entries())+1-1 {
		t.Fatalf("active entries = %d, want the catalog's %d with one addition and one exclusion", len(active), len(youtube.Entries()))
	}
	if !slices.Contains(active, "mine.example") || slices.Contains(active, youtube.Domains[1]) {
		t.Fatalf("active entries lost the addition or kept the exclusion")
	}
	if got := g.PresetEntryCount(); got != len(youtube.Entries()) {
		t.Fatalf("preset entry count = %d", got)
	}
}

func TestPresetAndVPNTargetValidation(t *testing.T) {
	cfg := parseValid(t)
	cfg.Groups = append(cfg.Groups,
		Group{ID: "a", Name: "Unknown", Target: TargetVPN, Preset: "no-such-preset"},
		Group{ID: "b", Name: "Geo", Target: TargetDirect, Preset: "youtube", Countries: []string{"RU"}})
	assertInvalid(t, cfg, `unknown preset "no-such-preset"`, "cannot also select countries")

	cfg = parseValid(t)
	cfg.Groups = append(cfg.Groups, Group{ID: "v", Name: "Video", Target: TargetVPN, Entries: []string{"video.example"}})
	if err := cfg.Validate(); err != nil {
		t.Fatalf("vpn target with a networked target: %v", err)
	}
	cfg.Networks[0].Target = ""
	assertInvalid(t, cfg, "a group goes through the vpn target")
	cfg.Groups[len(cfg.Groups)-1].Disabled = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a disabled vpn group still needs a target: %v", err)
	}
	cfg.Networks[0].Target = TargetVPN
	assertInvalid(t, cfg, `unknown target "vpn"`)
}

func TestProviderOverridesValidation(t *testing.T) {
	cfg := parseValid(t)
	cfg.Subscriptions = nil
	cfg.ProviderRules = &ProviderRulesSettings{Source: "missing", Overrides: map[string]string{"geosite:steam": TargetVPN, "geosite:ads": "proxy"}}
	assertInvalid(t, cfg, `overrides[geosite:ads]: expected vpn, direct or block, got "proxy"`)
	too := map[string]string{}
	for i := range maxDisabledProviderRules + 1 {
		too[fmt.Sprint("geosite:x", i)] = TargetDirect
	}
	cfg.ProviderRules.Overrides = too
	assertInvalid(t, cfg, "provider_rules.overrides: at most")
}

// An older configuration with expanded presets keeps every route: groups that
// hold a whole preset reference it and keep only their own additions, and the
// own-vpn list follows the main connection.
func TestMigrationFoldsExpandedPresetsWithoutLosingEntries(t *testing.T) {
	telegram, _ := catalog.Find("telegram")
	steam, _ := catalog.Find("steam")
	partial := steam.Entries()[1:] // one preset entry removed by the user
	src := fmt.Sprintf(`schema_version: 2
connections:
  - {id: fi, name: Finland, type: wireguard, wireguard: {private_key: cHJpdmF0ZQ==, address: ["10.13.13.2/32"], peer: {endpoint: "203.0.113.10:42820", public_key: cHVibGlj}}}
groups:
  - {name: own-vpn, target: fi, entries: [mine.example]}
  - {name: Telegram, target: fi, entries: [%s, extra.example]}
  - {name: Steam, target: direct, disabled: true, entries: [%s]}
  - {name: Meta, target: fi, entries: [facebook.com]}
networks:
  - {name: Home, cidr: 192.168.7.0/24, mode: split, target: fi}
`, strings.Join(telegram.Entries(), ", "), strings.Join(partial, ", "))
	before := map[string][]string{}
	var raw Config
	if err := yaml.Unmarshal([]byte(src), &raw); err != nil {
		t.Fatal(err)
	}
	for _, g := range raw.Groups {
		before[g.Name] = slices.Sorted(slices.Values(g.Entries))
	}
	cfg, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Group{}
	for _, g := range cfg.Groups {
		byName[g.Name] = g
		if got := slices.Sorted(slices.Values(g.AllEntries())); !slices.Equal(got, before[g.Name]) {
			t.Errorf("%s routes %d entries after migration, %d before", g.Name, len(got), len(before[g.Name]))
		}
	}
	if g := byName["Telegram"]; g.Preset != "telegram" || !slices.Equal(g.Entries, []string{"extra.example"}) || g.Target != "fi" {
		t.Errorf("Telegram = %+v", g)
	}
	if g := byName["Steam"]; g.Preset != "" || !g.Disabled {
		t.Errorf("a group missing a preset entry was folded: %+v", g)
	}
	if g := byName["Meta"]; g.Preset != "" {
		t.Errorf("a group without a catalog preset was folded: %+v", g)
	}
	if g := byName["own-vpn"]; g.Target != TargetVPN || g.Preset != "" {
		t.Errorf("own-vpn = %+v", g)
	}
	// Migration is idempotent: saving and loading again changes nothing.
	again, err := Parse(mustMarshal(t, cfg))
	if err != nil || !slices.EqualFunc(again.Groups, cfg.Groups, func(a, b Group) bool {
		return a.ID == b.ID && a.Preset == b.Preset && a.Target == b.Target && slices.Equal(a.Entries, b.Entries)
	}) {
		t.Fatalf("reload changed groups: %v", err)
	}
}

func parseValid(t *testing.T) *Config {
	t.Helper()
	cfg, err := Parse([]byte(validYAML))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func mustMarshal(t *testing.T, cfg *Config) []byte {
	t.Helper()
	raw, err := cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func assertInvalid(t *testing.T, cfg *Config, wants ...string) {
	t.Helper()
	err := cfg.Validate()
	for _, want := range wants {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Validate() = %v, want %q", err, want)
		}
	}
}

// "new" is the path of the page that adds a group, so no group gets it.
func TestGroupIDNewIsReserved(t *testing.T) {
	cfg := &Config{Groups: []Group{{Name: "New", Target: TargetDirect}}}
	cfg.AssignGroupIDs()
	if cfg.Groups[0].ID == "new" {
		t.Fatal("a group was given the reserved ID")
	}
	cfg = parseValid(t)
	cfg.Groups[0].ID = "new"
	assertInvalid(t, cfg, `id "new" must be`)
}
