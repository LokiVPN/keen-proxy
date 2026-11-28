package ui

import (
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/catalog"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestGroupCatalogFiltersAndAddsPresetReferences(t *testing.T) {
	f := newRoutingFixture()
	f.rules.Rules = append(f.rules.Rules, RoutingRule{Key: "direct:geosite:steam", GroupKey: "geosite:steam", Action: "direct", Kind: "site", Source: "geosite:steam"})
	f.cfg.Groups = append(f.cfg.Groups, model.Group{ID: "youtube", Name: "YouTube", Target: model.TargetVPN, Preset: "youtube"})
	h := New(f, setupTestOptions(RoleManage))

	all := setupRequest(h, "/routing/groups/new", nil).Body.String()
	assertContains(t, all, "Add group", "From the catalog", "Games", "Video", "Smart home",
		`name="preset" value="youtube" disabled checked`, "Already added",
		"In your subscription too: you can choose its route there", "KeenProxy catalog "+catalog.Version())
	games := setupRequest(h, "/routing/groups/new?category=games", nil).Body.String()
	if strings.Contains(games, `value="youtube"`) || !strings.Contains(games, `value="steam"`) {
		t.Error("the category filter kept other categories or lost its own")
	}
	search := setupRequest(h, "/routing/groups/new?q=steampowered", nil).Body.String()
	if !strings.Contains(search, `value="steam"`) || strings.Contains(search, `value="netflix"`) {
		t.Error("search by site did not narrow the catalog")
	}

	form := url.Values{"rev": {Revision(f.Config())}, "target": {"direct"}, "preset": {"steam", "youtube", "epic"}}
	w := setupRequest(h, "/routing/groups/new/catalog", form)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/routing" {
		t.Fatalf("catalog add returned HTTP %d to %q", w.Code, w.Header().Get("Location"))
	}
	var added []model.Group
	for _, g := range f.cfg.Groups[4:] {
		added = append(added, model.Group{ID: g.ID, Name: g.Name, Preset: g.Preset, Target: g.Target})
	}
	want := []model.Group{
		{ID: "steam", Name: "Steam", Preset: "steam", Target: model.TargetDirect},
		{ID: "epic-games", Name: "Epic Games", Preset: "epic", Target: model.TargetDirect},
	}
	if !reflect.DeepEqual(added, want) {
		t.Fatalf("added groups = %+v, want %+v (an already referenced preset is skipped)", added, want)
	}
	for name, bad := range map[string]url.Values{
		"no preset":      {"target": {"vpn"}},
		"unknown preset": {"target": {"vpn"}, "preset": {"no-such-preset"}},
		"target":         {"target": {"old"}, "preset": {"netflix"}},
	} {
		bad.Set("rev", Revision(f.Config()))
		if w := setupRequest(h, "/routing/groups/new/catalog", bad); w.Code < 400 {
			t.Errorf("%s: HTTP %d", name, w.Code)
		}
	}
}

func TestGroupOwnListNormalizesEntriesAndReportsInvalidLines(t *testing.T) {
	f := newRoutingFixture()
	h := New(f, setupTestOptions(RoleManage))
	before := f.Config()
	invalid := url.Values{"rev": {Revision(before)}, "name": {"Work"}, "target": {"direct"},
		"entries": {"valid.example\n<invalid>\n# comment\ngeoip:ru"}}
	w := setupRequest(h, "/routing/groups/new/own", invalid)
	if w.Code != http.StatusUnprocessableEntity || f.applies != 0 || !reflect.DeepEqual(f.Config(), before) {
		t.Fatalf("invalid own list returned HTTP %d with %d applies", w.Code, f.applies)
	}
	assertContains(t, w.Body.String(), `aria-describedby="group-entry-errors"`, "&lt;invalid&gt;",
		"Enter a domain, IP address, or subnet on line 2.", "Enter a domain, IP address, or subnet on line 4.", `value="Work"`)
	if w := setupRequest(h, "/routing/groups/new/own", url.Values{"rev": {Revision(before)}, "name": {" "}, "target": {"vpn"}, "entries": {"a.example"}}); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("a nameless group returned HTTP %d", w.Code)
	}

	valid := url.Values{"rev": {Revision(before)}, "name": {" Work "}, "target": {"direct"},
		"entries": {"  *.EXAMPLE.COM. # a suffix\r\n\r\n# comment\r\n198.51.100.222/24"}}
	w = setupRequest(h, "/routing/groups/new/own", valid)
	last := f.cfg.Groups[len(f.cfg.Groups)-1]
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/routing/groups/work" ||
		!reflect.DeepEqual(last, model.Group{ID: "work", Name: "Work", Target: model.TargetDirect, Entries: []string{"example.com", "198.51.100.0/24"}}) {
		t.Fatalf("own list returned HTTP %d to %q, group %+v", w.Code, w.Header().Get("Location"), last)
	}
}

func TestGroupCardEditsAPresetGroup(t *testing.T) {
	gemini, _ := catalog.Find("gemini")
	f := newRoutingFixture()
	f.cfg.Groups = append(f.cfg.Groups, model.Group{ID: "gemini", Name: "Gemini AI", Target: "old", Preset: "gemini", Entries: []string{"labs.google"}})
	f.overlaps = []GroupOverlap{{Group: "gemini", Other: "own-vpn", Count: 3, Example: gemini.Domains[0], Wins: true}}
	h := New(f, setupTestOptions(RoleManage))
	page := setupRequest(h, "/routing/groups/gemini", nil).Body.String()
	assertContains(t, page, "Gemini AI", `<span class="badge preset">preset</span>`, "KeenProxy catalog · gemini · version "+catalog.Version(),
		`name="keep" value="`+gemini.Domains[0]+`" checked`, "labs.google",
		`<option value="old" selected>Through Manual connections · Office`,
		"Shares 3 entries with Own sites through VPN, for example "+gemini.Domains[0]+". Gemini AI decides them.",
		`formaction="/routing/groups/gemini/copy"`, `formaction="/routing/groups/gemini/delete"`)

	keep := slices.Clone(gemini.Entries()[1:]) // exclude the first catalog entry
	form := url.Values{"rev": {Revision(f.Config())}, "name": {"Gemini"}, "target": {"vpn"}, "on": {"1"},
		"entries": {"labs.google\nnotebooklm.google.com"}, "keep": keep}
	w := setupRequest(h, "/routing/groups/gemini", form)
	got := f.cfg.Groups[len(f.cfg.Groups)-1]
	if w.Code != http.StatusSeeOther || got.Name != "Gemini" || got.Target != model.TargetVPN || got.Disabled ||
		!slices.Equal(got.Entries, []string{"labs.google", "notebooklm.google.com"}) || !slices.Equal(got.DisabledEntries, gemini.Entries()[:1]) {
		t.Fatalf("card save returned HTTP %d, group %+v", w.Code, got)
	}

	copied := setupRequest(h, "/routing/groups/gemini/copy", url.Values{"rev": {Revision(f.Config())}})
	got = f.cfg.Groups[len(f.cfg.Groups)-1]
	if copied.Code != http.StatusSeeOther || got.Preset != "" || got.DisabledEntries != nil ||
		len(got.Entries) != len(gemini.Entries())-1+2 || slices.Contains(got.Entries, gemini.Entries()[0]) {
		t.Fatalf("copy returned HTTP %d, group %+v", copied.Code, got)
	}

	deleted := setupRequest(h, "/routing/groups/gemini/delete", url.Values{"rev": {Revision(f.Config())}})
	if deleted.Code != http.StatusSeeOther || deleted.Header().Get("Location") != "/routing" || groupIndex(f.cfg, "gemini") >= 0 {
		t.Fatalf("delete returned HTTP %d", deleted.Code)
	}
	if w := setupRequest(h, "/routing/groups/gemini", nil); w.Code != http.StatusNotFound {
		t.Fatalf("a deleted group returned HTTP %d", w.Code)
	}
}

func TestGroupCardKeepsTheReservedNameOfOwnLists(t *testing.T) {
	f := newRoutingFixture()
	h := New(f, setupTestOptions(RoleManage))
	assertContains(t, setupRequest(h, "/routing/groups/own-vpn", nil).Body.String(), `value="Own sites through VPN"`, "local.example")
	form := url.Values{"rev": {Revision(f.Config())}, "name": {"Own sites through VPN"}, "target": {"vpn"}, "on": {"1"}, "entries": {"local.example\nnew.example"}}
	if w := setupRequest(h, "/routing/groups/own-vpn", form); w.Code != http.StatusSeeOther || f.cfg.Groups[0].Name != model.OwnVPNGroup ||
		!slices.Equal(f.cfg.Groups[0].Entries, []string{"local.example", "new.example"}) {
		t.Fatalf("own list save returned HTTP %d, group %+v", w.Code, f.cfg.Groups[0])
	}
}

func TestGroupPagesRespectRolesAndReadOnlyGroups(t *testing.T) {
	f := newRoutingFixture()
	f.cfg.Groups = append(f.cfg.Groups, model.Group{ID: "geo", Name: "Russia", Target: model.TargetDirect, Countries: []string{"RU"}})
	view := New(f, setupTestOptions(RoleView))
	assertContains(t, setupRequest(view, "/routing/groups/own-vpn", nil).Body.String(), "View only", `<fieldset class="routing-fields" disabled>`)
	form := url.Values{"rev": {Revision(f.Config())}, "name": {"x"}, "target": {"vpn"}}
	for _, path := range []string{"/routing/groups/own-vpn", "/routing/groups/new/own", "/routing/groups/own-vpn/delete"} {
		if w := setupRequest(view, path, form); w.Code != http.StatusForbidden || f.applies != 0 {
			t.Fatalf("view POST %s returned HTTP %d", path, w.Code)
		}
	}
	h := New(f, setupTestOptions(RoleManage))
	assertContains(t, setupRequest(h, "/routing/groups/geo", nil).Body.String(), "RU", "Change groups by country or IP database in the configuration file.")
	if w := setupRequest(h, "/routing/groups/geo", form); w.Code != http.StatusUnprocessableEntity || f.applies != 0 {
		t.Fatalf("geo group save returned HTTP %d", w.Code)
	}
	stale := url.Values{"rev": {"stale"}, "name": {"x"}, "target": {"vpn"}}
	if w := setupRequest(h, "/routing/groups/own-vpn", stale); w.Code != http.StatusConflict || f.applies != 0 {
		t.Fatalf("stale card save returned HTTP %d", w.Code)
	}
}
