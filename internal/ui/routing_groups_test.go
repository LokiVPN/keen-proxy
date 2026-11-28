package ui

import (
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestRoutingListsEveryGroupWithItsRoute(t *testing.T) {
	f := newRoutingFixture()
	f.cfg.Groups = append(f.cfg.Groups,
		model.Group{ID: "youtube", Name: "YouTube", Target: model.TargetVPN, Preset: "youtube", Entries: []string{"mine.example"}},
		model.Group{ID: "steam", Name: "Steam", Target: model.TargetDirect, Preset: "steam", Disabled: true})
	h := New(f, setupTestOptions(RoleManage))
	body := setupRequest(h, "/routing", nil).Body.String()
	assertContains(t, body,
		"Your groups", "Groups: 5, on: 4",
		"Own sites through VPN", "Own sites direct", ">additional<", "YouTube", "Steam",
		`<span class="badge preset">preset</span>`, `<span class="badge ">own</span>`,
		"From the catalog: 176, own: 1", "1 entry",
		`href="/routing/groups/youtube"`, `name="group_on" value="youtube" checked`, `name="group_on" value="steam" aria-label="Steam"`,
		`<option value="vpn" selected>Through VPN</option>`,
		// The additional group keeps its connection as a choice of its own.
		`<option value="old" selected>Through Manual connections · Office`,
		"Groups with their own connection: 2.", `name="groups_vpn" value="1"`)
}

func TestRoutingSavesGroupRowsAndMovesCustomTargetsToTheMainVPN(t *testing.T) {
	f := newRoutingFixture()
	h := New(f, setupTestOptions(RoleManage))
	rev := Revision(f.Config())
	want := f.Config()
	want.Groups[1].Disabled, want.Groups[1].Target = true, model.TargetBlock
	form := url.Values{"rev": {rev}, "mode": {"provider"},
		"group": {"own-direct", "additional"}, "group_on": {"additional"},
		"group_target:own-direct": {"block"}, "group_target:additional": {"old"}}
	if w := setupRequest(h, "/routing", form); w.Code != http.StatusSeeOther || !reflect.DeepEqual(f.Config(), want) {
		t.Fatalf("group row save returned HTTP %d, groups %+v", w.Code, f.cfg.Groups)
	}

	form.Set("rev", Revision(f.Config()))
	form.Set(groupsVPNField, "1")
	want.Groups[0].Target, want.Groups[2].Target = model.TargetVPN, model.TargetVPN
	if w := setupRequest(h, "/routing", form); w.Code != http.StatusSeeOther || !reflect.DeepEqual(f.Config(), want) {
		t.Fatalf("moving to the main VPN returned HTTP %d, groups %+v", w.Code, f.cfg.Groups)
	}
	if body := setupRequest(h, "/routing", nil).Body.String(); strings.Contains(body, `name="groups_vpn"`) {
		t.Error("the offer stays after every group follows the main VPN")
	}
}

func TestRoutingRefusesForgedGroupRows(t *testing.T) {
	for name, fields := range map[string]url.Values{
		"unknown group":       {"group": {"missing"}, "group_target:missing": {"vpn"}},
		"target not offered":  {"group": {"own-direct"}, "group_target:own-direct": {"backup"}},
		"repeated row":        {"group": {"own-direct", "own-direct"}, "group_target:own-direct": {"vpn"}},
		"missing target":      {"group": {"own-direct"}},
		"override value":      {"override:geosite:youtube": {"proxy"}},
		"override repetition": {"override:geosite:youtube": {"vpn", "direct"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRoutingFixture()
			before := f.Config()
			form := url.Values{"rev": {Revision(before)}, "mode": {"provider"}}
			for k, v := range fields {
				form[k] = v
			}
			if w := setupRequest(New(f, setupTestOptions(RoleManage)), "/routing", form); w.Code != http.StatusBadRequest || f.applies != 0 || !reflect.DeepEqual(f.Config(), before) {
				t.Fatalf("forged form returned HTTP %d with %d applies", w.Code, f.applies)
			}
		})
	}
}

// A provider group keeps its key-addressed action: the select starts at the
// provider's default, saves a chosen route and returns to the default.
func TestRoutingOverridesProviderGroups(t *testing.T) {
	f := newRoutingFixture()
	for i := range f.rules.Rules {
		f.rules.Rules[i].GroupKey = f.rules.Rules[i].Source
		if f.rules.Rules[i].Source == "literals" {
			f.rules.Rules[i].GroupKey = f.rules.Rules[i].Key
		}
	}
	h := New(f, setupTestOptions(RoleManage))
	body := setupRequest(h, "/routing", nil).Body.String()
	assertContains(t, body, `name="override:geosite:youtube"`, `<option value="" selected>As in the subscription: through VPN</option>`,
		`<option value="" selected>As in the subscription: direct</option>`)
	form := url.Values{"rev": {Revision(f.Config())}, "mode": {"provider"},
		"override:geosite:youtube": {"direct"}, "override:direct:geoip:missing": {"vpn"}, "override:geosite:category-ru": {""}}
	if w := setupRequest(h, "/routing", form); w.Code != http.StatusSeeOther ||
		!reflect.DeepEqual(f.cfg.ProviderRules.Overrides, map[string]string{"geosite:youtube": "direct", "direct:geoip:missing": "vpn"}) {
		t.Fatalf("override save returned HTTP %d, overrides %v", w.Code, f.cfg.ProviderRules.Overrides)
	}
	assertContains(t, setupRequest(h, "/routing", nil).Body.String(), `name="override:geosite:youtube" aria-label="Route for YouTube" class="changed"`)
	form.Set("rev", Revision(f.Config()))
	form.Set("override:geosite:youtube", "")
	form.Set("override:direct:geoip:missing", "")
	if w := setupRequest(h, "/routing", form); w.Code != http.StatusSeeOther || f.cfg.ProviderRules.Overrides != nil {
		t.Fatalf("returning to the defaults returned HTTP %d, overrides %v", w.Code, f.cfg.ProviderRules.Overrides)
	}
}

func TestRoutingShowsWhichGroupDecidesSharedSites(t *testing.T) {
	f := newRoutingFixture()
	for i := range f.rules.Rules {
		f.rules.Rules[i].GroupKey = f.rules.Rules[i].Source
	}
	f.overlaps = []GroupOverlap{
		{Group: "own-vpn", Other: "geosite:youtube", Provider: true, Wins: true, Count: 3},
		{Group: "own-direct", Other: "own-vpn", Wins: false, Count: 1},
	}
	body := setupRequest(New(f, setupTestOptions(RoleManage)), "/routing", nil).Body.String()
	assertContains(t, body, "Shares sites with YouTube (subscription); this group decides",
		"Shares sites with Own sites through VPN, which decides them")
}
