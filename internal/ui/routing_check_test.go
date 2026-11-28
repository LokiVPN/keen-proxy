package ui

import (
	"net/http"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestRoutingCheckShowsTheDecidingStep(t *testing.T) {
	f := newRoutingFixture()
	for i := range f.rules.Rules {
		f.rules.Rules[i].GroupKey = f.rules.Rules[i].Source
	}
	f.devices = []DiscoveredDevice{{MAC: "02:00:00:00:00:01", IP: "192.0.2.34", Name: "Laptop"}}
	f.check = AddressCheck{Mode: "split", Target: "old", Missing: 2, Steps: []AddressStep{
		{Group: "additional", Entry: "googlevideo.com", Target: "direct", Off: true},
		{Group: "own-vpn", Entry: "googlevideo.com", Target: "old", Decides: true},
		{Group: "geosite:youtube", Provider: true, Entry: "googlevideo.com", Target: "old"},
		{Remaining: true, Target: ""},
	}}
	h := New(f, setupTestOptions(RoleView))
	empty := setupRequest(h, "/routing/check", nil)
	assertContains(t, empty.Body.String(), "Check an address", `<option value="192.0.2.0" selected>All home network devices without own settings`, "Laptop · 192.0.2.34")
	if len(f.checked) != 0 {
		t.Fatal("an empty form ran a check")
	}

	w := setupRequest(h, "/routing/check?q=rr3.googlevideo.com&source=192.0.2.34", nil)
	if w.Code != http.StatusOK || !slices.Equal(f.checked, []string{"192.0.2.34 rr3.googlevideo.com"}) {
		t.Fatalf("check returned HTTP %d after calls %v", w.Code, f.checked)
	}
	assertContains(t, w.Body.String(),
		`<span class="chip ok">Through VPN</span><strong>Group Own sites through VPN</strong>`, "Manual connections · Office",
		"Matches, but is off", "Decides: Through VPN Manual connections · Office", "YouTube (subscription)", "Matches, but comes later",
		"Remaining traffic", "Not reached", "Subscription groups without data: 2.", `href="/routing/groups/own-vpn"`)

	for _, bad := range []string{"/routing/check?q=*.example&source=192.0.2.34", "/routing/check?q=example.com&source=lan"} {
		if w := setupRequest(h, bad, nil); w.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s returned HTTP %d", bad, w.Code)
		}
	}
	f.check = AddressCheck{Mode: string(model.ModeOff)}
	assertContains(t, setupRequest(h, "/routing/check?q=example.com", nil).Body.String(), "This device does not use KeenProxy")
}
