package ui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/stats"
)

const missingWarning = "Groups without data: 1; their traffic goes as remaining traffic, "

// Missing provider category data is shown on Overview and Routing with where
// its traffic goes meanwhile, and a retry returns to the page it came from.
func TestRulesWarningNamesMissingCategoriesAndRetries(t *testing.T) {
	f := newRoutingFixture()
	retry := time.Date(2026, 11, 28, 18, 52, 0, 0, time.Local)
	f.subs[0].RulesRetry = retry
	h := New(f, setupTestOptions(RoleManage))

	for _, path := range []string{"/", "/routing"} {
		body := setupRequest(h, path, nil).Body.String()
		assertContains(t, body, "Categories of Example VPN are not loaded", missingWarning+"through VPN.",
			"Next attempt: November 28, 2026 at 18:52.", `action="/overview/refresh"`, "Retry now")
		if path == "/routing" {
			assertContains(t, body, `name="next" value="routing"`)
			if strings.Contains(body, "Some provider routing rules are unavailable.") {
				t.Error("routing repeats the partial-rules note next to the warning")
			}
		}
	}

	body := setupRequest(h, "/routing", nil).Body.String()
	form := url.Values{"rev": {formField(t, body, "rev")}, "source": {"sample"}, "next": {"routing"}}
	w := setupRequest(h, "/overview/refresh", form)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/routing" || len(f.refreshes) != 1 || f.refreshes[0] != "sample" {
		t.Fatalf("retry returned HTTP %d to %q with refreshes %v", w.Code, w.Header().Get("Location"), f.refreshes)
	}
}

func TestRulesWarningFollowsTheRemainingRoute(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*routingFixture)
		want  string
	}{
		{"profile through the VPN", func(*routingFixture) {}, "through VPN."},
		{"profile that goes direct", func(f *routingFixture) { f.rules.GlobalProxy = false }, "direct."},
		{"explicit direct", func(f *routingFixture) { f.cfg.Networks[0].Default = model.TargetDirect }, "direct."},
		{"main connection direct", func(f *routingFixture) {
			f.status.Connections[model.ManagedTarget("sample", "auto")] = ConnectionStatus{Class: stats.TargetDirect}
		}, "direct."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRoutingFixture()
			tc.setup(f)
			assertContains(t, setupRequest(New(f, setupTestOptions(RoleManage)), "/", nil).Body.String(), missingWarning+tc.want)
		})
	}
}

func TestRulesWarningIgnoresDisabledAndAvailableCategories(t *testing.T) {
	f := newRoutingFixture()
	f.cfg.ProviderRules.Disabled = []string{"direct:geoip:missing"}
	h := New(f, setupTestOptions(RoleManage))
	for _, path := range []string{"/", "/routing"} {
		if body := setupRequest(h, path, nil).Body.String(); strings.Contains(body, "are not loaded") {
			t.Errorf("%s warns about a switched-off category", path)
		}
	}
}

func TestRoutingPendingNoteRefreshesUntilRulesAreEvaluated(t *testing.T) {
	f := newRoutingFixture()
	f.rules = RoutingRules{Source: "sample", State: "pending"}
	h := New(f, setupTestOptions(RoleManage))
	assertContains(t, setupRequest(h, "/routing", nil).Body.String(), `data-fragment="/fragments/routing/rules"`)
	assertContains(t, setupRequest(h, "/fragments/routing/rules", nil).Body.String(), "Provider rules are pending evaluation.")
	f.rules.State = "ready"
	assertContains(t, setupRequest(h, "/fragments/routing/rules", nil).Body.String(), "Provider rules have been evaluated.", `href="/routing"`)
}
