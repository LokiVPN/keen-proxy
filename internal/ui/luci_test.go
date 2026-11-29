package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
)

const testLuCIBase = "/cgi-bin/luci/admin/services/keenproxy"

func luciTestOptions(role Role) Options {
	opts := setupTestOptions(role)
	opts.KeeneticOrigin = "http://192.0.2.1"
	opts.LuCIBase = func(*http.Request) string { return testLuCIBase }
	return opts
}

// pageURL finds page-absolute URLs in link, form, script and fragment attributes.
var pageURL = regexp.MustCompile(` (?:href|action|formaction|src|data-fragment)="(/[^/"][^"]*)`)

func outsidePrefix(body string) string {
	for _, m := range pageURL.FindAllStringSubmatch(body, -1) {
		if !strings.HasPrefix(m[1], testLuCIBase+"/") {
			return m[1]
		}
	}
	return ""
}

// luciMenuNodes lists the first path segments that the LuCI menu routes to
// the proxy; LuCI answers 404 for any other segment.
func luciMenuNodes(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile("../../tools/luci-app-keenproxy/root/usr/share/luci/menu.d/luci-app-keenproxy.json")
	if err != nil {
		t.Fatal(err)
	}
	var menu map[string]json.RawMessage
	if err := json.Unmarshal(raw, &menu); err != nil {
		t.Fatal(err)
	}
	nodes := map[string]bool{"": true}
	for path := range menu {
		if rest, ok := strings.CutPrefix(path, "admin/services/keenproxy/"); ok {
			nodes[strings.SplitN(rest, "/", 2)[0]] = true
		}
	}
	return nodes
}

func TestLuCIPagesRenderInsideTheLuCIFrame(t *testing.T) {
	nodes := luciMenuNodes(t)
	overview := New(newOverviewFixture(), luciTestOptions(RoleManage))
	routing := New(newRoutingFixture(), luciTestOptions(RoleManage))
	diagnostics := New(&diagnosticsFixture{}, luciTestOptions(RoleManage))
	for _, tc := range []struct {
		path string
		h    http.Handler
	}{
		{"/", overview}, {"/routing", overview}, {"/routing/groups/new", overview}, {"/routing/check", overview},
		{"/devices", overview}, {"/connections", overview}, {"/connections/new", overview}, {"/setup", overview},
		{"/diagnostics", diagnostics}, {"/diagnostics/config", routing},
	} {
		path := tc.path
		t.Run(path, func(t *testing.T) {
			w := setupRequest(tc.h, path, nil)
			if w.Code != http.StatusOK {
				t.Fatalf("HTTP %d", w.Code)
			}
			body := w.Body.String()
			if w.Header().Get(luciFrameHeader) != "page" {
				t.Fatalf("full page lacks the LuCI frame marker")
			}
			if strings.Contains(body, "<html") || strings.Contains(body, `class="tabs"`) ||
				strings.Contains(body, "/api/logout") || strings.Contains(body, "KeeneticOS</a>") {
				t.Fatal("LuCI owns the document, tabs, sign-out and the router link")
			}
			assertContains(t, body, `href="`+testLuCIBase+`/static/luci.css?v=`+assetVersion+`"`, `src="`+testLuCIBase+`/static/app.js?v=`)
			if m := outsidePrefix(body); m != "" {
				t.Fatalf("URL outside the LuCI prefix: %s", m)
			}
			for _, m := range pageURL.FindAllStringSubmatch(body, -1) {
				rest := strings.TrimPrefix(m[1], testLuCIBase+"/")
				if segment := strings.SplitN(strings.SplitN(rest, "?", 2)[0], "/", 2)[0]; !nodes[segment] {
					t.Errorf("%s has no LuCI menu node", m[1])
				}
			}
		})
	}
}

func TestLuCIFragmentsAndRedirectsStayUnderThePrefix(t *testing.T) {
	f := newOverviewFixture()
	h := New(f, luciTestOptions(RoleManage))
	fragment := setupRequest(h, "/fragments/traffic", nil)
	if fragment.Code != http.StatusOK || fragment.Header().Get(luciFrameHeader) != "" {
		t.Fatalf("fragment: HTTP %d, frame %q", fragment.Code, fragment.Header().Get(luciFrameHeader))
	}
	page := setupRequest(h, "/", nil).Body.String()
	assertContains(t, page, `data-fragment="`+testLuCIBase+`/fragments/traffic"`)
	post := setupRequest(h, "/overview/pause", url.Values{"rev": {formField(t, page, "rev")}, "enabled": {"1"}})
	if post.Code != http.StatusSeeOther || post.Header().Get("Location") != testLuCIBase+"/" {
		t.Fatalf("redirect: HTTP %d to %q", post.Code, post.Header().Get("Location"))
	}
}

func TestLuCIViewerSeesTheViewOnlyNote(t *testing.T) {
	h := New(newOverviewFixture(), luciTestOptions(RoleView))
	body := setupRequest(h, "/routing", nil).Body.String()
	assertContains(t, body, "View only")
}

func TestStandalonePagesIgnoreTheLuCIFrame(t *testing.T) {
	h := New(newOverviewFixture(), setupTestOptions(RoleManage))
	w := setupRequest(h, "/routing", nil)
	if w.Header().Get(luciFrameHeader) != "" || strings.Contains(w.Body.String(), "kp-luci") {
		t.Fatal("standalone page rendered the LuCI variant")
	}
	assertContains(t, w.Body.String(), `href="/static/style.css?v=`+assetVersion+`"`, `class="tabs"`)
}

func TestLuCIAccessErrorRendersInsideTheFrame(t *testing.T) {
	opts := luciTestOptions(RoleView)
	w := httptest.NewRecorder()
	opts.AccessError(w, httptest.NewRequest(http.MethodPost, "/routing", nil), http.StatusForbidden)
	if w.Code != http.StatusForbidden || w.Header().Get(luciFrameHeader) != "page" {
		t.Fatalf("HTTP %d, frame %q", w.Code, w.Header().Get(luciFrameHeader))
	}
	if strings.Contains(w.Body.String(), "192.0.2.1") {
		t.Fatal("LuCI refusal links to KeeneticOS")
	}
}
