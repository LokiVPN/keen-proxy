package ui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

const uploadedConfig = `schema_version: 3
lan: {interface: br0}
groups:
  - name: Work
    target: direct
    entries: [work.example]
`

func TestConfigPageDownloadsChecksAndApplies(t *testing.T) {
	f := newRoutingFixture()
	h := New(f, setupTestOptions(RoleManage))
	page := setupRequest(h, "/diagnostics/config", nil).Body.String()
	assertContains(t, page, "Configuration", `href="/diagnostics/config.yaml"`, `href="/diagnostics/bundle.zip"`, "Groups: 3, subscriptions: 1")

	download := setupRequest(h, "/diagnostics/config.yaml", nil)
	if download.Code != http.StatusOK || !strings.Contains(download.Header().Get("Content-Disposition"), "attachment") ||
		download.Header().Get("Cache-Control") != "no-store" || !strings.Contains(download.Body.String(), "local.example") {
		t.Fatalf("download returned HTTP %d with headers %v", download.Code, download.Header())
	}

	rev := Revision(f.Config())
	invalid := strings.Replace(uploadedConfig, "target: direct", "target: finland", 1)
	w := setupRequest(h, "/diagnostics/config", url.Values{"rev": {rev}, "action": {"apply"}, "yaml": {invalid}})
	if w.Code != http.StatusUnprocessableEntity || f.applies != 0 {
		t.Fatalf("invalid upload returned HTTP %d with %d applies", w.Code, f.applies)
	}
	assertContains(t, w.Body.String(), "The file did not pass the check. Problems: 1", "Line 4", `unknown target &#34;finland&#34;`,
		"Nothing was applied; the current settings keep working.", "target: finland")

	f.checkConfigErr = errors.New("compile: protocol unsupported")
	w = setupRequest(h, "/diagnostics/config", url.Values{"rev": {rev}, "action": {"check"}, "yaml": {uploadedConfig}})
	assertContains(t, w.Body.String(), "compile: protocol unsupported")
	f.checkConfigErr = nil

	w = multipartPost(t, h, "/diagnostics/config", map[string]string{"rev": rev, "action": "check"}, uploadedConfig)
	if w.Code != http.StatusOK || f.applies != 0 {
		t.Fatalf("checking a file returned HTTP %d with %d applies", w.Code, f.applies)
	}
	assertContains(t, w.Body.String(), "The file passed the check: groups: 1, subscriptions: 0, connections: 0.", "work.example")

	w = setupRequest(h, "/diagnostics/config", url.Values{"rev": {rev}, "action": {"apply"}, "yaml": {uploadedConfig}})
	if w.Code != http.StatusSeeOther || f.applies != 1 || len(f.cfg.Groups) != 1 || f.cfg.Groups[0].Name != "Work" {
		t.Fatalf("apply returned HTTP %d with %d applies, groups %+v", w.Code, f.applies, f.cfg.Groups)
	}
	if w := setupRequest(h, "/diagnostics/config", url.Values{"rev": {"stale"}, "action": {"apply"}, "yaml": {uploadedConfig}}); w.Code != http.StatusConflict {
		t.Fatalf("stale apply returned HTTP %d", w.Code)
	}
}

func TestConfigPageRespectsTheViewRole(t *testing.T) {
	f := newRoutingFixture()
	f.broken = &BrokenConfig{Problems: []model.ConfigProblem{{Line: 7, Text: "groups[2]: unknown target"}}, LastGood: time.Date(2026, 11, 28, 14, 2, 0, 0, time.Local)}
	view := New(f, setupTestOptions(RoleView))
	page := setupRequest(view, "/diagnostics/config", nil).Body.String()
	assertContains(t, page, "The config.yaml file is broken", "November 28, 2026 at 14:02", `<fieldset class="routing-fields" disabled>`)
	if strings.Contains(page, "unknown target") || strings.Contains(page, `href="/diagnostics/config.yaml"`) {
		t.Error("a viewer sees the file's problems or the download")
	}
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "/diagnostics/config.yaml", nil),
	} {
		w := httptest.NewRecorder()
		view.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("viewer download returned HTTP %d", w.Code)
		}
	}
	if w := setupRequest(view, "/diagnostics/config", url.Values{"rev": {Revision(f.Config())}, "yaml": {uploadedConfig}}); w.Code != http.StatusForbidden {
		t.Errorf("viewer POST returned HTTP %d", w.Code)
	}
	manage := New(f, setupTestOptions(RoleManage))
	assertContains(t, setupRequest(manage, "/diagnostics/config", nil).Body.String(), "Line 7", "groups[2]: unknown target")
	assertContains(t, setupRequest(manage, "/", nil).Body.String(), "The config.yaml file is broken", `href="/diagnostics/config"`)
}

func multipartPost(t *testing.T, h http.Handler, path string, fields map[string]string, file string) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	part, err := mw.CreateFormFile("file", "config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write([]byte(file))
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, path, &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// A large valid file is not echoed into the form, which would multiply the
// page size; the checked file stays on the router for Apply in the same session.
func TestConfigPageKeepsALargeCheckedFileForApply(t *testing.T) {
	f := newRoutingFixture()
	opts := setupTestOptions(RoleManage)
	opts.SessionKey = func(r *http.Request) [32]byte { return sha256.Sum256([]byte(r.Header.Get("X-Test-Session"))) }
	h := New(f, opts)
	large := uploadedConfig + strings.Repeat("# 'quoted' <comment> & more\n", (configShownSize/28)+4096)
	rev := Revision(f.Config())
	post := func(session string, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/diagnostics/config", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-Test-Session", session)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := post("a", url.Values{"rev": {rev}, "action": {"check"}, "yaml": {large}})
	body := w.Body.String()
	if w.Code != http.StatusOK || len(body) > len(large)/2 || strings.Contains(body, "&lt;comment&gt;") {
		t.Fatalf("check returned HTTP %d with %d bytes for a %d-byte file", w.Code, len(body), len(large))
	}
	assertContains(t, body, "The file passed the check", "too large to show here", `name="checked"`)
	checked := formField(t, body, "checked")

	if w := post("b", url.Values{"rev": {rev}, "action": {"apply"}, "checked": {checked}}); w.Code != http.StatusUnprocessableEntity || f.applies != 0 {
		t.Fatalf("another session applied the kept file: HTTP %d, %d applies", w.Code, f.applies)
	}
	if w := post("a", url.Values{"rev": {rev}, "action": {"apply"}, "checked": {checked}}); w.Code != http.StatusSeeOther || f.applies != 1 {
		t.Fatalf("apply of the kept file returned HTTP %d with %d applies", w.Code, f.applies)
	}
	if w := post("a", url.Values{"rev": {Revision(f.Config())}, "action": {"apply"}, "checked": {checked}}); w.Code != http.StatusUnprocessableEntity || f.applies != 1 {
		t.Fatalf("a kept file applied twice: HTTP %d, %d applies", w.Code, f.applies)
	}
}

// Only one of several concurrent Applies may take a kept file, and a
// successful one must not drop a newer check.
func TestConfigDraftsReserveOneApplyPerGeneration(t *testing.T) {
	var d configDrafts
	key := sha256.Sum256([]byte("session"))
	id := d.keep(key, []byte("first"))
	var wg sync.WaitGroup
	var taken atomic.Int32
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := d.take(key, id); ok {
				taken.Add(1)
			}
		}()
	}
	wg.Wait()
	if taken.Load() != 1 {
		t.Fatalf("%d concurrent Applies took the kept file, want 1", taken.Load())
	}
	d.release(id)
	if _, ok := d.take(key, id); !ok {
		t.Fatal("a failed Apply did not hand the file back")
	}
	newer := d.keep(key, []byte("second"))
	d.drop(id)
	if raw, ok := d.take(key, newer); !ok || string(raw) != "second" {
		t.Fatal("finishing an older Apply dropped a newer check")
	}
}

// The kept file, which may hold credentials, is freed when it expires even
// if nobody comes back for it.
func TestConfigDraftsExpire(t *testing.T) {
	saved := configDraftTTL
	configDraftTTL = 20 * time.Millisecond
	t.Cleanup(func() { configDraftTTL = saved })
	var d configDrafts
	key := sha256.Sum256([]byte("session"))
	id := d.keep(key, []byte("secret"))
	deadline := time.Now().Add(2 * time.Second)
	for {
		d.mu.Lock()
		freed := d.raw == nil
		d.mu.Unlock()
		if freed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("expired configuration still held")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, ok := d.take(key, id); ok {
		t.Fatal("an expired configuration was applied")
	}
}

// applyHook runs a callback during Apply and can fail it, to stage what
// another tab does while an Apply is in flight.
type applyHook struct {
	*routingFixture
	during func()
	err    error
}

func (f *applyHook) Apply(ctx context.Context, cfg *model.Config, rev string) error {
	if f.during != nil {
		f.during()
	}
	if f.err != nil {
		return f.err
	}
	return f.routingFixture.Apply(ctx, cfg, rev)
}

// A revision conflict hands the kept file back under its own token, and
// never over a newer check made while the Apply ran.
func TestConfigPageConflictKeepsTheRightDraft(t *testing.T) {
	f := &applyHook{routingFixture: newRoutingFixture()}
	opts := setupTestOptions(RoleManage)
	h := New(f, opts)
	large := func(tag string) string {
		return uploadedConfig + "# " + tag + "\n" + strings.Repeat("# padding line\n", configShownSize/15+64)
	}
	post := func(form url.Values) *httptest.ResponseRecorder {
		return setupRequest(h, "/diagnostics/config", form)
	}
	rev := Revision(f.Config())
	first := formField(t, post(url.Values{"rev": {rev}, "action": {"check"}, "yaml": {large("A")}}).Body.String(), "checked")

	w := post(url.Values{"rev": {"stale"}, "action": {"apply"}, "checked": {first}})
	if w.Code != http.StatusConflict || formField(t, w.Body.String(), "checked") != first {
		t.Fatalf("conflict returned HTTP %d without the same token", w.Code)
	}

	var newer string
	f.during = func() {
		f.during = nil
		newer = formField(t, post(url.Values{"rev": {rev}, "action": {"check"}, "yaml": {large("B")}}).Body.String(), "checked")
	}
	f.err = model.ErrConfigChanged
	w = post(url.Values{"rev": {rev}, "action": {"apply"}, "checked": {first}})
	if w.Code != http.StatusConflict || strings.Contains(w.Body.String(), `name="checked"`) {
		t.Fatalf("conflict after a newer check returned HTTP %d offering a token", w.Code)
	}
	f.err = nil
	if w := post(url.Values{"rev": {rev}, "action": {"apply"}, "checked": {newer}}); w.Code != http.StatusSeeOther {
		t.Fatalf("the newer check was overwritten: HTTP %d", w.Code)
	}
	if !strings.Contains(f.cfg.Groups[0].Name, "Work") {
		t.Fatalf("applied groups %+v", f.cfg.Groups)
	}
}
