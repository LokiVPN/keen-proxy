package ui

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

const (
	configPagePath     = diagnosticsPath + "/config"
	configDownloadPath = diagnosticsPath + "/config.yaml"
	configUploadSize   = 3 << 20
	// configShownSize caps the text sent back into the form. Escaped, a large
	// file makes the page several times its size, too much for LuCI and slow
	// routers; a larger checked file stays on the router for Apply instead.
	configShownSize = 256 << 10
)

// configDraftTTL is how long a kept configuration stays; tests shorten it.
var configDraftTTL = 15 * time.Minute

// configDrafts keeps the last checked file that was too large to show, for
// the Apply that follows. It holds one file for one session under a fresh
// token per check. Apply reserves the token, so two concurrent Applies cannot
// both use it, and drops only that generation when it succeeds; a timer
// frees the file, which may hold credentials, when it expires.
type configDrafts struct {
	mu       sync.Mutex
	id       string
	key      [sha256.Size]byte
	raw      []byte
	reserved bool
	timer    *time.Timer
}

func (d *configDrafts) keep(key [sha256.Size]byte, raw []byte) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
	}
	id := rand.Text()
	d.id, d.key, d.raw, d.reserved = id, key, raw, false
	d.timer = time.AfterFunc(configDraftTTL, func() { d.drop(id) })
	return id
}

// take reserves the kept file for one Apply.
func (d *configDrafts) take(key [sha256.Size]byte, id string) ([]byte, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if id == "" || id != d.id || key != d.key || d.reserved || d.raw == nil {
		return nil, false
	}
	d.reserved = true
	return d.raw, true
}

// release returns a reservation after an Apply that did not succeed.
// It reports whether id is still the current generation, so the form can
// offer the same token again; it never extends the expiry.
func (d *configDrafts) release(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if id != d.id {
		return false
	}
	d.reserved = false
	return true
}

// drop forgets generation id; a newer check is left alone.
func (d *configDrafts) drop(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if id != d.id {
		return
	}
	if d.timer != nil {
		d.timer.Stop()
	}
	d.id, d.raw, d.reserved, d.timer = "", nil, false, nil
}

type configPage struct {
	Revision         string
	Schema, Contents string
	YAML             string
	// Checked names a kept file that was too large to show; Hidden is its size.
	Checked, Hidden          string
	Problems, Broken         []model.ConfigProblem
	BrokenSince              string
	Valid                    string
	CanDownload, BrokenShown bool
}

// configPageGet shows the configuration facts, the download and the form
// that checks or applies a configuration file.
func (p pages) configPageGet(w http.ResponseWriter, r *http.Request) {
	if role := p.role(r); role != RoleManage && role != RoleView {
		p.opts.AccessError(w, r, http.StatusForbidden)
		return
	}
	p.renderConfig(w, r, http.StatusOK, &configPage{}, "")
}

// configDownload returns the applied configuration as YAML with its
// credentials, to managers only.
func (p pages) configDownload(w http.ResponseWriter, r *http.Request) {
	if p.role(r) != RoleManage {
		p.opts.AccessError(w, r, http.StatusForbidden)
		return
	}
	cfg := p.deps.Config()
	if cfg == nil {
		p.notFound(w, r)
		return
	}
	raw, err := cfg.Marshal()
	if err != nil {
		http.Error(w, "could not export the configuration", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	setSecurityHeaders(h)
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "application/yaml; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="keenproxy-config.yaml"`)
	_, _ = w.Write(raw)
}

// configPagePost checks an uploaded or pasted configuration and, when asked
// and valid, applies it in place of the current one.
func (p pages) configPagePost(w http.ResponseWriter, r *http.Request) {
	if p.role(r) != RoleManage {
		p.opts.AccessError(w, r, http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, configUploadSize+64<<10)
	err := r.ParseMultipartForm(configUploadSize)
	if errors.Is(err, http.ErrNotMultipart) {
		err = r.ParseForm()
	}
	if err != nil {
		p.renderConfig(w, r, http.StatusRequestEntityTooLarge, &configPage{}, "config_too_large")
		return
	}
	raw := []byte(r.PostFormValue("yaml"))
	if file, _, err := r.FormFile("file"); err == nil {
		raw, err = io.ReadAll(io.LimitReader(file, configUploadSize+1))
		file.Close()
		if err != nil || len(raw) > configUploadSize {
			p.renderConfig(w, r, http.StatusRequestEntityTooLarge, &configPage{}, "config_too_large")
			return
		}
	}
	owner := p.diagnosticsOwner(r)
	var draft string
	if len(raw) == 0 && r.PostFormValue("checked") != "" {
		draft = r.PostFormValue("checked")
		kept, ok := p.configDrafts.take(owner, draft)
		if !ok {
			p.renderConfig(w, r, http.StatusUnprocessableEntity, &configPage{}, "config_draft_expired")
			return
		}
		// A failed Apply hands the file back for another try.
		defer p.configDrafts.release(draft)
		raw = kept
	}
	page := &configPage{}
	if len(raw) > configShownSize {
		page.Hidden = setupBytes(float64(len(raw)), language(r))
	} else {
		page.YAML = string(raw)
	}
	// keep offers a valid file that is not shown in the form to Apply. A
	// file taken from the drafts goes back under its own token, and only
	// while it is still the current one: a newer check stays in place.
	keep := func() {
		switch {
		case page.Hidden == "":
		case draft != "":
			if p.configDrafts.release(draft) {
				page.Checked = draft
			}
		default:
			page.Checked = p.configDrafts.keep(owner, raw)
		}
	}
	if len(raw) == 0 {
		p.renderConfig(w, r, http.StatusUnprocessableEntity, page, "config_empty")
		return
	}
	cfg, err := model.Parse(raw)
	if err == nil {
		err = p.deps.CheckConfig(cfg)
		if err != nil {
			page.Problems = []model.ConfigProblem{{Text: err.Error()}}
		}
	} else {
		page.Problems = model.ConfigProblems(raw, err)
	}
	if err != nil {
		p.renderConfig(w, r, http.StatusUnprocessableEntity, page, "")
		return
	}
	if r.PostFormValue("action") != "apply" {
		page.Valid = fmt.Sprintf(localized(r)["config_valid"], len(cfg.Groups), len(cfg.Subscriptions), len(cfg.Connections))
		keep()
		p.renderConfig(w, r, http.StatusOK, page, "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	revision := r.PostFormValue("rev")
	err = p.deps.Apply(ctx, cfg, revision)
	var unsaved *model.AppliedUnsavedError
	switch {
	case err == nil:
		if draft != "" {
			p.configDrafts.drop(draft)
		}
		redirectWithFlash(w, r, configPagePath, "flash_saved")
	case errors.As(err, &unsaved):
		keep()
		p.renderConfig(w, r, http.StatusInternalServerError, page, "apply_not_saved")
	case errors.Is(err, model.ErrConfigChanged), Revision(p.deps.Config()) != revision:
		keep()
		p.renderConfig(w, r, http.StatusConflict, page, "revision_changed")
	default:
		keep()
		page.Problems = []model.ConfigProblem{{Text: err.Error()}}
		p.renderConfig(w, r, http.StatusUnprocessableEntity, page, "")
	}
}

func (p pages) renderConfig(w http.ResponseWriter, r *http.Request, status int, page *configPage, messageKey string) {
	data := p.opts.pageData(r)
	data.SignedIn, data.ViewOnly, data.ActiveTab = true, p.role(r) == RoleView, diagnosticsPath
	data.Title = data.Text["config_title"]
	data.Flash, data.Message = takeFlash(w, r, data.Text), data.Text[messageKey]
	cfg := p.deps.Config()
	if cfg != nil {
		page.Revision = Revision(cfg)
		page.Schema = fmt.Sprint(cfg.SchemaVersion)
		page.Contents = fmt.Sprintf(data.Text["config_contents"], len(cfg.Groups), len(cfg.Subscriptions), len(cfg.Connections), len(cfg.Clients))
	}
	page.CanDownload = !data.ViewOnly
	if broken := p.deps.BrokenConfig(); broken != nil {
		page.BrokenShown = true
		page.BrokenSince = overviewTimestamp(broken.LastGood, data.Text)
		if !data.ViewOnly {
			page.Broken = broken.Problems
		}
	}
	data.Config = page
	render(w, r, status, "config", data)
}

// brokenConfigNotice is the Overview banner while the daemon runs on the
// last working configuration.
func (p pages) brokenConfigNotice(text map[string]string) string {
	broken := p.deps.BrokenConfig()
	if broken == nil {
		return ""
	}
	return fmt.Sprintf(text["config_broken_body"], overviewTimestamp(broken.LastGood, text))
}
