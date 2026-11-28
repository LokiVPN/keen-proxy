package ui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

const (
	configPagePath     = diagnosticsPath + "/config"
	configDownloadPath = diagnosticsPath + "/config.yaml"
	configUploadSize   = 3 << 20
)

type configPage struct {
	Revision                 string
	Schema, Contents         string
	YAML                     string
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
	page := &configPage{YAML: string(raw)}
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
		redirectWithFlash(w, r, configPagePath, "flash_saved")
	case errors.As(err, &unsaved):
		p.renderConfig(w, r, http.StatusInternalServerError, page, "apply_not_saved")
	case errors.Is(err, model.ErrConfigChanged), Revision(p.deps.Config()) != revision:
		p.renderConfig(w, r, http.StatusConflict, page, "revision_changed")
	default:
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
