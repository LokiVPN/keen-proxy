package ui

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/catalog"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

const (
	groupsPath      = "/routing/groups"
	groupNewPath    = groupsPath + "/new"
	groupFormSize   = 1 << 20
	maxGroupNameLen = 100
)

// groupNewGet shows the preset catalog or the own-list form.
func (p pages) groupNewGet(w http.ResponseWriter, r *http.Request) {
	if role := p.role(r); role != RoleManage && role != RoleView {
		p.opts.AccessError(w, r, http.StatusForbidden)
		return
	}
	q := r.URL.Query()
	draft := groupNewDraft{Method: q.Get("method"), Query: q.Get("q"), Category: q.Get("category"), Target: model.TargetVPN}
	p.renderGroupNew(w, r, http.StatusOK, p.deps.Config(), draft, "")
}

// groupNewCatalogPost adds groups that reference the selected presets.
// Presets that a group already references are skipped.
func (p pages) groupNewCatalogPost(w http.ResponseWriter, r *http.Request) {
	cfg, ok := p.groupForm(w, r, func(cfg *model.Config, message string) {
		p.renderGroupNew(w, r, http.StatusConflict, cfg, groupNewDraft{}, message)
	})
	if !ok {
		return
	}
	form := r.PostForm
	draft := groupNewDraft{Target: form.Get("target"), Selected: form["preset"]}
	if !slices.Contains(simpleGroupTargets, draft.Target) || len(draft.Selected) == 0 {
		p.renderGroupNew(w, r, http.StatusUnprocessableEntity, cfg, draft, "groups_choose_preset")
		return
	}
	added := 0
	for _, id := range draft.Selected {
		preset, found := catalog.Find(id)
		if !found {
			p.renderGroupNew(w, r, http.StatusBadRequest, cfg, draft, "routing_invalid_form")
			return
		}
		if slices.ContainsFunc(cfg.Groups, func(g model.Group) bool { return g.Preset == id }) {
			continue
		}
		cfg.Groups = append(cfg.Groups, model.Group{Name: presetName(preset, localized(r)), Preset: id, Target: draft.Target})
		added++
	}
	if added == 0 {
		redirectWithFlash(w, r, "/routing", "flash_saved")
		return
	}
	cfg.AssignGroupIDs()
	p.applyGroups(w, r, cfg, "/routing", func(r *http.Request, status int, current *model.Config, key string) {
		p.renderGroupNew(w, r, status, current, draft, key)
	})
}

// groupNewOwnPost adds a group with the user's own entries.
func (p pages) groupNewOwnPost(w http.ResponseWriter, r *http.Request) {
	cfg, ok := p.groupForm(w, r, func(cfg *model.Config, message string) {
		p.renderGroupNew(w, r, http.StatusConflict, cfg, groupNewDraft{Method: "own"}, message)
	})
	if !ok {
		return
	}
	form := r.PostForm
	draft := groupNewDraft{Method: "own", Name: strings.TrimSpace(form.Get("name")), Target: form.Get("target"), Entries: parseRoutingList(form.Get("entries"))}
	switch {
	case !slices.Contains(simpleGroupTargets, draft.Target):
		p.renderGroupNew(w, r, http.StatusBadRequest, cfg, draft, "routing_invalid_form")
		return
	case draft.Name == "" || len(draft.Name) > maxGroupNameLen:
		p.renderGroupNew(w, r, http.StatusUnprocessableEntity, cfg, draft, "group_name_required")
		return
	case len(draft.Entries.InvalidLines) != 0:
		p.renderGroupNew(w, r, http.StatusUnprocessableEntity, cfg, draft, "")
		return
	case len(draft.Entries.Entries) == 0:
		p.renderGroupNew(w, r, http.StatusUnprocessableEntity, cfg, draft, "group_entries_required")
		return
	}
	cfg.Groups = append(cfg.Groups, model.Group{Name: draft.Name, Target: draft.Target, Entries: draft.Entries.Entries})
	cfg.AssignGroupIDs()
	id := cfg.Groups[len(cfg.Groups)-1].ID
	p.applyGroups(w, r, cfg, groupsPath+"/"+id, func(r *http.Request, status int, current *model.Config, key string) {
		p.renderGroupNew(w, r, status, current, draft, key)
	})
}

func (p pages) groupGet(w http.ResponseWriter, r *http.Request) {
	if role := p.role(r); role != RoleManage && role != RoleView {
		p.opts.AccessError(w, r, http.StatusForbidden)
		return
	}
	cfg := p.deps.Config()
	if cfg == nil || groupIndex(cfg, r.PathValue("id")) < 0 {
		p.notFound(w, r)
		return
	}
	p.renderGroup(w, r, http.StatusOK, cfg, r.PathValue("id"), nil, "")
}

// groupPost saves a group's name, route, switch, own entries and, for a
// preset group, the catalog entries the user keeps.
func (p pages) groupPost(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg, i, ok := p.groupEditForm(w, r, id)
	if !ok {
		return
	}
	g := &cfg.Groups[i]
	if g.IsGeo() {
		p.renderGroup(w, r, http.StatusUnprocessableEntity, cfg, id, nil, "group_read_only")
		return
	}
	form := r.PostForm
	draft := &groupDraft{Name: strings.TrimSpace(form.Get("name")), Target: form.Get("target"), On: form.Get("on") == "1",
		Entries: parseRoutingList(form.Get("entries")), Kept: form["keep"]}
	target, noFallback, valid := p.groupRoute(cfg, *g, form["target"])
	switch {
	case !valid:
		draft.Target, draft.MissingNode = "", noFallback
		message := "routing_invalid_form"
		if draft.MissingNode {
			message = ""
		}
		p.renderGroup(w, r, http.StatusBadRequest, cfg, id, draft, message)
		return
	case draft.Name == "" || len(draft.Name) > maxGroupNameLen:
		p.renderGroup(w, r, http.StatusUnprocessableEntity, cfg, id, draft, "group_name_required")
		return
	case len(draft.Entries.InvalidLines) != 0:
		p.renderGroup(w, r, http.StatusUnprocessableEntity, cfg, id, draft, "")
		return
	}
	if g.Name != model.OwnVPNGroup && g.Name != model.OwnDirectGroup || draft.Name != groupDisplayName(*g, localized(r)) {
		g.Name = draft.Name
	}
	g.Target, g.NoFallback = target, noFallback
	g.Disabled, g.Entries = !draft.On, draft.Entries.Entries
	if preset, found := catalog.Find(g.Preset); found {
		g.DisabledEntries = excludedPresetEntries(preset, draft.Kept, g.DisabledEntries)
	}
	p.applyGroups(w, r, cfg, groupsPath+"/"+id, func(r *http.Request, status int, current *model.Config, key string) {
		if status != http.StatusUnprocessableEntity {
			draft = nil
		}
		p.renderGroup(w, r, status, current, id, draft, key)
	})
}

// groupNodeOnlyPrefix keeps form values distinct from saved connection IDs,
// which can contain punctuation in hand-written configurations.
func groupNodeOnlyPrefix(cfg *model.Config) string {
	const prefix = "node-only:"
	extra := 0
	for _, conn := range cfg.Connections {
		if rest, ok := strings.CutPrefix(conn.ID, prefix); ok {
			extra = max(extra, len(rest)-len(strings.TrimLeft(rest, ":"))+1)
		}
	}
	return prefix + strings.Repeat(":", extra)
}

// groupRoute accepts ordinary routes and new pinned nodes from the applied
// catalog. A saved node-only route can be kept even after its node disappears.
func (p pages) groupRoute(cfg *model.Config, g model.Group, values []string) (target string, noFallback, valid bool) {
	if len(values) != 1 {
		return "", false, false
	}
	value := values[0]
	if slices.Contains(simpleGroupTargets, value) || value == g.Target {
		return value, false, true
	}
	target, noFallback = strings.CutPrefix(value, groupNodeOnlyPrefix(cfg))
	if !noFallback || !cfg.IsPinnedNode(target) {
		return "", false, false
	}
	if g.NoFallback && target == g.Target {
		return target, true, true
	}
	source, id, _ := model.ParseManagedTarget(target)
	sub := appliedSubscriptionFor(p.deps.Subscriptions(), source)
	return target, true, slices.ContainsFunc(sub.Nodes, func(node SubscriptionNode) bool { return node.ID == id })
}

// groupCopyPost turns a preset group into an own list of its active
// entries; it stops following catalog updates.
func (p pages) groupCopyPost(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg, i, ok := p.groupEditForm(w, r, id)
	if !ok {
		return
	}
	g := &cfg.Groups[i]
	if g.Preset == "" {
		p.renderGroup(w, r, http.StatusUnprocessableEntity, cfg, id, nil, "routing_invalid_form")
		return
	}
	on := *g
	on.Disabled = false
	var entries []string
	for entry := range on.ActiveEntries() {
		entries = append(entries, entry)
	}
	g.Preset, g.Entries, g.DisabledEntries = "", entries, nil
	p.applyGroups(w, r, cfg, groupsPath+"/"+id, func(r *http.Request, status int, current *model.Config, key string) {
		p.renderGroup(w, r, status, current, id, nil, key)
	})
}

func (p pages) groupDeletePost(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg, i, ok := p.groupEditForm(w, r, id)
	if !ok {
		return
	}
	cfg.Groups = slices.Delete(cfg.Groups, i, i+1)
	p.applyGroups(w, r, cfg, "/routing", func(r *http.Request, status int, current *model.Config, key string) {
		p.renderGroup(w, r, status, current, id, nil, key)
	})
}

// excludedPresetEntries returns the catalog entries the user did not keep,
// plus earlier exclusions of entries outside the catalog.
func excludedPresetEntries(preset catalog.Preset, kept, previous []string) []string {
	keep := map[string]bool{}
	for _, entry := range kept {
		keep[entry] = true
	}
	inPreset := map[string]bool{}
	var out []string
	for _, entry := range preset.Entries() {
		inPreset[entry] = true
		if !keep[entry] {
			out = append(out, entry)
		}
	}
	for _, entry := range previous {
		if !inPreset[entry] {
			out = append(out, entry)
		}
	}
	return out
}

func groupIndex(cfg *model.Config, id string) int {
	return slices.IndexFunc(cfg.Groups, func(g model.Group) bool { return g.ID == id })
}

// groupForm admits a manager's form with the current revision.
func (p pages) groupForm(w http.ResponseWriter, r *http.Request, stale func(*model.Config, string)) (*model.Config, bool) {
	if p.role(r) != RoleManage {
		p.opts.AccessError(w, r, http.StatusForbidden)
		return nil, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, groupFormSize)
	cfg, message := p.checkRevision(r)
	if message != "" {
		stale(p.deps.Config(), message)
		return nil, false
	}
	return cfg, true
}

// groupEditForm admits a form for the existing group id.
func (p pages) groupEditForm(w http.ResponseWriter, r *http.Request, id string) (*model.Config, int, bool) {
	cfg, ok := p.groupForm(w, r, func(current *model.Config, message string) {
		if current == nil || groupIndex(current, id) < 0 {
			p.notFound(w, r)
			return
		}
		p.renderGroup(w, r, http.StatusConflict, current, id, nil, "revision_changed")
	})
	if !ok {
		return nil, 0, false
	}
	i := groupIndex(cfg, id)
	if i < 0 {
		p.notFound(w, r)
		return nil, 0, false
	}
	return cfg, i, true
}

// applyGroups applies cfg and redirects to next, or reports the failure
// through failed with the current configuration and the request that
// carries the failed Apply phase.
func (p pages) applyGroups(w http.ResponseWriter, r *http.Request, cfg *model.Config, next string, failed func(*http.Request, int, *model.Config, string)) {
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	revision := r.PostForm.Get("rev")
	err := p.deps.Apply(ctx, cfg, revision)
	if err == nil {
		redirectWithFlash(w, r, next, "flash_saved")
		return
	}
	current := p.deps.Config()
	var unsaved *model.AppliedUnsavedError
	switch {
	case errors.As(err, &unsaved):
		failed(r, http.StatusInternalServerError, current, "apply_not_saved")
	case errors.Is(err, model.ErrConfigChanged), Revision(current) != revision:
		failed(r, http.StatusConflict, current, "revision_changed")
	default:
		r = withApplyFailure(r, err)
		failed(r, http.StatusUnprocessableEntity, current, "routing_apply_error")
	}
}
