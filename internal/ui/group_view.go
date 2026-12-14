package ui

import (
	"cmp"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/catalog"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

// groupDraft holds a submitted group card for re-rendering.
type groupDraft struct {
	Name, Target string
	On           bool
	MissingNode  bool
	Entries      *routingList
	Kept         []string
}

type groupPage struct {
	Revision, ID, Name, Title string
	BadgeClass, Badge, Source string
	Count                     string
	On, ReadOnly, Preset      bool
	NodeOnlyHelp              bool
	Target                    string
	RouteError                string
	Options                   []connectionOption
	PresetEntries             []presetEntry
	PresetVersion             string
	Entries                   string
	InvalidLines              []int
	Overlaps                  []string
	Countries                 string
}

type presetEntry struct {
	Value string
	Kept  bool
}

// groupNewDraft holds the add-group page state: the catalog filters and
// selection, or a submitted own list.
type groupNewDraft struct {
	Method, Query, Category string
	Target                  string
	Selected                []string
	Name                    string
	Entries                 *routingList
}

type groupNewPage struct {
	Revision, Method, Query, Category string
	Target                            string
	Options                           []connectionOption
	Filters                           []catalogFilter
	Sections                          []catalogSection
	Footer                            string
	Name, Entries                     string
	InvalidLines                      []int
}

type catalogFilter struct {
	Key, Label, URL string
	Current         bool
}

type catalogSection struct {
	Label string
	Cards []catalogCard
}

type catalogCard struct {
	ID, Name, Meta, Note string
	Added, Checked       bool
}

func simpleTargetOptions(text map[string]string) []connectionOption {
	return []connectionOption{
		{Target: model.TargetVPN, Label: text["group_action_vpn"]},
		{Target: model.TargetDirect, Label: text["group_action_direct"]},
		{Target: model.TargetBlock, Label: text["group_action_block"]},
	}
}

func (p pages) renderGroup(w http.ResponseWriter, r *http.Request, status int, cfg *model.Config, id string, draft *groupDraft, messageKey string) {
	data := p.opts.pageData(r)
	data.SignedIn, data.ViewOnly, data.ActiveTab = true, p.role(r) == RoleView, "/routing"
	data.Flash, data.Message = takeFlash(w, r, data.Text), data.Text[messageKey]
	i := -1
	if cfg != nil {
		i = groupIndex(cfg, id)
	}
	if i < 0 {
		if status == http.StatusOK || status == http.StatusConflict {
			status = http.StatusNotFound
		}
		data.Title = "KeenProxy"
		render(w, r, status, "group", data)
		return
	}
	g := cfg.Groups[i]
	text := data.Text
	page := &groupPage{Revision: Revision(cfg), ID: g.ID, Name: groupDisplayName(g, text), On: !g.Disabled, ReadOnly: g.IsGeo(),
		Target: g.Target, Entries: strings.Join(g.Entries, "\n")}
	page.Title = page.Name
	page.BadgeClass, page.Badge, page.Count = groupMeta(g, data.Lang)
	subs := p.deps.Subscriptions()
	page.setRouteOptions(cfg, g, subs, connectionOptions(cfg, subs, p.deps.OverviewStatus().Connections, text), text)
	if preset, found := catalog.Find(g.Preset); found {
		page.Preset = true
		page.Source = fmt.Sprintf(text["group_source_preset"], preset.ID, catalog.Version())
		excluded := map[string]bool{}
		for _, entry := range g.DisabledEntries {
			excluded[entry] = true
		}
		for _, entry := range preset.Entries() {
			page.PresetEntries = append(page.PresetEntries, presetEntry{Value: entry, Kept: !excluded[entry]})
		}
	}
	if g.IsGeo() {
		page.Countries = strings.Join(append(slices.Clone(g.Countries), g.Categories...), ", ")
	}
	if draft != nil {
		page.Name, page.On = draft.Name, draft.On
		page.Target = ""
		available := slices.ContainsFunc(page.Options, func(option connectionOption) bool { return option.Target == draft.Target })
		switch {
		case draft.MissingNode || !available && strings.HasPrefix(draft.Target, groupNodeOnlyPrefix(cfg)):
			page.RouteError = text["group_node_choice_missing"]
		case available:
			page.Target = draft.Target
		}
		page.Entries, page.InvalidLines = draft.Entries.Value, draft.Entries.InvalidLines
		kept := map[string]bool{}
		for _, entry := range draft.Kept {
			kept[entry] = true
		}
		for j := range page.PresetEntries {
			page.PresetEntries[j].Kept = kept[page.PresetEntries[j].Value]
		}
	}
	page.Overlaps = groupOverlapNotes(cfg, g, p.deps.GroupOverlaps(cfg), p.deps.ProviderRules(), data.Lang)
	data.Title, data.Group = page.Title, page
	render(w, r, status, "group", data)
}

// setRouteOptions adds node-only choices to the editor and keeps a saved
// choice visible when the applied catalog no longer contains the node.
func (page *groupPage) setRouteOptions(cfg *model.Config, g model.Group, subs []AppliedSubscription, groups []connectionGroup, text map[string]string) {
	labels := groupRouteLabelsFor(cfg, subs, groups)
	if page.ReadOnly {
		page.Options = groupTargetOptions(g, labels, text)
		return
	}
	ordinary := g
	ordinary.NoFallback = false
	page.Options = groupTargetOptions(ordinary, labels, text)
	prefix := groupNodeOnlyPrefix(cfg)
	for _, group := range groups {
		for _, option := range group.Options {
			if cfg.IsPinnedNode(option.Target) {
				page.NodeOnlyHelp = true
				page.Options = append(page.Options, connectionOption{
					Target: prefix + option.Target,
					Label:  labels.nodeOnly(option.Target, text),
				})
			}
		}
	}
	if g.NoFallback {
		page.Target, page.NodeOnlyHelp = prefix+g.Target, true
		if labels.ordinary[g.Target] == "" {
			page.Options = append(page.Options, connectionOption{Target: page.Target, Label: labels.nodeOnly(g.Target, text)})
		}
	}
}

// groupOverlapNotes describes every overlap of g with the group that
// decides the shared sites.
func groupOverlapNotes(cfg *model.Config, g model.Group, overlaps []GroupOverlap, rules RoutingRules, lang string) []string {
	text := translations[lang]
	names := map[string]string{}
	for _, other := range cfg.Groups {
		names[other.ID] = groupDisplayName(other, text)
	}
	for _, rule := range rules.Rules {
		if rule.GroupKey != "" && names["\x00"+rule.GroupKey] == "" {
			names["\x00"+rule.GroupKey] = fmt.Sprintf(text["group_provider_name"], rule.label(text))
		}
	}
	self := names[g.ID]
	var notes []string
	for _, o := range overlaps {
		if o.Group != g.ID {
			continue
		}
		other := names[o.Other]
		if o.Provider {
			other = names["\x00"+o.Other]
		}
		if other == "" {
			continue
		}
		winner := self
		if !o.Wins {
			winner = other
		}
		notes = append(notes, fmt.Sprintf(text["group_overlap_note"], plural(lang, "group_entries", o.Count), other, o.Example, winner))
	}
	return notes
}

func (p pages) renderGroupNew(w http.ResponseWriter, r *http.Request, status int, cfg *model.Config, draft groupNewDraft, messageKey string) {
	data := p.opts.pageData(r)
	data.SignedIn, data.ViewOnly, data.ActiveTab = true, p.role(r) == RoleView, "/routing"
	data.Title = data.Text["group_new_title"]
	data.Flash, data.Message = takeFlash(w, r, data.Text), data.Text[messageKey]
	text := data.Text
	page := &groupNewPage{Method: "catalog", Query: draft.Query, Category: draft.Category, Target: cmp.Or(draft.Target, model.TargetVPN),
		Options: simpleTargetOptions(text), Name: draft.Name}
	if draft.Method == "own" {
		page.Method = "own"
	}
	if draft.Entries != nil {
		page.Entries, page.InvalidLines = draft.Entries.Value, draft.Entries.InvalidLines
	}
	if cfg != nil {
		page.Revision = Revision(cfg)
		page.setCatalog(cfg, p.deps.ProviderRules(), draft, data.Lang)
	}
	data.GroupNew = page
	render(w, r, status, "group-new", data)
}

// setCatalog lists the presets matching the search and category, grouped
// by category, marking presets a group already references and those the
// subscription also routes.
func (page *groupNewPage) setCatalog(cfg *model.Config, rules RoutingRules, draft groupNewDraft, lang string) {
	text := translations[lang]
	added := map[string]bool{}
	for _, g := range cfg.Groups {
		if g.Preset != "" {
			added[g.Preset] = true
		}
	}
	inSubscription := map[string]bool{}
	for _, rule := range rules.Rules {
		if name, ok := strings.CutPrefix(rule.Source, "geosite:"); ok {
			inSubscription[strings.ToLower(name)] = true
		}
	}
	selected := map[string]bool{}
	for _, id := range draft.Selected {
		selected[id] = true
	}
	query := strings.ToLower(strings.TrimSpace(draft.Query))
	var order []string
	byCategory := map[string][]catalogCard{}
	counts := map[string]int{}
	for _, preset := range catalog.All() {
		key := categoryKey(preset.Category)
		counts[key]++
		if !slices.Contains(order, key) {
			order = append(order, key)
		}
		if draft.Category != "" && key != draft.Category || query != "" && !presetMatches(preset, query) {
			continue
		}
		card := catalogCard{ID: preset.ID, Name: presetName(preset, text), Meta: plural(lang, "group_entries", len(preset.Domains)+len(preset.Prefixes)),
			Added: added[preset.ID], Checked: selected[preset.ID]}
		switch {
		case card.Added:
			card.Note = text["catalog_added"]
		case inSubscription[preset.ID]:
			card.Note = text["catalog_in_subscription"]
		}
		byCategory[key] = append(byCategory[key], card)
	}
	base := groupNewPath + "?"
	if draft.Query != "" {
		base += "q=" + url.QueryEscape(draft.Query) + "&"
	}
	page.Filters = append(page.Filters, catalogFilter{Label: fmt.Sprintf(text["catalog_all"], len(catalog.All())), URL: strings.TrimSuffix(strings.TrimSuffix(base, "&"), "?"), Current: draft.Category == ""})
	for _, key := range order {
		page.Filters = append(page.Filters, catalogFilter{Key: key, Label: categoryLabel(key, text), URL: base + "category=" + key, Current: draft.Category == key})
		if cards := byCategory[key]; len(cards) != 0 {
			page.Sections = append(page.Sections, catalogSection{Label: categoryLabel(key, text), Cards: cards})
		}
	}
	page.Footer = fmt.Sprintf(text["catalog_footer"], catalog.Version(), len(catalog.All()))
}

func presetMatches(p catalog.Preset, query string) bool {
	if strings.Contains(strings.ToLower(p.Name), query) || strings.Contains(p.ID, query) {
		return true
	}
	return slices.ContainsFunc(p.Domains, func(d string) bool { return strings.Contains(d, query) })
}

// categoryKey maps a catalog category such as "Smart home" to a key.
func categoryKey(category string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(category)), " ", "-")
}

func categoryLabel(key string, text map[string]string) string {
	if label := text["preset_category_"+strings.ReplaceAll(key, "-", "_")]; label != "" {
		return label
	}
	return key
}

// presetName is the preset's localized name when the locale has one, such
// as for Russian service collections, otherwise its catalog name.
func presetName(p catalog.Preset, text map[string]string) string {
	if name := text["preset_name_"+strings.ReplaceAll(p.ID, "-", "_")]; name != "" {
		return name
	}
	return p.Name
}
