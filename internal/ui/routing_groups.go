package ui

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// Form fields of the group list on the Routing page.
const (
	groupField       = "group"         // ID of each editable group row
	groupOnField     = "group_on"      // IDs of the rows switched on
	groupTargetField = "group_target:" // + ID: the row's target
	groupsVPNField   = "groups_vpn"    // move groups with ordinary custom targets to the main VPN
	overrideField    = "override:"     // + provider group key: "", vpn, direct or block
)

// groupRow is one configured group on the Routing page.
type groupRow struct {
	ID, Name, BadgeClass, Badge, Meta string
	Flag                              string
	FlagLoses, On, ReadOnly           bool
	RouteLocked                       bool
	Target                            string
	Options                           []connectionOption
}

// groupEdit is a submitted row of the group list.
type groupEdit struct {
	On     bool
	Target string
}

// simpleGroupTargets are the targets every group row offers.
var simpleGroupTargets = []string{model.TargetVPN, model.TargetDirect, model.TargetBlock}

// customGroupTarget reports whether a group routes to a specific connection
// or subscription target instead of the main VPN, direct or block.
func customGroupTarget(g model.Group) bool {
	return !g.IsGeo() && !slices.Contains(simpleGroupTargets, g.Target)
}

// groupCanMoveToVPN covers the groups eligible for the bulk route change.
func groupCanMoveToVPN(g model.Group) bool {
	return !g.NoFallback && customGroupTarget(g)
}

func groupDisplayName(g model.Group, text map[string]string) string {
	switch g.Name {
	case model.OwnVPNGroup:
		return text["group_own_vpn"]
	case model.OwnDirectGroup:
		return text["group_own_direct"]
	}
	return g.Name
}

// groupMeta describes a group's origin and size.
func groupMeta(g model.Group, lang string) (badgeClass, badge, meta string) {
	text := translations[lang]
	switch {
	case g.IsGeo():
		return "", text["group_badge_geo"], text["group_meta_geo"]
	case g.Preset != "":
		if len(g.Entries) == 0 {
			return "preset", text["group_badge_preset"], fmt.Sprintf(text["group_meta_preset"], g.PresetEntryCount())
		}
		return "preset", text["group_badge_preset"], fmt.Sprintf(text["group_meta_preset_own"], g.PresetEntryCount(), len(g.Entries))
	}
	return "", text["group_badge_own"], plural(lang, "group_entries", len(g.Entries))
}

// groupTargetOptions lists the targets a row offers. A node-only route can
// be changed from the group editor.
func groupTargetOptions(g model.Group, labels groupRouteLabels, text map[string]string) []connectionOption {
	if g.NoFallback {
		return []connectionOption{{Target: g.Target, Label: labels.nodeOnly(g.Target, text)}}
	}
	options := simpleTargetOptions(text)
	if customGroupTarget(g) {
		label := labels.ordinary[g.Target]
		if label == "" {
			label = g.Target
		}
		options = slices.Insert(options, 1, connectionOption{Target: g.Target, Label: fmt.Sprintf(text["group_action_target"], label)})
	}
	return options
}

const groupNodePrefixLength = 8

type groupRouteLabels struct {
	ordinary map[string]string
	prefixes map[string]string
	titles   subscriptionTitles
}

func groupRouteLabelsFor(cfg *model.Config, subs []AppliedSubscription, groups []connectionGroup) groupRouteLabels {
	labels := groupRouteLabels{ordinary: targetLabels(groups), prefixes: map[string]string{}, titles: subscriptionTitlesFor(cfg, subs)}
	for target := range labels.ordinary {
		labels.addNodePrefix(target)
	}
	for _, group := range cfg.Groups {
		if group.NoFallback {
			labels.addNodePrefix(group.Target)
		}
	}
	return labels
}

// addNodePrefix tracks prefixes within a subscription, including saved nodes
// absent from the current catalog. An empty value records a collision.
func (labels groupRouteLabels) addNodePrefix(target string) {
	source, id, _ := model.ParseManagedTarget(target)
	if len(id) != 32 {
		return
	}
	key := model.ManagedTarget(source, id[:groupNodePrefixLength])
	if other, exists := labels.prefixes[key]; exists && other != id {
		labels.prefixes[key] = ""
	} else {
		labels.prefixes[key] = id
	}
}

func (labels groupRouteLabels) nodeOnly(target string, text map[string]string) string {
	source, id, _ := model.ParseManagedTarget(target)
	if len(id) == 32 && labels.prefixes[model.ManagedTarget(source, id[:groupNodePrefixLength])] == id {
		id = id[:groupNodePrefixLength]
	}
	if label := labels.ordinary[target]; label != "" {
		return fmt.Sprintf(text["group_action_node_only"], id, label)
	}
	return fmt.Sprintf(text["group_action_node_missing"], id, labels.titles.label(source, text))
}

// targetLabels names the connections and subscription targets of options.
func targetLabels(groups []connectionGroup) map[string]string {
	labels := map[string]string{}
	for _, group := range groups {
		for _, option := range group.Options {
			labels[option.Target] = group.Label + " · " + option.Label
		}
	}
	return labels
}

// groupRows builds the group list, overlaid with a submitted draft.
func groupRows(cfg *model.Config, labels groupRouteLabels, providerNames map[string]string, overlaps []GroupOverlap, draft map[string]groupEdit, lang string) []groupRow {
	text := translations[lang]
	names := map[string]string{}
	for _, g := range cfg.Groups {
		names[g.ID] = groupDisplayName(g, text)
	}
	rows := make([]groupRow, 0, len(cfg.Groups))
	for _, g := range cfg.Groups {
		row := groupRow{ID: g.ID, Name: names[g.ID], On: !g.Disabled, ReadOnly: g.IsGeo(), RouteLocked: g.NoFallback, Target: g.Target}
		row.BadgeClass, row.Badge, row.Meta = groupMeta(g, lang)
		row.Options = groupTargetOptions(g, labels, text)
		if edit, ok := draft[g.ID]; ok {
			row.On, row.Target = edit.On, edit.Target
		}
		row.Flag, row.FlagLoses = overlapFlag(g, overlaps, names, providerNames, text)
		rows = append(rows, row)
	}
	return rows
}

// overlapFlag picks the most useful overlap note for a row: another group
// deciding shared names first, otherwise a provider group this one decides.
func overlapFlag(g model.Group, overlaps []GroupOverlap, names, providerNames map[string]string, text map[string]string) (string, bool) {
	var wins *GroupOverlap
	for i := range overlaps {
		o := &overlaps[i]
		if o.Group != g.ID {
			continue
		}
		other := names[o.Other]
		if o.Provider {
			other = providerNames[o.Other]
		}
		if other == "" {
			continue
		}
		if !o.Wins {
			return fmt.Sprintf(text["group_overlap_loses"], other), true
		}
		if wins == nil && o.Provider {
			wins = o
		}
	}
	if wins != nil {
		return fmt.Sprintf(text["group_overlap_wins"], providerNames[wins.Other]), false
	}
	return "", false
}

// submittedGroups reads the group list. Each row names an editable group of
// cfg and a target it offers.
func submittedGroups(cfg *model.Config, form url.Values) (map[string]groupEdit, bool) {
	ids := form[groupField]
	if len(ids) == 0 {
		return nil, true
	}
	edits := make(map[string]groupEdit, len(ids))
	for _, id := range ids {
		i := slices.IndexFunc(cfg.Groups, func(g model.Group) bool { return g.ID == id })
		targets := form[groupTargetField+id]
		if i < 0 || cfg.Groups[i].IsGeo() || len(targets) != 1 || edits[id] != (groupEdit{}) {
			return nil, false
		}
		target := targets[0]
		g := cfg.Groups[i]
		if target != g.Target && (g.NoFallback || !slices.Contains(simpleGroupTargets, target)) {
			return nil, false
		}
		edits[id] = groupEdit{On: slices.Contains(form[groupOnField], id), Target: target}
	}
	return edits, true
}

// applyGroups saves submitted rows and moves eligible groups to the main VPN
// when requested.
func applyGroups(cfg *model.Config, edits map[string]groupEdit, vpn bool) {
	for i := range cfg.Groups {
		g := &cfg.Groups[i]
		if edit, ok := edits[g.ID]; ok {
			g.Disabled, g.Target = !edit.On, edit.Target
		}
		if vpn && groupCanMoveToVPN(*g) {
			g.Target = model.TargetVPN
		}
	}
}

// submittedOverrides reads the provider group actions: "" keeps the
// provider's action.
func submittedOverrides(form url.Values) (map[string]string, bool) {
	out := map[string]string{}
	for field, values := range form {
		key, ok := strings.CutPrefix(field, overrideField)
		if !ok {
			continue
		}
		if key == "" || len(key) > model.MaxProviderRuleKey || len(values) != 1 ||
			(values[0] != "" && !slices.Contains(simpleGroupTargets, values[0])) {
			return nil, false
		}
		out[key] = values[0]
	}
	return out, true
}

// changesOverrides compares submitted provider group actions with settings.
func changesOverrides(settings *model.ProviderRulesSettings, submitted map[string]string) bool {
	var saved map[string]string
	if settings != nil {
		saved = settings.Overrides
	}
	for key, target := range submitted {
		if saved[key] != target {
			return true
		}
	}
	return false
}

// saveOverrides stores submitted provider group actions in settings.
func saveOverrides(settings *model.ProviderRulesSettings, submitted map[string]string) {
	for key, target := range submitted {
		if target == "" {
			delete(settings.Overrides, key)
			continue
		}
		if settings.Overrides == nil {
			settings.Overrides = map[string]string{}
		}
		settings.Overrides[key] = target
	}
	if len(settings.Overrides) == 0 {
		settings.Overrides = nil
	}
}
