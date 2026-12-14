package model

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/catalog"
)

// Names of the groups behind the Routing page's own site lists.
const (
	OwnVPNGroup    = "own-vpn"
	OwnDirectGroup = "own-direct"
)

var groupIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// reservedGroupID is the path segment of the management page that adds a
// group, so no group may use it.
const reservedGroupID = "new"

// AssignGroupIDs gives every group without an ID one derived from its name,
// unique within the configuration. IDs already present are kept.
func (c *Config) AssignGroupIDs() {
	taken := map[string]bool{reservedGroupID: true}
	for _, g := range c.Groups {
		if g.ID != "" {
			taken[g.ID] = true
		}
	}
	for i := range c.Groups {
		g := &c.Groups[i]
		if g.ID != "" {
			continue
		}
		base := groupSlug(g.Name)
		if g.Preset != "" && base == "group" {
			base = groupSlug(g.Preset)
		}
		id := base
		for n := 2; taken[id]; n++ {
			suffix := "-" + strconv.Itoa(n)
			id = base[:min(len(base), 64-len(suffix))] + suffix
		}
		g.ID, taken[id] = id, true
	}
}

// groupSlug maps a name to the ID alphabet: lowercase ASCII letters and
// digits, other runs as one hyphen, at most 64 bytes; "group" when nothing
// remains.
func groupSlug(name string) string {
	var b strings.Builder
	hyphen := false
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			hyphen = false
		case b.Len() > 0 && !hyphen:
			b.WriteByte('-')
			hyphen = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) > 64 {
		slug = strings.Trim(slug[:64], "-")
	}
	if slug == "" {
		return "group"
	}
	return slug
}

func (c *Config) validateGroupIdentity(add func(string, ...any)) {
	seen := map[string]bool{}
	for i, g := range c.Groups {
		switch {
		case g.ID == "":
			// Defaults assigns it; a group built in code may not have one yet.
			continue
		case !groupIDPattern.MatchString(g.ID) || g.ID == reservedGroupID:
			add("groups[%d] %q: id %q must be 1 to 64 lowercase letters, digits or hyphens", i, g.Name, g.ID)
		case seen[g.ID]:
			add("groups[%d] %q: duplicate id %q", i, g.Name, g.ID)
		}
		seen[g.ID] = true
	}
}

func (c *Config) validatePreset(where string, g Group, add func(string, ...any)) {
	if g.Preset == "" {
		return
	}
	if _, ok := catalog.Find(g.Preset); !ok {
		add("%s: unknown preset %q", where, g.Preset)
	}
	if g.IsGeo() {
		add("%s: a preset group cannot also select countries or categories", where)
	}
}

// AllEntries returns the group's preset entries followed by its own, each
// identity once. Groups without a preset return Entries itself.
func (g Group) AllEntries() []string {
	p, ok := catalog.Find(g.Preset)
	if !ok {
		return g.Entries
	}
	all := append(p.Entries(), g.Entries...)
	seen := make(map[string]bool, len(all))
	out := make([]string, 0, len(all))
	for _, entry := range all {
		if id := entryIdentity(entry); !seen[id] {
			seen[id] = true
			out = append(out, entry)
		}
	}
	return out
}

// PresetEntryCount returns how many entries the group's preset contributes.
func (g Group) PresetEntryCount() int {
	p, ok := catalog.Find(g.Preset)
	if !ok {
		return 0
	}
	return len(p.Domains) + len(p.Prefixes)
}

// migrateGroups brings groups of a schema 1 or 2 file to schema 3:
//   - A group that holds every entry of the catalog preset with its name or
//     ID references the preset and keeps only its additional entries, so a
//     configuration with expanded presets keeps every route and follows
//     later catalog updates. A group missing any preset entry stays as it is.
//   - The own-vpn group that targets the home network's main connection
//     targets vpn, which follows the main connection as the Routing page did.
//
// Other targets are not changed. It is pure and idempotent.
func (c *Config) migrateGroups() {
	home := c.HomeNetwork()
	for i := range c.Groups {
		g := &c.Groups[i]
		if !g.NoFallback && g.Name == OwnVPNGroup && home != nil && home.Target != "" && g.Target == home.Target {
			g.Target = TargetVPN
		}
		if g.Preset != "" || g.IsGeo() || g.Name == OwnVPNGroup || g.Name == OwnDirectGroup {
			continue
		}
		if p, ok := presetFor(g.Name); ok {
			if rest, folded := foldPreset(g.Entries, p); folded {
				g.Preset, g.Entries = p.ID, rest
			}
		}
	}
}

func presetFor(name string) (catalog.Preset, bool) {
	slug := groupSlug(name)
	for _, p := range catalog.All() {
		if strings.EqualFold(p.Name, strings.TrimSpace(name)) || p.ID == slug {
			return p, true
		}
	}
	return catalog.Preset{}, false
}

// foldPreset returns the entries not in preset and true when entries hold
// every entry of the preset.
func foldPreset(entries []string, p catalog.Preset) ([]string, bool) {
	have := make(map[string]bool, len(entries))
	for _, e := range entries {
		have[entryIdentity(e)] = true
	}
	inPreset := map[string]bool{}
	for _, e := range p.Entries() {
		id := entryIdentity(e)
		if !have[id] {
			return nil, false
		}
		inPreset[id] = true
	}
	if len(inPreset) == 0 {
		return nil, false
	}
	var rest []string
	for _, e := range entries {
		if !inPreset[entryIdentity(e)] {
			rest = append(rest, e)
		}
	}
	return rest, true
}
