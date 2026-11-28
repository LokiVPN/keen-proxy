package compile

import (
	"cmp"
	"slices"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// GroupOverlap reports that domain entries of a configured group also match
// another configured group or a provider group, and which of the two
// routing uses for the shared names.
type GroupOverlap struct {
	Group    string // configured group ID
	Other    string // configured group ID, or provider group key
	Provider bool   // Other is a provider group (ProviderRule.GroupKey)
	Count    int    // entries of Group that share names with Other
	Example  string // one such entry
	Wins     bool   // Group decides the shared names
}

// ownRef is a configured group in routing order: rank orders evaluation
// (block groups first, then configuration order) and off groups lose.
type ownRef struct {
	id   string
	rank int
	off  bool
}

func (a ownRef) beats(b ownRef) bool {
	if a.off != b.off {
		return !a.off
	}
	return a.rank < b.rank
}

// GroupOverlaps finds shared domain names between configured groups, and
// between configured groups and the provider groups of rules (nil for none),
// including switched-off groups so the page can say which one would apply.
// Matching follows domain suffix semantics: an entry covers its subdomains.
// Provider keywords and regular expressions are not compared. Memory grows
// with the configured entries only; provider data is read, not indexed.
func GroupOverlaps(c *model.Config, rules *ProviderRules) []GroupOverlap {
	exact := map[string][]int{} // domain -> indexes into refs
	under := map[string][]int{} // proper ancestor -> refs with an entry below it
	var refs []ownRef
	var domains [][]string
	for i, g := range c.Groups {
		if g.IsGeo() {
			continue
		}
		rank := i
		if g.Target != model.TargetBlock {
			rank += len(c.Groups)
		}
		on := g
		on.Disabled = false
		var list []string
		for raw := range on.ActiveEntries() {
			if e, err := model.ParseEntry(raw); err == nil && e.Kind == model.EntryDomain {
				list = append(list, e.Domain)
			}
		}
		ref := len(refs)
		refs = append(refs, ownRef{id: g.ID, rank: rank, off: g.Disabled})
		domains = append(domains, list)
		for _, d := range list {
			exact[d] = appendOnce(exact[d], ref)
			for parent := range ancestors(d) {
				under[parent] = appendOnce(under[parent], ref)
			}
		}
	}
	// matches returns the configured groups with an entry covering name,
	// equal to it, or, for a suffix, below it.
	matches := func(name string, suffix bool, visit func(int)) {
		for _, r := range exact[name] {
			visit(r)
		}
		if suffix {
			for _, r := range under[name] {
				visit(r)
			}
		}
		for parent := range ancestors(name) {
			for _, r := range exact[parent] {
				visit(r)
			}
		}
	}

	type pair struct {
		group    int
		other    string
		provider bool
	}
	found := map[pair]*GroupOverlap{}
	note := func(p pair, entry string, wins bool) {
		o := found[p]
		if o == nil {
			o = &GroupOverlap{Group: refs[p.group].id, Other: p.other, Provider: p.provider, Example: entry, Wins: wins}
			found[p] = o
		}
		o.Count++
	}
	for g, list := range domains {
		for _, d := range list {
			seen := map[int]bool{}
			matches(d, true, func(h int) {
				if h != g && !seen[h] {
					seen[h] = true
					note(pair{g, refs[h].id, false}, d, refs[g].beats(refs[h]))
				}
			})
		}
	}
	if rules != nil {
		for _, r := range rules.Rules {
			if r.Kind != providerSite || !r.HasData() {
				continue
			}
			key := r.GroupKey()
			counted := map[int]map[string]bool{}
			visit := func(name string, suffix bool) {
				matches(name, suffix, func(g int) {
					// Configured groups come before provider rules unless off.
					entry := ownEntryFor(domains[g], name)
					if counted[g] == nil {
						counted[g] = map[string]bool{}
					}
					if !counted[g][entry] {
						counted[g][entry] = true
						note(pair{g, key, true}, entry, !refs[g].off)
					}
				})
			}
			for _, s := range r.Suffix {
				visit(strings.ToLower(s), true)
			}
			for _, f := range r.Full {
				visit(strings.ToLower(f), false)
			}
		}
	}
	out := make([]GroupOverlap, 0, len(found))
	for _, o := range found {
		out = append(out, *o)
	}
	slices.SortFunc(out, func(a, b GroupOverlap) int {
		return cmp.Or(cmp.Compare(a.Group, b.Group), compareBool(a.Provider, b.Provider), cmp.Compare(a.Other, b.Other))
	})
	return out
}

// ownEntryFor returns the entry of list that shares names with name: name
// itself, an ancestor of it, or one below it.
func ownEntryFor(list []string, name string) string {
	for _, d := range list {
		if d == name || strings.HasSuffix(d, "."+name) || strings.HasSuffix(name, "."+d) {
			return d
		}
	}
	return name
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

func appendOnce(list []int, v int) []int {
	if len(list) > 0 && list[len(list)-1] == v {
		return list
	}
	return append(list, v)
}

// ancestors yields the proper DNS-label ancestors of name, nearest first.
func ancestors(name string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for {
			_, parent, ok := strings.Cut(name, ".")
			if !ok || parent == "" {
				return
			}
			if !yield(parent) {
				return
			}
			name = parent
		}
	}
}
