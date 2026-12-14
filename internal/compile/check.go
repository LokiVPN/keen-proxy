package compile

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// AddressCheck is the decision routing makes for one domain name or IP
// address from one source, with every step that matches it.
type AddressCheck struct {
	// Mode is the source's policy mode; off and full have no steps.
	Mode  model.Mode
	Steps []CheckStep
	// Target is where the traffic goes: "" direct, model.TargetBlock
	// rejected, otherwise a connection or managed subscription target.
	Target string
	// Missing counts enabled provider groups without data, which the check
	// cannot evaluate.
	Missing int
}

// CheckStep is one matching step in routing order.
type CheckStep struct {
	Group     string // configured group ID, or the provider group key
	Provider  bool
	Entry     string // the entry that matches
	Target    string // where this step sends the traffic, as AddressCheck.Target
	Decides   bool   // the first enabled step that matches
	Off       bool   // switched off; it would match
	Remaining bool   // the policy's step for unmatched traffic
}

// CheckAddress follows routing for host, a domain name or an IP address,
// from source, an address on the LAN, in the order Compile builds: block
// groups, other groups, provider rules the user overrode, provider defaults,
// country groups, then the policy's remaining route. A strict pin missing
// from the applied snapshots rejects at its group's step. lookup returns
// the country codes and category labels of an address and may be nil.
// The check evaluates names and addresses without DNS fallback.
func CheckAddress(in Input, source netip.Addr, host string, lookup func(netip.Addr) []string) AddressCheck {
	c := in.Config
	if c.Paused {
		c = pausedConfig(c)
	}
	rules := providerProfile(c, in.ProviderRules)
	pol, ok := sourcePolicy(Input{Config: c, Neighbors: in.Neighbors}, rules, source)
	if !ok || pol.mode == model.ModeOff {
		return AddressCheck{Mode: model.ModeOff}
	}
	if pol.mode == model.ModeFull {
		return AddressCheck{Mode: model.ModeFull, Target: directTarget(pol.target)}
	}
	q := newCheckQuery(host)
	out := AddressCheck{Mode: model.ModeSplit}
	add := func(step CheckStep) {
		if !step.Off && !hasDecision(out.Steps) {
			step.Decides = true
			out.Target = step.Target
		}
		out.Steps = append(out.Steps, step)
	}
	groupTarget := func(g model.Group) string {
		if g.Target == model.TargetVPN {
			return directTarget(cmpOr(pol.vpn, pol.target))
		}
		return directTarget(in.groupRouteTarget(g))
	}
	for _, block := range []bool{true, false} {
		for _, g := range c.Groups {
			if g.IsGeo() || (g.Target == model.TargetBlock) != block {
				continue
			}
			if entry := q.groupEntry(g); entry != "" {
				add(CheckStep{Group: g.ID, Entry: entry, Target: groupTarget(g), Off: g.Disabled})
			}
		}
	}
	if rules != nil {
		out.Missing = q.providerSteps(c, rules, pol, add)
	}
	if q.addr.IsValid() && lookup != nil {
		codes := lookup(q.addr)
		for _, block := range []bool{true, false} {
			for _, g := range c.Groups {
				if !g.IsGeo() || (g.Target == model.TargetBlock) != block {
					continue
				}
				if entry := geoMatch(g, codes); entry != "" {
					add(CheckStep{Group: g.ID, Entry: entry, Target: groupTarget(g), Off: g.Disabled})
				}
			}
		}
	}
	add(CheckStep{Remaining: true, Target: directTarget(pol.fallback)})
	return out
}

func hasDecision(steps []CheckStep) bool {
	return slices.ContainsFunc(steps, func(s CheckStep) bool { return s.Decides })
}

// directTarget maps the compiler's direct spellings to "".
func directTarget(target string) string {
	if target == model.TargetDirect {
		return ""
	}
	return target
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// sourcePolicy returns the policy of a LAN address: its device's, otherwise
// the first network holding it.
func sourcePolicy(in Input, rules *ProviderRules, source netip.Addr) (policy, bool) {
	clients, networks, _ := policies(in, rules)
	for _, p := range clients {
		if p.source.Addr() == source {
			return p, true
		}
	}
	for _, p := range networks {
		if p.source.Contains(source) {
			return p, true
		}
	}
	return policy{}, false
}

// checkQuery is a normalized name or address.
type checkQuery struct {
	name string
	addr netip.Addr
}

func newCheckQuery(host string) checkQuery {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if addr, err := netip.ParseAddr(host); err == nil {
		return checkQuery{addr: addr.Unmap()}
	}
	return checkQuery{name: host}
}

// groupEntry returns the group entry matching the query, ignoring the
// group's switch so a switched-off group can be reported.
func (q checkQuery) groupEntry(g model.Group) string {
	on := g
	on.Disabled = false
	for raw := range on.ActiveEntries() {
		e, err := model.ParseEntry(raw)
		if err != nil {
			continue
		}
		switch {
		case e.Kind == model.EntryDomain && q.name != "" && domainMatches(q.name, e.Domain):
			return e.String()
		case e.Kind != model.EntryDomain && q.addr.IsValid() && e.Prefix.Contains(q.addr):
			return e.String()
		}
	}
	return ""
}

func domainMatches(name, suffix string) bool {
	return name == suffix || strings.HasSuffix(name, "."+suffix)
}

// providerSteps adds the matching provider rules in routing order and
// returns how many enabled rules have no data.
func (q checkQuery) providerSteps(c *model.Config, rules *ProviderRules, pol policy, add func(CheckStep)) int {
	kind := providerSite
	if q.addr.IsValid() {
		kind = providerIP
	}
	enabled := enabledProviderRules(c, rules)
	disabled := c.ActiveProviderRules().DisabledRuleKeys()
	missing := 0
	for _, r := range rules.Rules {
		if !r.HasData() && !disabled[r.Key] {
			missing++
		}
	}
	target := func(action string) string {
		switch action {
		case providerProxy:
			return directTarget(pol.proxy)
		case providerBlock:
			return model.TargetBlock
		}
		return ""
	}
	for _, overridden := range []bool{true, false} {
		for _, action := range providerActions(rules.RouteOrder) {
			for _, r := range enabled {
				if r.Kind == kind && r.Action == action && r.Overridden == overridden {
					if entry := q.providerEntry(r); entry != "" {
						add(CheckStep{Group: r.GroupKey(), Provider: true, Entry: entry, Target: target(action)})
					}
				}
			}
		}
	}
	// Switched-off rules would match after the enabled ones.
	for _, r := range rules.Rules {
		if disabled[r.Key] && r.Kind == kind && r.HasData() {
			if entry := q.providerEntry(r); entry != "" {
				add(CheckStep{Group: r.GroupKey(), Provider: true, Entry: entry, Target: target(r.Action), Off: true})
			}
		}
	}
	return missing
}

func (q checkQuery) providerEntry(r ProviderRule) string {
	if q.addr.IsValid() {
		for _, cidr := range r.CIDR {
			if p, err := netip.ParsePrefix(cidr); err == nil && p.Contains(q.addr) {
				return cidr
			}
		}
		return ""
	}
	for _, s := range r.Suffix {
		if s != "" && domainMatches(q.name, strings.ToLower(s)) {
			return s
		}
	}
	for _, f := range r.Full {
		if strings.EqualFold(q.name, f) {
			return f
		}
	}
	for _, k := range r.Keyword {
		if k != "" && strings.Contains(q.name, strings.ToLower(k)) {
			return k
		}
	}
	for _, expr := range r.Regex {
		if re, err := regexp.Compile(expr); err == nil && re.MatchString(q.name) {
			return expr
		}
	}
	return ""
}

// geoMatch returns the code that makes a country or category group match
// an address with codes, or the group's codes joined for an except group
// that matches because the address has none of them.
func geoMatch(g model.Group, codes []string) string {
	on := g
	on.Disabled = false
	var selected []string
	for code := range on.ActiveCountries() {
		selected = append(selected, code)
	}
	for label := range on.ActiveCategories() {
		selected = append(selected, label)
	}
	for _, code := range selected {
		if slices.ContainsFunc(codes, func(have string) bool { return strings.EqualFold(have, code) }) {
			if g.Except {
				return ""
			}
			return code
		}
	}
	if g.Except && len(selected) != 0 {
		return "!" + strings.Join(selected, ",")
	}
	return ""
}
