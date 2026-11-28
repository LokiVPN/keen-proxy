package compile

import (
	"encoding/json"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ordo-systems/keen-proxy/internal/geodata"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

// ProviderRule is one switchable rule of a provider's routing profile: one
// geosite:/geoip: category entry, or all literal entries of one list.
// Unavailable gives a fixed English reason. The lists retain raw entries
// so the compiler can count rejected entries and geo file reuse can use
// the same data again. Built rules are shared read-only values.
type ProviderRule struct {
	Key    string `json:"key"`    // <action>:<entry>, <action>:literals:<kind>, or a redacted key
	Action string `json:"action"` // proxy, direct or block
	Kind   string `json:"kind"`   // site (a Sites list) or ip (an Ip list)
	Source string `json:"source"` // displayable category entry, or "literals"
	Label  string `json:"label"`  // English display name
	// CategoryRef is the private original entry when Source needed redaction.
	CategoryRef string   `json:"category_ref,omitempty"`
	Unavailable string   `json:"unavailable,omitempty"`
	Suffix      []string `json:"suffix,omitempty"`
	Full        []string `json:"full,omitempty"`
	Keyword     []string `json:"keyword,omitempty"`
	Regex       []string `json:"regex,omitempty"`
	CIDR        []string `json:"cidr,omitempty"` // canonical masked prefixes
	// Overridden marks a rule whose action provider_rules.overrides chose;
	// it is set on the copies compile routes, never on built rules.
	Overridden bool `json:"-"`
}

// GroupKey identifies the provider group a rule belongs to without its
// action, so a user's choice for it survives the provider moving it to
// another list: the category entry, a redacted key for a protected category,
// or the rule key for the literals of one list.
func (r ProviderRule) GroupKey() string {
	switch {
	case r.Source == "literals":
		return r.Key
	case r.CategoryRef != "":
		return model.RedactedProviderRuleKey(r.CategoryRef)
	}
	return r.Source
}

// providerAction maps an override target to a provider action.
var providerAction = map[string]string{
	model.TargetVPN: providerProxy, model.TargetDirect: providerDirect, model.TargetBlock: providerBlock,
}

// Reference returns the original category entry for private geodata lookups.
func (r ProviderRule) Reference() string {
	if r.CategoryRef != "" {
		return r.CategoryRef
	}
	return r.Source
}

// ProtectCategory keeps a sanitized label and key while retaining the
// private reference for lookups. Repeated restoration keeps the same key.
func (r *ProviderRule) ProtectCategory(display string) {
	if display == "" || display == r.Source {
		return
	}
	ref := r.Reference()
	r.CategoryRef, r.Source = ref, display
	r.Key = model.RedactedProviderRuleKey(r.Action + ":" + ref)
	_, name, _ := strings.Cut(display, ":")
	r.Label = providerLabel(name)
}

// ProviderRules is a provider's Happ routing profile interpreted for routing.
type ProviderRules struct {
	Name        string         `json:"name,omitempty"`
	RouteOrder  string         `json:"route_order"`
	GlobalProxy bool           `json:"global_proxy"`
	Rules       []ProviderRule `json:"rules,omitempty"` // domain and IP rules in profile list order
	// Unsupported holds entries KeenProxy cannot apply, as written: at most
	// maxUnsupported entries of at most maxUnsupportedBytes each.
	Unsupported []string `json:"unsupported,omitempty"`
}

const (
	providerProxy  = "proxy"
	providerDirect = "direct"
	providerBlock  = "block"
	providerSite   = "site"
	providerIP     = "ip"

	maxUnsupported      = 50
	maxUnsupportedBytes = 128

	// maxCategoryEntry bounds category entries: their rule key is the action
	// and the entry, which provider_rules.disabled must hold, so a longer
	// entry would make a rule that could never be switched off.
	maxCategoryEntry = model.MaxProviderRuleKey - len(providerDirect+":")
)

// Fixed reasons of unavailable provider rules.
const (
	providerMissing         = "not in the provider's data"
	providerNoGeosite       = "provider sent no geosite file"
	providerNoGeoip         = "provider sent no geoip file"
	providerNotLoaded       = "provider data not loaded"
	providerNoCountry       = "not in the built-in country data"
	providerNoUsableEntries = "provider rule has no usable entries"
)

// HasData reports whether a rule holds evaluated entries. Rules whose
// entries were all rejected still hold the data for compile diagnostics
// and reuse of a downloaded geo file.
func (r ProviderRule) HasData() bool {
	return r.Unavailable == "" || r.Unavailable == providerNoUsableEntries
}

var providerLiteralLabels = map[string]string{
	providerSite: "Other sites from the subscription",
	providerIP:   "Other addresses from the subscription",
}

// providerLabels names common categories; any other category shows its name.
var providerLabels = map[string]string{
	"apple":            "Apple",
	"category-ads":     "Ads",
	"category-ads-all": "Ads (full list)",
	"category-ru":      "Russian sites",
	"discord":          "Discord",
	"epicgames":        "Epic Games",
	"escapefromtarkov": "Escape from Tarkov",
	"facebook":         "Facebook",
	"faceit":           "FACEIT",
	"github":           "GitHub",
	"google":           "Google",
	"google-play":      "Google Play",
	"instagram":        "Instagram",
	"microsoft":        "Microsoft",
	"netflix":          "Netflix",
	"openai":           "OpenAI",
	"pinterest":        "Pinterest",
	"riot":             "Riot Games",
	"spotify":          "Spotify",
	"steam":            "Steam",
	"telegram":         "Telegram",
	"torrent":          "Torrent sites",
	"twitch":           "Twitch",
	"twitch-ads":       "Twitch ads",
	"twitter":          "Twitter",
	"whitelist":        "Whitelisted services",
	"win-spy":          "Windows telemetry",
	"youtube":          "YouTube",
}

// BuildProviderRules interprets a provider's routing profile. sites and ips
// hold the extracted geosite and geoip data keyed by reference as written
// (ProviderRuleRefs); a nil map means that file's data was not loaded, and the
// caller may replace the generic reason of the affected rules with its own.
// countries resolves an uppercase ISO code to built-in prefixes; it is used
// only for two-letter geoip tags of a profile without a geoip file and may be
// nil. private entries are skipped: private addresses are always direct. The
// result depends only on the inputs and shares their slices.
func BuildProviderRules(p *subscription.RoutingProfile, sites map[string]geodata.Sites, ips map[string][]netip.Prefix, countries func(code string) ([]netip.Prefix, bool)) ProviderRules {
	if p == nil {
		return ProviderRules{}
	}
	b := providerBuilder{
		profile: p, sites: sites, ips: ips, countries: countries,
		out:   ProviderRules{Name: p.Name, RouteOrder: p.RouteOrder, GlobalProxy: p.GlobalProxy},
		index: map[string]int{}, unsupported: map[string]bool{},
	}
	for _, list := range providerLists(p) {
		for _, entry := range list.entries {
			b.add(list.action, list.kind, entry)
		}
	}
	b.out.MarkUnusableRules()
	return b.out
}

// MarkUnusableRules classifies rules that would produce no rule set. It runs
// on newly built or decoded rules before they are published to readers.
func (p *ProviderRules) MarkUnusableRules() {
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Unavailable == "" && !r.hasUsableEntries() {
			r.Unavailable = providerNoUsableEntries
		}
	}
}

// ProviderRuleRefs returns the geosite references and geoip tags that the
// profile's category entries use, as geodata extraction expects them.
func ProviderRuleRefs(p *subscription.RoutingProfile) (sites, ips map[string]bool) {
	sites, ips = map[string]bool{}, map[string]bool{}
	if p == nil {
		return sites, ips
	}
	for _, list := range providerLists(p) {
		refs := sites
		if list.kind == providerIP {
			refs = ips
		}
		for _, entry := range list.entries {
			if class, ref := parseProviderEntry(list.kind, entry); class == entryCategory {
				refs[ref] = true
			}
		}
	}
	return sites, ips
}

type providerList struct {
	action, kind string
	entries      []string
}

func providerLists(p *subscription.RoutingProfile) []providerList {
	return []providerList{
		{providerDirect, providerSite, p.DirectSites}, {providerDirect, providerIP, p.DirectIP},
		{providerProxy, providerSite, p.ProxySites}, {providerProxy, providerIP, p.ProxyIP},
		{providerBlock, providerSite, p.BlockSites}, {providerBlock, providerIP, p.BlockIP},
	}
}

type entryClass int

const (
	entryUnsupported entryClass = iota
	entryPrivate
	entryCategory // value is a geosite reference or a geoip tag
	entrySuffix
	entryFull
	entryKeyword
	entryRegex
	entryCIDR
)

// parseProviderEntry reads an entry with Xray's syntax for its list: Sites
// lists use the domain syntax, where plain text is a keyword, and Ip lists the
// ip syntax. value is the category reference or the literal to match.
func parseProviderEntry(kind, entry string) (entryClass, string) {
	if kind == providerIP {
		if tag, ok := strings.CutPrefix(entry, "geoip:"); ok {
			return providerCategory(entry, tag, tag)
		}
		if prefix, ok := literalPrefix(entry); ok {
			return entryCIDR, prefix
		}
		return entryUnsupported, ""
	}
	prefix, value, ok := strings.Cut(entry, ":")
	if !ok {
		return entryKeyword, entry
	}
	switch prefix {
	case "geosite":
		name, _, _ := strings.Cut(value, "@")
		return providerCategory(entry, name, value)
	case "domain":
		return providerLiteral(entrySuffix, strings.ToLower(value))
	case "full":
		return providerLiteral(entryFull, strings.ToLower(value))
	case "keyword":
		return providerLiteral(entryKeyword, value)
	case "regexp":
		if _, err := regexp.Compile(value); err != nil {
			return entryUnsupported, ""
		}
		return providerLiteral(entryRegex, value)
	case "ext", "ext-domain", "dotless", "geoip":
		return entryUnsupported, ""
	}
	return entryKeyword, entry // plain text containing a colon
}

// providerCategory classifies the category entry entry naming category
// name with reference ref.
func providerCategory(entry, name, ref string) (entryClass, string) {
	switch {
	case name == "" || strings.HasPrefix(name, "!") || len(entry) > maxCategoryEntry:
		return entryUnsupported, ""
	case strings.EqualFold(name, "private"):
		return entryPrivate, ""
	}
	return entryCategory, ref
}

func providerLiteral(class entryClass, value string) (entryClass, string) {
	if value == "" {
		return entryUnsupported, ""
	}
	return class, value
}

// literalPrefix returns an IP or CIDR literal as a canonical masked prefix.
func literalPrefix(value string) (string, bool) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix.Masked().String(), true
	}
	if addr, err := netip.ParseAddr(value); err == nil && addr.Zone() == "" {
		return netip.PrefixFrom(addr, addr.BitLen()).String(), true
	}
	return "", false
}

type providerBuilder struct {
	profile     *subscription.RoutingProfile
	sites       map[string]geodata.Sites
	ips         map[string][]netip.Prefix
	countries   func(string) ([]netip.Prefix, bool)
	out         ProviderRules
	index       map[string]int // rule key to its position in out.Rules
	unsupported map[string]bool
}

func (b *providerBuilder) add(action, kind, entry string) {
	class, value := parseProviderEntry(kind, entry)
	switch class {
	case entryPrivate:
		return
	case entryUnsupported:
		b.addUnsupported(entry)
		return
	case entryCategory:
		key := action + ":" + entry
		if _, merged := b.index[key]; !merged {
			b.index[key] = len(b.out.Rules)
			b.out.Rules = append(b.out.Rules, b.category(key, action, kind, entry, value))
		}
		return
	}
	key := action + ":literals:" + kind
	i, ok := b.index[key]
	if !ok {
		i = len(b.out.Rules)
		b.index[key] = i
		b.out.Rules = append(b.out.Rules, ProviderRule{Key: key, Action: action, Kind: kind, Source: "literals", Label: providerLiteralLabels[kind]})
	}
	r := &b.out.Rules[i]
	switch class {
	case entrySuffix:
		r.Suffix = append(r.Suffix, value)
	case entryFull:
		r.Full = append(r.Full, value)
	case entryKeyword:
		r.Keyword = append(r.Keyword, value)
	case entryRegex:
		r.Regex = append(r.Regex, value)
	case entryCIDR:
		r.CIDR = append(r.CIDR, value)
	}
}

func (b *providerBuilder) category(key, action, kind, entry, ref string) ProviderRule {
	r := ProviderRule{Key: key, Action: action, Kind: kind, Source: entry, Label: providerLabel(ref)}
	r.ProtectCategory(b.profile.CategoryDisplay[entry])
	if kind == providerSite {
		var data geodata.Sites
		data, r.Unavailable = b.domains(ref)
		r.Suffix, r.Full, r.Keyword, r.Regex = data.Suffix, data.Full, data.Keyword, data.Regex
		return r
	}
	var prefixes []netip.Prefix
	prefixes, r.Unavailable = b.prefixes(ref)
	if len(prefixes) > 0 {
		r.CIDR = make([]string, len(prefixes))
		for i, prefix := range prefixes {
			r.CIDR[i] = prefix.Masked().String()
		}
	}
	return r
}

// domains returns a geosite reference's data or the reason it has none. A
// category without domains is treated as absent: an empty rule matches nothing.
func (b *providerBuilder) domains(ref string) (geodata.Sites, string) {
	data, found := b.sites[ref]
	switch {
	case b.profile.GeositeURL == "":
		return geodata.Sites{}, providerNoGeosite
	case b.sites == nil:
		return geodata.Sites{}, providerNotLoaded
	case !found || len(data.Suffix)+len(data.Full)+len(data.Keyword)+len(data.Regex) == 0:
		return geodata.Sites{}, providerMissing
	}
	return data, ""
}

// prefixes resolves a geoip tag from the provider's file or, for a profile
// without one, a two-letter tag from the built-in country data.
func (b *providerBuilder) prefixes(tag string) ([]netip.Prefix, string) {
	if b.profile.GeoipURL == "" {
		if !countryCode(tag) {
			return nil, providerNoGeoip
		}
		var prefixes []netip.Prefix
		known := false
		if b.countries != nil {
			prefixes, known = b.countries(strings.ToUpper(tag))
		}
		if !known || len(prefixes) == 0 {
			return nil, providerNoCountry
		}
		return prefixes, ""
	}
	if b.ips == nil {
		return nil, providerNotLoaded
	}
	if prefixes := b.ips[tag]; len(prefixes) > 0 {
		return prefixes, ""
	}
	return nil, providerMissing
}

func countryCode(tag string) bool {
	if len(tag) != 2 {
		return false
	}
	for i := range len(tag) {
		if c := tag[i] | 0x20; c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}

func providerLabel(ref string) string {
	if label, ok := providerLabels[strings.ToLower(ref)]; ok {
		return label
	}
	return ref
}

// addUnsupported records an entry for display, bounded in count and size.
func (b *providerBuilder) addUnsupported(entry string) {
	if len(b.out.Unsupported) == maxUnsupported {
		return
	}
	if len(entry) > maxUnsupportedBytes {
		n := maxUnsupportedBytes
		for n > 0 && !utf8.RuneStart(entry[n]) {
			n--
		}
		entry = entry[:n]
	}
	if !b.unsupported[entry] {
		b.unsupported[entry] = true
		b.out.Unsupported = append(b.out.Unsupported, entry)
	}
}

// providerRuleTag names the local rule set of one provider rule. It depends
// only on the rule key, so new provider data rewrites the same file, which
// the running core watches, without a restart.
func providerRuleTag(key string) string { return "provider-" + shortHash([]byte(key)) }

// providerDNSTag names the DNS fallback set of one provider domain rule.
func providerDNSTag(key string) string { return "dns-" + shortHash([]byte(key)) }

// providerProfile returns the provider rules that apply to c: those of the
// configured source when the daemon supplied them, otherwise nil.
func providerProfile(c *model.Config, all map[string]ProviderRules) *ProviderRules {
	settings := c.ActiveProviderRules()
	if settings == nil {
		return nil
	}
	rules, ok := all[settings.Source]
	if !ok {
		return nil
	}
	return &rules
}

// enabledProviderRules returns rules with evaluated data in profile order.
// The compiler also checks entries of enabled rules with no usable data to
// report how many entries were rejected.
func enabledProviderRules(c *model.Config, p *ProviderRules) []ProviderRule {
	settings := c.ActiveProviderRules()
	if p == nil || settings == nil {
		return nil
	}
	var out []ProviderRule
	disabled := settings.DisabledRuleKeys()
	for _, r := range p.Rules {
		known := (r.Kind == providerSite || r.Kind == providerIP) &&
			(r.Action == providerProxy || r.Action == providerDirect || r.Action == providerBlock)
		if !known || !r.HasData() || disabled[r.Key] {
			continue
		}
		if action, ok := providerAction[settings.Overrides[r.GroupKey()]]; ok {
			r.Action, r.Overridden = action, true
		}
		out = append(out, r)
	}
	return out
}

// providerActions returns the rule actions in RouteOrder. The profile parser
// normalizes the order; anything else falls back to Happ's default.
func providerActions(order string) []string {
	actions := strings.Split(order, "-")
	if !slices.Equal(slices.Sorted(slices.Values(actions)), []string{providerBlock, providerDirect, providerProxy}) {
		return []string{providerBlock, providerDirect, providerProxy}
	}
	return actions
}

// providerRouting is the compiled form of the provider rules that apply: one
// rule-set file per rule, shared by every policy, and the steps each split
// policy takes between its own lists and its country groups.
type providerRouting struct {
	sets    []obj
	steps   []groupSet
	files   map[string][]byte
	dropped int
}

// compileProviderRules orders the enabled rules for split policies: domain
// rules in RouteOrder, DNS fallback for those with domain names, then
// address rules in RouteOrder. Rules whose action the user chose come before
// the provider's defaults of the same kind, so the choice wins where both
// list a name. Within an action rules keep profile order.
// Proxy rules go to each policy's own target, direct rules direct, and block
// rules are rejected inside the policy, so own lists still win over them.
func compileProviderRules(c *model.Config, p *ProviderRules, dir string) providerRouting {
	out := providerRouting{files: map[string][]byte{}}
	rules := enabledProviderRules(c, p)
	if len(rules) == 0 {
		return out
	}
	var dns, ips []groupSet
	for _, kind := range []string{providerSite, providerIP} {
		for _, overridden := range []bool{true, false} {
			for _, action := range providerActions(p.RouteOrder) {
				for _, r := range rules {
					if r.Kind != kind || r.Action != action || r.Overridden != overridden {
						continue
					}
					tag := providerRuleTag(r.Key)
					if out.files[tag+".json"] != nil {
						continue // a repeated key would declare its set twice, which sing-box rejects
					}
					raw, dropped := providerRuleSet(r)
					out.dropped += dropped
					if raw == nil {
						continue
					}
					out.files[tag+".json"] = raw
					out.sets = append(out.sets, localRuleSet(tag, dir))
					step := providerStep(action, tag)
					if kind == providerIP {
						ips = append(ips, step)
						continue
					}
					out.steps = append(out.steps, step)
					if providerDNSNames(r) {
						step.tags, step.dns = []string{providerDNSTag(r.Key)}, true
						out.sets = append(out.sets, localRuleSet(step.tags[0], dir))
						dns = append(dns, step)
					}
				}
			}
		}
	}
	out.steps = append(append(out.steps, dns...), ips...)
	return out
}

// providerStep is the split policy step of a rule with action that matches
// the rule set tag.
func providerStep(action, tag string) groupSet {
	switch action {
	case providerProxy:
		return groupSet{tags: []string{tag}, proxy: true}
	case providerBlock:
		return groupSet{tags: []string{tag}, target: model.TargetBlock}
	}
	return groupSet{tags: []string{tag}, target: model.TargetDirect}
}

// providerRuleSet encodes one rule as a local rule-set file. Geosite data
// reaches it unchecked, so entries that would break routing are dropped and
// counted: an empty value matches every name or fails the configuration, and
// sing-box rejects the whole configuration for one invalid regex. raw is nil
// when no entry remains.
func providerRuleSet(r ProviderRule) (raw []byte, dropped int) {
	rule := obj{}
	add := func(field string, entries []string, valid func(string) bool) {
		kept, n := usableEntries(entries, valid)
		dropped += n
		if len(kept) > 0 {
			rule[field] = kept
		}
	}
	if r.Kind == providerIP {
		add("ip_cidr", r.CIDR, nonEmpty) // canonical prefixes
	} else {
		add("domain", r.Full, nonEmpty)
		add("domain_suffix", r.Suffix, nonEmpty)
		add("domain_keyword", r.Keyword, nonEmpty)
		add("domain_regex", r.Regex, validRegex)
	}
	if len(rule) == 0 {
		return nil, dropped
	}
	raw, _ = json.Marshal(obj{"version": 3, "rules": []obj{rule}})
	return raw, dropped
}

// hasUsableEntries checks the same entry predicates as providerRuleSet
// without allocating rule sets or traversing more entries than necessary.
func (r ProviderRule) hasUsableEntries() bool {
	if r.Kind == providerIP {
		return slices.ContainsFunc(r.CIDR, nonEmpty)
	}
	return providerDNSNames(r) || slices.ContainsFunc(r.Keyword, nonEmpty) || slices.ContainsFunc(r.Regex, validRegex)
}

// usableEntries returns the entries valid accepts and how many it rejected.
// The entries belong to the daemon's state: they are copied only when one is
// dropped and never modified.
func usableEntries(entries []string, valid func(string) bool) ([]string, int) {
	for i, e := range entries {
		if valid(e) {
			continue
		}
		kept := slices.Clone(entries[:i])
		for _, e := range entries[i+1:] {
			if valid(e) {
				kept = append(kept, e)
			}
		}
		return kept, len(entries) - len(kept)
	}
	return entries, 0
}

func nonEmpty(s string) bool { return s != "" }

// validRegex accepts what sing-box compiles, with the same regexp package.
func validRegex(s string) bool {
	if s == "" {
		return false
	}
	_, err := regexp.Compile(s)
	return err == nil
}

// providerDNSNames reports whether a rule has domain names whose DNS answers
// can stand in for them: suffix or exact entries, not keywords or regexes.
func providerDNSNames(r ProviderRule) bool {
	return r.Kind == providerSite && (slices.ContainsFunc(r.Suffix, nonEmpty) || slices.ContainsFunc(r.Full, nonEmpty))
}

// localRuleSet declares a rule set read from dir/<tag>.json, which the daemon
// writes and sing-box watches.
func localRuleSet(tag, dir string) obj {
	return obj{"type": "local", "tag": tag, "format": "source", "path": filepath.Join(dir, tag+".json")}
}
