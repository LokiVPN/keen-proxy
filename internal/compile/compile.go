// Package compile deterministically converts configuration into sing-box JSON
// and a firewall plan without runtime side effects.
package compile

import (
	"cmp"
	"encoding/json"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

const (
	tagTCPIn  = "tcp-in"
	tagUDPIn  = "udp-in"
	tagDirect = "direct"
)

// Input combines validated configuration with runtime address information.
type Input struct {
	Config *model.Config
	// Neighbors maps MAC addresses to ARP/DHCP addresses for clients without static IPs.
	Neighbors map[string]netip.Addr
	// IPv6 also intercepts and routes IPv6. The daemon sets it when the
	// configuration allows IPv6 and the router can intercept it.
	IPv6 bool
	// IPv6TProxy intercepts IPv6 TCP and DNS with TPROXY because the router
	// has no ip6tables nat table; see netfilter.Plan.TProxy6.
	IPv6TProxy bool
	// BlockIPv6 rejects IPv6 beyond the LAN for VPN devices instead; the
	// daemon sets it when IPv6 is not intercepted and the setting allows it.
	BlockIPv6 bool
	// Neighbors6 maps MAC addresses to current global, unique-local and
	// link-local IPv6 neighbor addresses. A client may have several, such as
	// privacy addresses; the link-local one matters for its DNS.
	Neighbors6 map[string][]netip.Addr
	// Prefixes6 maps a masked network CIDR to the IPv6 prefixes of the router
	// interface that holds that IPv4 network.
	Prefixes6 map[netip.Prefix][]netip.Prefix
	// Local4 lists the router's own IPv4 addresses outside the default
	// bypass ranges, such as a public WAN address. Application interception
	// bypasses them so hairpin NAT and router services keep their native path.
	Local4 []netip.Addr
	// RuleSetDir holds local rule-set files referenced by the generated configuration.
	RuleSetDir string
	// Subscriptions provides already validated node snapshots, keyed by source ID.
	Subscriptions map[string][]subscription.Node
	// ProviderRules holds the provider rules of subscriptions, keyed by source
	// ID. Only the active rules source in Config applies. Compile only reads
	// them: they share storage with the daemon's state.
	ProviderRules map[string]ProviderRules
}

// Output contains the engine configuration and runtime artifacts to apply.
type Output struct {
	// SingBox depends on configuration, not current client addresses, so address
	// changes do not require an engine restart.
	SingBox []byte
	// RuleSets maps filenames to local rule-set contents. sing-box watches these
	// files for changes, including updates to client class addresses.
	RuleSets map[string][]byte
	// Countries lists ISO codes whose geoip-<code>.json files the daemon must
	// populate with country prefixes in RuleSetDir.
	Countries []string
	// Categories lists labels whose geocat-<label>.json files the daemon must
	// populate from category databases.
	Categories []string
	// ServerHosts maps connection IDs to server addresses or hostnames.
	ServerHosts map[string]string
	// Failover describes chains the daemon probes and switches through selectors.
	Failover []FailoverChain
	// TargetAliases maps configured targets to their compiled outbound tags.
	TargetAliases map[string]string
	// SubscriptionSelectors retain provider priority for the daemon's selection policy.
	SubscriptionSelectors []SubscriptionSelector
	// SubscriptionBalances lists targets whose eligibility is supplied by the daemon.
	SubscriptionBalances []SubscriptionBalance
	// SubscriptionOutbounds identifies the managed nodes that exist in the engine.
	SubscriptionOutbounds []string
	// DroppedProviderEntries counts provider rule entries left out because
	// sing-box would reject them or they would match every name: invalid
	// regexes and empty values.
	DroppedProviderEntries int
	Plan                   netfilter.Plan
	// Split tells which device addresses follow a split policy, the only
	// policies provider rules route; the daemon limits provider DNS blocks
	// to them.
	Split SplitAddresses
}

// Client classes depend only on configuration; address updates change file
// contents without changing the class set.
const (
	classOff     = "clients-off"
	classSplit   = "clients-split"
	classSplitTo = "clients-split-to-" // + default target
	classFull    = "clients-full-"     // + connection ID
)

// noSource keeps empty classes from matching every source.
const noSource = "255.255.255.255/32"

// linkLocal6 is the IPv6 link-local range every LAN device also uses.
var linkLocal6 = netip.MustParsePrefix("fe80::/10")

// policy assigns routing behavior to one client or network prefix.
type policy struct {
	source netip.Prefix
	mode   model.Mode
	target string
	// fallback is the outbound for split traffic matching no rule; empty means direct.
	fallback string
	// proxy is the outbound of provider proxy rules in split mode; empty means
	// direct. It stays empty while no provider rules apply, so it separates
	// policies only when provider rules use it.
	proxy string
	// vpn is the outbound of groups that target vpn: the policy's target
	// while such groups exist, otherwise empty, so it separates policies
	// only when a group uses it.
	vpn string
	// sources6 are the policy's IPv6 addresses or prefixes, empty without IPv6.
	sources6 []netip.Prefix
}

// withVPN records the policy's target for vpn groups when the configuration
// has any.
func withVPN(p policy, vpnGroups bool) policy {
	if vpnGroups && p.mode == model.ModeSplit {
		p.vpn = p.target
	}
	return p
}

// usesVPNGroups reports whether an enabled group targets vpn.
func usesVPNGroups(c *model.Config) bool {
	return slices.ContainsFunc(c.Groups, func(g model.Group) bool { return !g.Disabled && g.Target == model.TargetVPN })
}

// splitRoute resolves where a split policy with target and network default
// def sends provider proxy rules and unmatched traffic; "" means direct.
// profile follows the applied provider profile: direct when it says
// GlobalProxy false, otherwise and without provider rules the target, so a
// missing profile never sends tunnel traffic direct.
func splitRoute(def, target string, rules *ProviderRules) (fallback, proxy string) {
	if rules != nil {
		proxy = target
	}
	if def == model.DefaultProfile {
		def = target
		if rules != nil && !rules.GlobalProxy {
			def = ""
		}
	}
	if def == model.TargetDirect {
		def = ""
	}
	return def, proxy
}

// Compile builds runtime artifacts from a configuration that has passed Validate.
func Compile(in Input) (Output, error) {
	if in.Config.Paused {
		in.Config = pausedConfig(in.Config)
	}
	c := in.Config
	rules := providerProfile(c, in.ProviderRules)
	clients, networks, excluded := policies(in, rules)

	var sources []netip.Prefix
	for _, p := range append(append([]policy{}, clients...), networks...) {
		if p.mode == model.ModeSplit || p.mode == model.ModeFull {
			sources = append(append(sources, p.source), p.sources6...)
		}
	}
	conns, err := connections(c)
	if err != nil {
		return Output{}, err
	}
	bypass := netfilter.DefaultBypass()
	if in.IPv6 {
		bypass = append(bypass, netfilter.DefaultBypass6()...)
		// Delegated LAN prefixes are global addresses: traffic between LAN
		// devices or networks must not enter the tunnel.
		for _, network := range slices.SortedFunc(maps.Keys(in.Prefixes6), func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) }) {
			bypass = append(bypass, in.Prefixes6[network]...)
		}
	}
	for _, a := range conns.servers {
		bypass = append(bypass, netip.PrefixFrom(a, a.BitLen()))
	}
	for _, a := range in.Local4 {
		bypass = append(bypass, netip.PrefixFrom(a, 32))
	}
	var dnsBypass []netip.Addr
	if len(c.DNS.BypassSources) > 0 {
		dnsBypass = make([]netip.Addr, 0, len(c.DNS.BypassSources))
		seen := make(map[netip.Addr]struct{}, len(c.DNS.BypassSources))
		for _, source := range c.DNS.BypassSources {
			addr, _ := netip.ParseAddr(source) // validated by model
			if _, exists := seen[addr]; exists {
				continue
			}
			seen[addr] = struct{}{}
			dnsBypass = append(dnsBypass, addr)
		}
	}

	chains, tags := failover(c)
	managed, err := compileSubscriptions(in, tags)
	if err != nil {
		return Output{}, err
	}
	classes := clientClasses(c, rules)
	provider := compileProviderRules(c, rules, in.RuleSetDir)
	runtime, geo := singBox(in, networks, conns, chains, tags, managed, classes, provider)
	sb, err := json.MarshalIndent(runtime, "", "  ")
	if err != nil {
		return Output{}, err
	}
	sets, err := clientRuleSets(clients, classes)
	if err != nil {
		return Output{}, err
	}
	maps.Copy(sets, provider.files)
	if in.IPv6 {
		maps.Copy(sets, networkRuleSets(networks))
	}
	// The daemon fills the DNS fallback sets with observed answers.
	dns, _, _ := dnsSets(c, in.ProviderRules)
	maps.Copy(sets, (&DNSNames{sets: dns}).RuleSets(nil))
	return Output{
		SingBox:                sb,
		RuleSets:               sets,
		Countries:              geo.countries,
		Categories:             geo.categories,
		ServerHosts:            conns.hosts,
		Failover:               chains,
		TargetAliases:          tags,
		SubscriptionSelectors:  managed.selectors,
		SubscriptionBalances:   managed.balances,
		SubscriptionOutbounds:  managed.nodeTags,
		DroppedProviderEntries: provider.dropped,
		Split:                  splitAddresses(clients, networks),
		Plan: netfilter.Plan{
			BlockEncryptedDNS: c.DNS.BlockEncrypted,
			DNSBypassSources:  dnsBypass,
			Mode:              c.Intercept.Mode,
			LAN:               c.LAN.Interface,
			DNSListen:         netip.MustParseAddrPort(c.DNS.Listen),
			TCPPort:           c.Intercept.TCPPort,
			UDPPort:           c.Intercept.UDPPort,
			FWMark:            c.Intercept.FWMark,
			Sources:           sources,
			Excluded:          excluded,
			Bypass:            bypass,
			IPv6:              in.IPv6,
			TProxy6:           in.IPv6 && in.IPv6TProxy,
			Block6:            block6(in),
		},
	}, nil
}

// block6 resolves which devices lose IPv6 beyond the LAN: those whose own
// policy uses the VPN, by MAC, and, when a network uses the VPN, every
// device on the LAN interface except those whose policy does not. It
// returns nil when IPv6 is intercepted or nothing uses the VPN.
func block6(in Input) *netfilter.Block6 {
	if in.IPv6 || !in.BlockIPv6 {
		return nil
	}
	c := in.Config
	vpn := func(m model.Mode) bool { return m == model.ModeFull || m == model.ModeSplit }
	b := &netfilter.Block6{LAN: c.LAN.Interface, Network: slices.ContainsFunc(c.Networks, func(n model.Network) bool { return vpn(n.Mode) })}
	// network reports whether the first network holding a uses the VPN.
	network := func(a netip.Addr) bool {
		for _, n := range c.Networks {
			if p, err := netip.ParsePrefix(n.CIDR); err == nil && p.Masked().Contains(a) {
				return vpn(n.Mode)
			}
		}
		return false
	}
	seen := map[string]bool{}
	for _, cl := range c.Clients {
		hw, err := net.ParseMAC(cl.MAC)
		if err != nil {
			continue
		}
		mac := hw.String()
		seen[mac] = true
		ip, ok := clientIP(cl, in.Neighbors)
		switch {
		case vpn(cl.Mode):
			b.MACs = append(b.MACs, mac)
		// A client without a known IPv4 address falls under the LAN rule like
		// an unknown device: its MAC, not its IPv4, identifies its IPv6.
		case cl.Mode == model.ModeOff || ok && !network(ip):
			b.Exempt = append(b.Exempt, mac)
		}
	}
	for _, mac := range slices.Sorted(maps.Keys(in.Neighbors)) {
		if !seen[mac] && !network(in.Neighbors[mac]) {
			b.Exempt = append(b.Exempt, mac)
		}
	}
	if !b.Network {
		b.Exempt = nil
	}
	if len(b.MACs) == 0 && !b.Network {
		return nil
	}
	b.Allowed = netfilter.DefaultBypass6()
	for _, network := range slices.SortedFunc(maps.Keys(in.Prefixes6), func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) }) {
		b.Allowed = append(b.Allowed, in.Prefixes6[network]...)
	}
	return b
}

// pausedConfig returns a copy where every network and client is off, so no
// interception rules are produced while the daemon keeps running.
func pausedConfig(src *model.Config) *model.Config {
	c := *src
	c.Networks = append([]model.Network(nil), c.Networks...)
	for i := range c.Networks {
		c.Networks[i].Mode = model.ModeOff
	}
	c.Clients = append([]model.Client(nil), c.Clients...)
	for i := range c.Clients {
		c.Clients[i].Mode = model.ModeOff
	}
	return &c
}

// policies resolves client inheritance and network rules. Client rules take
// precedence over networks; excluded clients bypass interception even inside
// participating networks. rules are the applied provider rules, or nil.
func policies(in Input, rules *ProviderRules) (clients, networks []policy, excluded []netip.Addr) {
	c := in.Config
	type netPol struct {
		prefix netip.Prefix
		n      model.Network
	}
	var nets []netPol
	vpnGroups := usesVPNGroups(c)
	needsTarget := c.ActiveProviderRules() != nil || vpnGroups
	for _, n := range c.Networks {
		p, _ := netip.ParsePrefix(n.CIDR)
		nets = append(nets, netPol{p.Masked(), n})
		pol := policy{source: p.Masked(), mode: n.Mode, target: n.Target}
		if in.IPv6 {
			// A device may ask the router's link-local address for DNS;
			// fe80::/10 only matters for DNS, which never leaves the link.
			pol.sources6 = append([]netip.Prefix{linkLocal6}, in.Prefixes6[p.Masked()]...)
		}
		pol.fallback, pol.proxy = splitRoute(n.Default, n.Target, rules)
		networks = append(networks, withVPN(pol, vpnGroups))
	}
	for _, cl := range c.Clients {
		ip, ok := clientIP(cl, in.Neighbors)
		if !ok {
			continue // client has no current address
		}
		var network *model.Network
		for i := range nets {
			if nets[i].prefix.Contains(ip) {
				network = &nets[i].n
				break
			}
		}
		pol, ok := clientPolicy(cl, network, rules, needsTarget)
		if !ok {
			continue
		}
		pol = withVPN(pol, vpnGroups)
		pol.source = netip.PrefixFrom(ip, ip.BitLen())
		var ips6 []netip.Addr
		if in.IPv6 {
			ips6 = clientIPv6(cl, in.Neighbors6)
		}
		for _, a := range ips6 {
			pol.sources6 = append(pol.sources6, netip.PrefixFrom(a, a.BitLen()))
		}
		if pol.mode == model.ModeOff {
			if network != nil && network.Mode != model.ModeOff {
				excluded = append(append(excluded, ip), ips6...)
				clients = append(clients, pol)
			}
			continue
		}
		clients = append(clients, pol)
	}
	return clients, networks, excluded
}

// clientPolicy applies a client's own mode and target over the network that
// contains its address (nil for none); ok is false when the client inherits
// from no network. needsTarget tells that split routing needs a target, for
// provider proxy rules or vpn groups. The result has no source.
func clientPolicy(cl model.Client, network *model.Network, rules *ProviderRules, needsTarget bool) (policy, bool) {
	p := policy{mode: cl.Mode, target: cl.Target}
	var def string
	if network != nil {
		if p.mode == model.ModeInherit {
			p.mode = network.Mode
		}
		if p.target == "" {
			p.target = network.Target
		}
		def = network.Default
	} else if p.mode == model.ModeInherit {
		return policy{}, false
	}
	// An explicit VPN policy can outlive the network that supplied its
	// target. Reject traffic if that target is required and no longer exists.
	if p.target == "" && (p.mode == model.ModeFull || p.mode == model.ModeSplit && needsTarget) {
		return policy{mode: model.ModeFull, target: model.TargetBlock}, true
	}
	p.fallback, p.proxy = splitRoute(def, p.target, rules)
	return p, true
}

// SplitAddresses resolves whether a device address follows a split policy as
// the route rules do: the client entry holding the address decides first,
// otherwise the first network holding it. A paused router has none.
type SplitAddresses struct {
	clients  map[netip.Addr]bool
	networks []policy // in configuration order
}

// Contains reports whether the device at a follows a split policy.
func (s SplitAddresses) Contains(a netip.Addr) bool {
	a = a.Unmap()
	if split, ok := s.clients[a]; ok {
		return split
	}
	for _, n := range s.networks {
		if n.source.Contains(a) || slices.ContainsFunc(n.sources6, func(p netip.Prefix) bool { return p.Contains(a) }) {
			return n.mode == model.ModeSplit
		}
	}
	return false
}

// splitAddresses indexes the resolved policies. Clients that share an
// address count as split only when all are, because off and full-tunnel
// classes come before split ones in the route rules.
func splitAddresses(clients, networks []policy) SplitAddresses {
	s := SplitAddresses{clients: make(map[netip.Addr]bool, len(clients)), networks: networks}
	for _, p := range clients {
		for _, source := range append([]netip.Prefix{p.source}, p.sources6...) {
			a := source.Addr()
			split, seen := s.clients[a]
			s.clients[a] = p.mode == model.ModeSplit && (split || !seen)
		}
	}
	return s
}

// clientIPv6 returns the IPv6 neighbor addresses of a client's MAC address.
func clientIPv6(cl model.Client, neighbors map[string][]netip.Addr) []netip.Addr {
	mac, err := net.ParseMAC(cl.MAC)
	if err != nil {
		return nil
	}
	return neighbors[mac.String()]
}

// clientIP prefers a configured static address over a normalized MAC neighbor lookup.
func clientIP(cl model.Client, neighbors map[string]netip.Addr) (netip.Addr, bool) {
	if cl.IP != "" {
		a, err := netip.ParseAddr(cl.IP)
		return a, err == nil
	}
	mac, err := net.ParseMAC(cl.MAC)
	if err != nil {
		return netip.Addr{}, false
	}
	a, ok := neighbors[mac.String()]
	return a, ok
}

// obj is a JSON-shaped engine configuration node.
type obj = map[string]any

// FailoverChain describes a sing-box selector and its ordered fallback members.
type FailoverChain struct {
	ID    string   // connection referenced by groups and clients
	Tag   string   // selector tag
	Chain []string // enabled IDs in priority order; may end in direct, or contain only block
}

// FailoverTagPrefix plus a connection ID names its fallback selector.
const FailoverTagPrefix = "failover-"

// failover maps route targets to selectors while preserving connection IDs on
// actual outbounds so statistics and journals identify the selected connection.
func failover(c *model.Config) ([]FailoverChain, map[string]string) {
	var chains []FailoverChain
	tags := map[string]string{}
	for _, cn := range c.Connections {
		if cn.Fallback == "" && !cn.Disabled {
			continue
		}
		fc := FailoverChain{ID: cn.ID, Tag: FailoverTagPrefix + cn.ID, Chain: c.ActiveChain(cn.ID)}
		chains = append(chains, fc)
		tags[cn.ID] = fc.Tag
	}
	return chains, tags
}

// singBox orders global blocks, client policies, and network policies after sniffing.
func singBox(in Input, networks []policy, conns connOut, chains []FailoverChain, tags map[string]string, managed subscriptionRouting, classes []class, provider providerRouting) (obj, geoCodes) {
	c, ruleSetDir, ipv6 := in.Config, in.RuleSetDir, in.IPv6
	// A dual-stack wildcard accepts both families' REDIRECT and TPROXY targets.
	listen := "0.0.0.0"
	if ipv6 {
		listen = "::"
	}
	inbounds := []obj{{"type": "redirect", "tag": tagTCPIn, "listen": listen, "listen_port": c.Intercept.TCPPort}}
	sniffIn := []string{tagTCPIn}
	switch {
	case ipv6 && in.IPv6TProxy:
		// IPv6 TCP arrives here too when the router lacks the ip6tables nat table.
		inbounds = append(inbounds, obj{"type": "tproxy", "tag": tagUDPIn, "listen": listen, "listen_port": c.Intercept.UDPPort})
		sniffIn = append(sniffIn, tagUDPIn)
	case c.Intercept.Mode == model.InterceptTProxy:
		inbounds = append(inbounds, obj{"type": "tproxy", "tag": tagUDPIn, "listen": listen, "listen_port": c.Intercept.UDPPort, "network": "udp"})
		sniffIn = append(sniffIn, tagUDPIn)
	}

	ruleSets, blockSets, groupSets, geo := groupRuleSets(in, provider.steps)
	ruleSets = append(ruleSets, provider.sets...)
	rules := []obj{
		{"inbound": sniffIn, "action": "sniff"},
		{"ip_is_private": true, "outbound": tagDirect},
	}
	for _, b := range blockSets {
		r := b.match()
		r["action"] = "reject"
		rules = append(rules, r)
	}
	clientSets, clientRules := clientRouting(ruleSetDir, groupSets, tags, classes)
	ruleSets = append(clientSets, ruleSets...)
	rules = append(rules, clientRules...)
	rules = append(rules, sourceRules(networks, groupSets, tags, ipv6)...)
	if ipv6 {
		for _, name := range networkSetNames(networks) {
			ruleSets = append(ruleSets, localRuleSet(name, ruleSetDir))
		}
	}

	route := obj{"rules": rules, "final": tagDirect}
	if len(ruleSets) > 0 {
		route["rule_set"] = ruleSets
	}
	cfg := obj{
		"log":       obj{"level": "warn", "timestamp": true},
		"inbounds":  inbounds,
		"outbounds": runtimeOutbounds(c, conns.outbounds, chains, tags, managed),
		"route":     route,
	}
	if len(conns.endpoints) > 0 {
		cfg["endpoints"] = conns.endpoints
	}
	for _, endpoint := range conns.endpoints {
		if endpoint["type"] == "wireguard" {
			// A Linux receive loop reserves one 64 KiB slot per datagram.
			// Keep router memory bounded across rebuilds while retaining batched reads.
			cfg["lx"] = obj{"wg": obj{"buffers": obj{"read_datagram_count": 32}}}
			break
		}
	}
	return cfg, geo
}

// runtimeOutbounds also supplies the settings preflight, so validation uses
// precisely the same concrete tags, disabled relays and generated selectors.
func runtimeOutbounds(c *model.Config, profiles []obj, chains []FailoverChain, tags map[string]string, managed subscriptionRouting) []obj {
	outbounds := append([]obj{{"type": "direct", "tag": tagDirect}}, profiles...)
	outbounds = append(outbounds, managed.outbounds...)
	// Raw dependencies keep their configured tag without starting its disabled transport.
	for i := range c.Connections {
		cn := &c.Connections[i]
		if cn.Disabled {
			outbounds = append(outbounds, obj{
				"type": "selector", "tag": cn.ID, "outbounds": []string{tags[cn.ID]},
			})
		}
	}
	return append(outbounds, managedOutbounds(chains, managed)...)
}

// managedOutbounds emits selectors and per-connection policies after their concrete nodes.
func managedOutbounds(chains []FailoverChain, managed subscriptionRouting) []obj {
	var out []obj
	blockAdded := managed.block
	if blockAdded {
		out = append(out, obj{"type": "block", "tag": model.TargetBlock})
	}
	for _, fc := range chains {
		if fc.Chain[0] == model.TargetBlock && !blockAdded {
			out = append(out, obj{"type": "block", "tag": model.TargetBlock})
			blockAdded = true
		}
		out = append(out, obj{
			"type": "selector", "tag": fc.Tag, "outbounds": fc.Chain, "default": fc.Chain[0],
			"interrupt_exist_connections": true,
		})
	}
	for _, selector := range managed.selectors {
		out = append(out, managedSelector(selector))
	}
	for _, balance := range managed.balances {
		o := obj{"type": model.SubscriptionBalanceOutboundType, "tag": balance.Tag, "outbounds": balance.Candidates}
		if balance.Fallback != "" {
			o["fallback"] = balance.Fallback
		}
		out = append(out, o)
	}
	return out
}

// groupSet associates shared match sets with a target and optional country
// exclusion. In a split policy it is one step of the rule chain.
type groupSet struct {
	tags   []string // one set per country for country groups
	target string   // block rejects in a split policy
	// proxy sends matching traffic to the policy's proxy outbound instead of
	// target (provider proxy rules).
	proxy bool
	// vpn sends matches to the policy's vpn outbound (groups targeting vpn).
	vpn bool
	// invert matches addresses outside the union of country sets.
	invert bool
	dns    bool
}

// match combines group sets with OR and optionally inverts their entire union.
func (g groupSet) match() obj {
	m := obj{"rule_set": g.tags}
	if g.invert {
		m["invert"] = true
	}
	if g.dns {
		return obj{"type": "logical", "mode": "and", "rules": []obj{m, {"domain_regex": []string{".+"}, "invert": true}}}
	}
	return m
}

// send completes a split policy rule with where its traffic goes: reject for
// a block step, the policy's proxy outbound for a provider proxy step,
// otherwise the step's target.
func (g groupSet) send(rule obj, p policy, tags map[string]string) obj {
	switch {
	case g.target == model.TargetBlock:
		rule["action"] = "reject"
	case g.proxy:
		rule["outbound"] = outboundTag(p.proxy, tags)
	case g.vpn:
		rule["outbound"] = outboundTag(cmp.Or(p.vpn, p.target), tags)
	default:
		rule["outbound"] = outboundTag(g.target, tags)
	}
	return rule
}

// Rule-set tag prefixes of the local sets the daemon fills from IP databases.
const (
	CountryTagPrefix  = "geoip-"
	CategoryTagPrefix = "geocat-"
)

// geoCodes lists the country codes and category labels whose local rule-set
// files the daemon must populate.
type geoCodes struct{ countries, categories []string }

// groupRuleSets shares inline entry sets across sources and references local
// geoip-<code> and geocat-<label> sets for IP-database groups. Explicit domain
// and address groups precede those groups regardless of configuration order;
// the provider steps go between them, so own lists win over provider rules
// and country groups stay last. Only configured block targets are global.
func groupRuleSets(in Input, provider []groupSet) (sets []obj, block, routed []groupSet, geo geoCodes) {
	groups, dir := in.Config.Groups, in.RuleSetDir
	var countryBlock, countryRouted []groupSet
	seen := map[string]bool{}
	for i, g := range groups {
		if g.Disabled {
			continue
		}
		if g.IsGeo() {
			gs := groupSet{target: in.groupRouteTarget(g), invert: g.Except, vpn: g.Target == model.TargetVPN}
			add := func(prefix, code string, list *[]string) {
				tag := prefix + strings.ToLower(code)
				gs.tags = append(gs.tags, tag)
				if !seen[tag] {
					seen[tag] = true
					*list = append(*list, code)
					sets = append(sets, localRuleSet(tag, dir))
				}
			}
			for cc := range g.ActiveCountries() {
				add(CountryTagPrefix, cc, &geo.countries)
			}
			for cat := range g.ActiveCategories() {
				add(CategoryTagPrefix, cat, &geo.categories)
			}
			if len(gs.tags) == 0 {
				continue
			}
			if g.Target == model.TargetBlock {
				countryBlock = append(countryBlock, gs)
			} else {
				countryRouted = append(countryRouted, gs)
			}
			continue
		}
		var domains, cidrs []string
		for raw := range g.ActiveEntries() {
			e, err := model.ParseEntry(raw)
			if err != nil {
				continue
			}
			if e.Kind == model.EntryDomain {
				domains = append(domains, e.Domain)
			} else {
				cidrs = append(cidrs, e.Prefix.String())
			}
		}
		if len(domains) == 0 && len(cidrs) == 0 {
			continue
		}
		rule := obj{}
		if len(domains) > 0 {
			rule["domain_suffix"] = domains
		}
		if len(cidrs) > 0 {
			rule["ip_cidr"] = cidrs
		}
		tag := "group-" + strconv.Itoa(i)
		sets = append(sets, obj{"type": "inline", "tag": tag, "rules": []obj{rule}})
		gs := groupSet{tags: []string{tag}, target: in.groupRouteTarget(g), vpn: g.Target == model.TargetVPN}
		if g.Target == model.TargetBlock {
			block = append(block, gs)
		} else {
			routed = append(routed, gs)
		}
	}

	var dnsBlock, dnsRouted []groupSet
	declaredDNS := map[string]bool{}
	for _, g := range groups {
		if g.Disabled {
			continue
		}
		if g.IsGeo() {
			continue
		}
		tag := DomainTag(g)
		if !declaredDNS[tag] {
			sets = append(sets, localRuleSet(tag, dir))
			declaredDNS[tag] = true
		}
		gs := groupSet{tags: []string{tag}, target: in.groupRouteTarget(g), dns: true, vpn: g.Target == model.TargetVPN}
		if g.Target == model.TargetBlock {
			dnsBlock = append(dnsBlock, gs)
		} else {
			dnsRouted = append(dnsRouted, gs)
		}
	}
	sort.Strings(geo.countries)
	sort.Strings(geo.categories)
	routed = append(append(routed, dnsRouted...), provider...)
	return sets, append(append(block, countryBlock...), dnsBlock...), append(routed, countryRouted...), geo
}

// sourceRules preserves policy order while merging adjacent policies with
// identical routing behavior.
func sourceRules(pols []policy, groups []groupSet, tags map[string]string, ipv6 bool) []obj {
	outbound := func(target string) string { return outboundTag(target, tags) }
	var rules []obj
	for _, run := range policyRuns(pols) {
		i := run[0]
		var src []string
		for _, p := range pols[run[0]:run[1]] {
			src = append(src, p.source.String())
		}
		sort.Strings(src)
		// The IPv6 prefixes change at runtime, so they live in a rule-set
		// file next to the configured IPv4 networks.
		match := obj{"source_ip_cidr": src}
		if ipv6 {
			match = obj{"type": "logical", "mode": "or", "rules": []obj{match, {"rule_set": []string{networkSetName(i)}}}}
		}
		with := func(fields obj) obj {
			rule := maps.Clone(match)
			maps.Copy(rule, fields)
			return rule
		}
		switch pols[i].mode {
		case model.ModeOff:
			rules = append(rules, with(obj{"outbound": tagDirect}))
		case model.ModeFull:
			rules = append(rules, with(obj{"outbound": outbound(pols[i].target)}))
		case model.ModeSplit:
			for _, g := range groups {
				if ipv6 || g.invert || g.dns {
					// A top-level invert would also negate the source condition,
					// and a rule_set field would be ORed with the network set.
					rules = append(rules, g.send(obj{
						"type": "logical", "mode": "and",
						"rules": []obj{match, g.match()},
					}, pols[i], tags))
					continue
				}
				rules = append(rules, g.send(obj{"source_ip_cidr": src, "rule_set": g.tags}, pols[i], tags))
			}
			rules = append(rules, with(obj{"outbound": outbound(pols[i].fallback)}))
		}
	}
	return rules
}

// policyRuns returns [start, end) ranges of adjacent policies with identical
// routing behavior, which share one rule.
func policyRuns(pols []policy) [][2]int {
	var runs [][2]int
	for i := 0; i < len(pols); {
		j := i + 1
		for j < len(pols) && pols[j].mode == pols[i].mode && ((pols[i].mode == model.ModeSplit && pols[j].fallback == pols[i].fallback && pols[j].proxy == pols[i].proxy && pols[j].vpn == pols[i].vpn) || (pols[i].mode != model.ModeSplit && pols[j].target == pols[i].target)) {
			j++
		}
		runs = append(runs, [2]int{i, j})
		i = j
	}
	return runs
}

// networkSetName names the IPv6 prefix set of the network run starting at i.
func networkSetName(i int) string { return "network6-" + strconv.Itoa(i) }

func networkSetNames(networks []policy) []string {
	var names []string
	for _, run := range policyRuns(networks) {
		names = append(names, networkSetName(run[0]))
	}
	return names
}

// networkRuleSets fills each network run's IPv6 prefix set; an empty set
// gets a nonmatching placeholder, like an empty client class.
func networkRuleSets(networks []policy) map[string][]byte {
	out := map[string][]byte{}
	for _, run := range policyRuns(networks) {
		var src []string
		for _, p := range networks[run[0]:run[1]] {
			for _, prefix := range p.sources6 {
				src = append(src, prefix.String())
			}
		}
		if len(src) == 0 {
			src = []string{noSource}
		}
		sort.Strings(src)
		raw, _ := json.MarshalIndent(obj{"version": 3, "rules": []obj{{"source_ip_cidr": src}}}, "", "  ")
		out[networkSetName(run[0])+".json"] = raw
	}
	return out
}

// class is a stable address set of clients that route alike, with the
// routing they share (pol has no source).
type class struct {
	name string
	pol  policy
}

// clientClass maps a resolved client policy to its shared address set. A
// split class with a provider proxy outbound is named after a hash of its
// route: connection IDs are free text, so joining two of them into a name
// could make different routes share a class.
func clientClass(p policy) string {
	switch {
	case p.mode == model.ModeSplit && p.vpn != "":
		return classSplit + "-" + shortHash([]byte(p.proxy+"\x00"+p.fallback+"\x00"+p.vpn))
	case p.mode == model.ModeSplit && p.proxy != "":
		return classSplit + "-" + shortHash([]byte(p.proxy+"\x00"+p.fallback))
	case p.mode == model.ModeSplit && p.fallback != "":
		return classSplitTo + p.fallback
	case p.mode == model.ModeSplit:
		return classSplit
	case p.mode == model.ModeFull && p.target != "" && p.target != model.TargetDirect:
		return classFull + p.target
	default: // off and full-direct policies both bypass the tunnel
		return classOff
	}
}

// clientClasses lists stable classes even when no clients currently occupy
// them. Split classes cover every route a configured client can take in any
// network, or outside them, so address changes never change the set.
func clientClasses(c *model.Config, rules *ProviderRules) []class {
	classes := []class{{classOff, policy{mode: model.ModeOff}}}
	for _, cn := range c.Connections {
		classes = append(classes, class{classFull + cn.ID, policy{mode: model.ModeFull, target: cn.ID}})
	}
	for _, target := range subscriptionTargets(c) {
		classes = append(classes, class{classFull + target, policy{mode: model.ModeFull, target: target}})
	}
	classes = append(classes, class{classSplit, policy{mode: model.ModeSplit}})
	split := map[string]policy{}
	needsBlock := false
	add := func(p policy, ok bool) {
		if !ok || p.mode != model.ModeSplit {
			return
		}
		if name := clientClass(p); name != classSplit {
			split[name] = p
		}
	}
	vpnGroups := usesVPNGroups(c)
	needsTarget := c.ActiveProviderRules() != nil || vpnGroups
	for _, cl := range c.Clients {
		outside, ok := clientPolicy(cl, nil, rules, needsTarget)
		outside = withVPN(outside, vpnGroups)
		needsBlock = needsBlock || outside.target == model.TargetBlock
		add(outside, ok)
		for i := range c.Networks {
			p, ok := clientPolicy(cl, &c.Networks[i], rules, needsTarget)
			add(withVPN(p, vpnGroups), ok)
		}
	}
	if needsBlock {
		classes = append(classes, class{classFull + model.TargetBlock, policy{mode: model.ModeFull, target: model.TargetBlock}})
	}
	for _, name := range slices.Sorted(maps.Keys(split)) {
		classes = append(classes, class{name, split[name]})
	}
	return classes
}

// clientRouting orders client class rules before network rules: disabled
// clients, full-tunnel classes by connection, then split routing.
func clientRouting(dir string, groups []groupSet, tags map[string]string, classes []class) (sets, rules []obj) {
	for _, cl := range classes {
		sets = append(sets, localRuleSet(cl.name, dir))
		switch cl.pol.mode {
		case model.ModeOff:
			rules = append(rules, obj{"rule_set": []string{cl.name}, "outbound": tagDirect})
		case model.ModeFull:
			if cl.pol.target == model.TargetBlock {
				rules = append(rules, obj{"rule_set": []string{cl.name}, "action": "reject"})
			} else {
				rules = append(rules, obj{"rule_set": []string{cl.name}, "outbound": outboundTag(cl.pol.target, tags)})
			}
		case model.ModeSplit:
			for _, g := range groups {
				// Multiple rule_set values are ORed; use a logical rule for AND.
				rules = append(rules, g.send(obj{
					"type": "logical", "mode": "and",
					"rules": []obj{{"rule_set": []string{cl.name}}, g.match()},
				}, cl.pol, tags))
			}
			rules = append(rules, obj{"rule_set": []string{cl.name}, "outbound": outboundTag(cl.pol.fallback, tags)})
		}
	}
	return sets, rules
}

// clientRuleSets fills stable classes with current addresses and nonmatching empty placeholders.
func clientRuleSets(clients []policy, classes []class) (map[string][]byte, error) {
	byClass := map[string][]string{}
	for _, p := range clients {
		cl := clientClass(p)
		byClass[cl] = append(byClass[cl], p.source.String())
		for _, a := range p.sources6 {
			byClass[cl] = append(byClass[cl], a.String())
		}
	}
	out := map[string][]byte{}
	for _, cl := range classes {
		src := byClass[cl.name]
		if len(src) == 0 {
			src = []string{noSource}
		}
		sort.Strings(src)
		raw, err := json.MarshalIndent(obj{"version": 3, "rules": []obj{{"source_ip_cidr": src}}}, "", "  ")
		if err != nil {
			return nil, err
		}
		out[cl.name+".json"] = raw
	}
	return out, nil
}

// outboundTag resolves a target to direct, a fallback selector, or a connection.
func outboundTag(target string, tags map[string]string) string {
	if target == "" || target == model.TargetDirect {
		return tagDirect
	}
	if t, ok := tags[target]; ok {
		return t
	}
	return target
}

// CountryRuleSet builds geoip-<code>.json with a nonmatching placeholder when
// no prefixes are available; an empty condition would match all traffic.
func CountryRuleSet(prefixes []netip.Prefix) []byte {
	cidrs := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		cidrs = append(cidrs, p.String())
	}
	if len(cidrs) == 0 {
		cidrs = []string{noSource}
	}
	raw, _ := json.Marshal(obj{"version": 3, "rules": []obj{{"ip_cidr": cidrs}}})
	return raw
}
