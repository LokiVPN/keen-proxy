//go:build linux

package netfilter

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// RulePriority places our rule before main (32766) but after Keenetic system
// rules (priorities 0 and 1158 on Netcraze Titan SE).
const RulePriority = 10100

// ownedRouteProtocol identifies routes and rules created from persisted
// KeenProxy intent. A matching untagged object can be borrowed.
const ownedRouteProtocol = 215

// TProxyRoute installs a fwmark policy rule and a local default route via lo.
// These deliver marked TPROXY packets to the sing-box socket.
type TProxyRoute struct {
	Mark  uint32
	Table int
	IPv6  bool // also route marked IPv6 packets locally
	// IPv6Only leaves IPv4 alone: in redirect mode only IPv6 uses TPROXY
	// (Plan.TProxy6), and an IPv4 rule would deliver foreign marks locally.
	IPv6Only bool
}

// families lists the address families the route covers, IPv4 first.
func (r TProxyRoute) families() []int {
	if r.IPv6Only {
		return []int{unix.AF_INET6}
	}
	if r.IPv6 {
		return []int{unix.AF_INET, unix.AF_INET6}
	}
	return []int{unix.AF_INET}
}

func (r TProxyRoute) rule() *netlink.Rule { return r.ruleFor(unix.AF_INET) }

func (r TProxyRoute) route() (*netlink.Route, error) { return r.routeFor(unix.AF_INET) }

func (r TProxyRoute) ruleFor(family int) *netlink.Rule {
	rule := netlink.NewRule()
	rule.Family = family
	rule.Mark = r.Mark
	mask := r.Mark
	rule.Mask = &mask
	rule.Table = r.Table
	rule.Priority = RulePriority
	return rule
}

func (r TProxyRoute) routeFor(family int) (*netlink.Route, error) {
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return nil, fmt.Errorf("lo interface: %w", err)
	}
	_, def, _ := net.ParseCIDR("0.0.0.0/0")
	if family == unix.AF_INET6 {
		_, def, _ = net.ParseCIDR("::/0")
	}
	return &netlink.Route{
		LinkIndex: lo.Attrs().Index, Dst: def, Table: r.Table, Family: family,
		Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST,
	}, nil
}

// Apply installs the policy rules and local routes idempotently.
func (r TProxyRoute) Apply() error {
	for _, family := range r.families() {
		rt, err := r.routeFor(family)
		if err != nil {
			return err
		}
		if err := netlink.RouteReplace(rt); err != nil {
			return fmt.Errorf("local default route in table %d: %w", r.Table, err)
		}
		if err := netlink.RuleAdd(r.ruleFor(family)); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("ip rule fwmark 0x%x: %w", r.Mark, err)
		}
	}
	return nil
}

// Acquire creates the policy objects without replacing existing routes. Its
// release function removes only objects created by this acquisition.
func (r TProxyRoute) Acquire() (release func() error, err error) {
	var releases []func() error
	releaseAll := func() error {
		var errs []error
		for i := len(releases) - 1; i >= 0; i-- {
			errs = append(errs, releases[i]())
		}
		return errors.Join(errs...)
	}
	for _, family := range r.families() {
		rt, err := r.routeFor(family)
		if err == nil {
			var release func() error
			if release, err = r.acquire(&netlink.Handle{}, rt); err == nil {
				releases = append(releases, release)
				continue
			}
		}
		return nil, errors.Join(err, releaseAll())
	}
	return releaseAll, nil
}

type routeOps interface {
	RuleAdd(*netlink.Rule) error
	RuleDel(*netlink.Rule) error
	RuleListFiltered(int, *netlink.Rule, uint64) ([]netlink.Rule, error)
	RouteAdd(*netlink.Route) error
	RouteDel(*netlink.Route) error
	RouteListFiltered(int, *netlink.Route, uint64) ([]netlink.Route, error)
}

func (r TProxyRoute) acquire(ops routeOps, rt *netlink.Route) (func() error, error) {
	return r.acquirePolicy(ops, rt, false)
}

func (r TProxyRoute) acquirePolicy(ops routeOps, rt *netlink.Route, owned bool) (func() error, error) {
	rule := r.ruleFor(cmp.Or(rt.Family, unix.AF_INET))
	borrowRule, err := existingPolicyRule(ops, rule)
	if err != nil {
		return nil, fmt.Errorf("ip rule fwmark 0x%x: %w", r.Mark, err)
	}
	if owned {
		rt.Protocol, rule.Protocol = ownedRouteProtocol, ownedRouteProtocol
		if err := reservedPolicyTable(ops, rt, rule); err != nil {
			return nil, err
		}
	}
	routeErr := ops.RouteAdd(rt)
	if errors.Is(routeErr, unix.EEXIST) {
		found, err := matchingLocalDefault(ops, rt)
		if err != nil {
			return nil, fmt.Errorf("inspect local default route in table %d: %w", r.Table, err)
		}
		if !found {
			return nil, fmt.Errorf("local default route in table %d: %w", r.Table, routeErr)
		}
	} else if routeErr != nil {
		return nil, fmt.Errorf("local default route in table %d: %w", r.Table, routeErr)
	}
	releaseRoute := func() error {
		if routeErr == nil {
			if err := ops.RouteDel(rt); err != nil && !errors.Is(err, unix.ESRCH) {
				return fmt.Errorf("remove local default route in table %d: %w", r.Table, err)
			}
		}
		return nil
	}
	if borrowRule {
		return releaseRoute, nil
	}
	rule.Type = unix.RTN_UNICAST
	if err := ops.RuleAdd(rule); err != nil {
		return nil, errors.Join(fmt.Errorf("ip rule fwmark 0x%x: %w", r.Mark, err), releaseRoute())
	}
	if owned {
		rules, err := ownedRules(ops, rule)
		if err != nil || len(rules) == 0 {
			return nil, errors.Join(errors.New("kernel did not verify policy rule ownership"), err,
				ops.RuleDel(rule), releaseRoute())
		}
	}
	return func() error {
		err := ops.RuleDel(rule)
		if err != nil && !errors.Is(err, unix.ESRCH) {
			return errors.Join(fmt.Errorf("remove ip rule fwmark 0x%x: %w", r.Mark, err), releaseRoute())
		}
		return releaseRoute()
	}, nil
}

// A new local default must not take over a table already used for another
// path. A matching existing local default is borrowed, not replaced.
func reservedPolicyTable(ops routeOps, rt *netlink.Route, rule *netlink.Rule) error {
	routes, err := ops.RouteListFiltered(rule.Family, &netlink.Route{Table: rt.Table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return err
	}
	if len(routes) != 0 {
		for _, route := range routes {
			if isLocalDefault(&route, rt) {
				return nil
			}
		}
		return fmt.Errorf("policy table %d already has another route", rt.Table)
	}
	rules, err := ops.RuleListFiltered(rule.Family, rule, netlink.RT_FILTER_TABLE)
	if err != nil {
		return err
	}
	for _, existing := range rules {
		if existing.Mask == nil || *existing.Mask != *rule.Mask {
			return fmt.Errorf("policy table %d already has another rule mask", rt.Table)
		}
		existing.Mask, existing.Type = rule.Mask, rule.Type
		if existing != *rule {
			return fmt.Errorf("policy table %d already has another rule", rt.Table)
		}
	}
	return nil
}

// ApplyOwned borrows matching pre-existing objects and tags only newly
// acquired objects. Older kernels that cannot verify a new rule fail closed.
func (r TProxyRoute) ApplyOwned() error {
	for _, family := range r.families() {
		rt, err := r.routeFor(family)
		if err != nil {
			return err
		}
		if _, err := r.acquirePolicy(&netlink.Handle{}, rt, true); err != nil {
			return err
		}
	}
	return nil
}

func ownedRules(ops routeOps, want *netlink.Rule) ([]netlink.Rule, error) {
	rules, err := ops.RuleListFiltered(want.Family, want, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PRIORITY|netlink.RT_FILTER_MARK|netlink.RT_FILTER_MASK)
	if err != nil {
		return nil, err
	}
	expected := *want
	var owned []netlink.Rule
	for _, rule := range rules {
		if rule.Protocol != ownedRouteProtocol {
			continue
		}
		rule.Mask, rule.Type = expected.Mask, expected.Type
		if rule == expected {
			owned = append(owned, rule)
		}
	}
	if len(owned) != 0 && len(owned) != len(rules) {
		return nil, errors.New("owned policy rule has a conflicting foreign selector")
	}
	return owned, nil
}

// RemoveOwned reconciles persisted route intent with kernel protocol tags.
// Preserve borrowed objects and the per-family objects needed by keep.
func (r TProxyRoute) RemoveOwned(keep *TProxyRoute) error {
	var errs []error
	for _, family := range r.families() {
		rt, err := r.routeFor(family)
		if err == nil {
			err = r.releaseOwnedFamily(&netlink.Handle{}, rt, keep)
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (r TProxyRoute) releaseOwnedFamily(ops routeOps, rt *netlink.Route, keep *TProxyRoute) error {
	sharesKeptDefault := keep != nil && keep.Table == r.Table && slices.Contains(keep.families(), rt.Family)
	// An IPv4-only and a dual-stack receipt can own the same IPv4 rule.
	// Do not retire the rule just because the receipts cover different families.
	if sharesKeptDefault && keep.Mark == r.Mark {
		return nil
	}
	rule := r.ruleFor(rt.Family)
	rule.Protocol, rule.Type = ownedRouteProtocol, unix.RTN_UNICAST
	rules, err := ownedRules(ops, rule)
	if err != nil {
		return err
	}
	for range rules {
		if err := ops.RuleDel(rule); err != nil && !policyObjectAbsent(err) {
			return fmt.Errorf("remove owned policy rule: %w", err)
		}
	}
	if sharesKeptDefault {
		return nil
	}
	routes, err := ops.RouteListFiltered(rt.Family, &netlink.Route{Table: r.Table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return err
	}
	for _, route := range routes {
		if route.Protocol != ownedRouteProtocol || !isLocalDefault(&route, rt) {
			continue
		}
		dependents, err := ops.RuleListFiltered(rt.Family, &netlink.Rule{Table: r.Table}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return err
		}
		if len(dependents) != 0 {
			return fmt.Errorf("keep owned local route in table %d while another policy rule uses it", r.Table)
		}
		if err := ops.RouteDel(&route); err != nil && !policyObjectAbsent(err) {
			return fmt.Errorf("remove owned local default route: %w", err)
		}
	}
	return nil
}

func existingPolicyRule(ops routeOps, want *netlink.Rule) (bool, error) {
	rules, err := ops.RuleListFiltered(want.Family, want, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PRIORITY|netlink.RT_FILTER_MARK|netlink.RT_FILTER_MASK)
	if err != nil {
		return false, err
	}
	for _, rule := range rules {
		// Filters already matched the mask value. RuleList does not populate
		// Type; the lookup rule's table distinguishes it from terminal actions.
		rule.Mask, rule.Protocol = want.Mask, want.Protocol
		if rule == *want {
			return true, nil
		}
	}
	if len(rules) != 0 {
		// A delete on older kernels can match a rule with extra selectors.
		return false, errors.New("conflicting policy rule already exists")
	}
	return false, nil
}

// sameScopeAndMetric compares the attributes IPv6 does not report as
// given: it keeps no route scope and reports an unset metric as 1024.
func sameScopeAndMetric(got, want *netlink.Route) bool {
	if cmp.Or(want.Family, unix.AF_INET) == unix.AF_INET6 {
		return got.Priority == want.Priority || want.Priority == 0 && got.Priority == 1024
	}
	return got.Scope == want.Scope && got.Priority == want.Priority
}

func matchingLocalDefault(ops routeOps, want *netlink.Route) (bool, error) {
	routes, err := ops.RouteListFiltered(cmp.Or(want.Family, unix.AF_INET), &netlink.Route{Table: want.Table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return false, err
	}
	for _, rt := range routes {
		// A dumped default can omit RTA_DST entirely.
		if isLocalDefault(&rt, want) {
			return true, nil
		}
	}
	return false, nil
}

func isLocalDefault(got, want *netlink.Route) bool {
	return (got.Dst == nil || got.Dst.String() == want.Dst.String()) &&
		got.Type == want.Type && got.LinkIndex == want.LinkIndex &&
		sameScopeAndMetric(got, want) && got.Tos == want.Tos && len(got.Gw) == 0 && len(got.MultiPath) == 0
}

// Present reports whether every family's policy rule and local default route
// exist; firmware can remove them without touching iptables.
func (r TProxyRoute) Present() (bool, error) {
	ops := &netlink.Handle{}
	for _, family := range r.families() {
		rt, err := r.routeFor(family)
		if err != nil {
			return false, err
		}
		if ok, err := existingPolicyRule(ops, r.ruleFor(family)); err != nil || !ok {
			return false, err
		}
		if ok, err := matchingLocalDefault(ops, rt); err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

// Remove deletes every copy of the policy rules and removes the local routes.
func (r TProxyRoute) Remove() error {
	var errs []error
	for _, family := range r.families() {
		rule := r.ruleFor(family)
		err := netlink.RuleDel(rule)
		for err == nil {
			err = netlink.RuleDel(rule)
		}
		if !policyObjectAbsent(err) {
			errs = append(errs, fmt.Errorf("remove ip rule fwmark 0x%x: %w", r.Mark, err))
			continue
		}
		rt, err := r.routeFor(family)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := netlink.RouteDel(rt); err != nil && !policyObjectAbsent(err) {
			errs = append(errs, fmt.Errorf("remove local default route in table %d: %w", r.Table, err))
		}
	}
	return errors.Join(errs...)
}

func policyObjectAbsent(err error) bool {
	return errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT)
}
