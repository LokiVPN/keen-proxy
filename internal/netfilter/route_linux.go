//go:build linux

package netfilter

import (
	"cmp"
	"errors"
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// RulePriority places our rule before main (32766) but after Keenetic system
// rules (priorities 0 and 1158 on Netcraze Titan SE).
const RulePriority = 10100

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
	rule := r.ruleFor(cmp.Or(rt.Family, unix.AF_INET))
	borrowRule, err := existingPolicyRule(ops, rule)
	if err != nil {
		return nil, fmt.Errorf("ip rule fwmark 0x%x: %w", r.Mark, err)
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
	return func() error {
		err := ops.RuleDel(rule)
		if err != nil && !errors.Is(err, unix.ESRCH) {
			return errors.Join(fmt.Errorf("remove ip rule fwmark 0x%x: %w", r.Mark, err), releaseRoute())
		}
		return releaseRoute()
	}, nil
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
		if (rt.Dst == nil || rt.Dst.String() == want.Dst.String()) &&
			rt.Type == want.Type && rt.LinkIndex == want.LinkIndex &&
			sameScopeAndMetric(&rt, want) && rt.Tos == want.Tos && len(rt.Gw) == 0 && len(rt.MultiPath) == 0 {
			return true, nil
		}
	}
	return false, nil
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
		for netlink.RuleDel(r.ruleFor(family)) == nil {
		}
		rt, err := r.routeFor(family)
		if err == nil {
			err = netlink.RouteDel(rt)
		}
		if err != nil && !errors.Is(err, unix.ESRCH) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
