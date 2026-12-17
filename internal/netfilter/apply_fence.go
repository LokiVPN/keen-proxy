package netfilter

import (
	"context"
	"fmt"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

const (
	chainApplyInput   = "KEENPROXY_APPLY_IN"
	chainApplyForward = "KEENPROXY_APPLY_FWD"
)

func applyFenceJumps() []Jump {
	return []Jump{
		{"filter", "INPUT", chainApplyInput},
		{"filter", "FORWARD", chainApplyForward},
	}
}

// FenceApply keeps packets out of the old listeners and out of FORWARD while
// their rule sets, DNS listener and policy route are replaced. Router
// management uses INPUT without an interception mark or listener port.
func (f *Firewall) FenceApply(ctx context.Context, plans []Plan) error {
	kernelIPv6 := f.kernelIPv6()
	if !f.IPv6() || !kernelIPv6 {
		for _, p := range plans {
			if p.Block6 != nil {
				return fmt.Errorf("cannot reconcile a recorded IPv6 block without ip6tables and kernel IPv6")
			}
			if kernelIPv6 && p.IPv6 && len(p.only(true).Sources) != 0 {
				return fmt.Errorf("cannot fence active IPv6 interception without ip6tables")
			}
		}
	}
	for _, fam := range f.planFamilies(Plan{IPv6: true}, true) {
		var rules strings.Builder
		fmt.Fprintf(&rules, "*filter\n:%s - [0:0]\n:%s - [0:0]\n", chainApplyInput, chainApplyForward)
		hasSources := false
		for _, raw := range plans {
			if fam.plan.v6 && !raw.IPv6 {
				continue
			}
			p := raw.only(fam.plan.v6)
			for _, source := range p.Sources {
				hasSources = true
				scope := fmt.Sprintf("-i %s -s %s", p.LAN, source)
				fmt.Fprintf(&rules, "-A %s %s -j DROP\n", chainApplyForward, scope)
				for _, proto := range []string{"tcp", "udp"} {
					for _, port := range []uint16{53, p.DNSListen.Port()} {
						if port != 0 {
							fmt.Fprintf(&rules, "-A %s %s -p %s --dport %d -j DROP\n", chainApplyInput, scope, proto, port)
						}
					}
				}
				if p.TCPPort != 0 {
					fmt.Fprintf(&rules, "-A %s %s -p tcp --dport %d -j DROP\n", chainApplyInput, scope, p.TCPPort)
				}
				if p.Mode == model.InterceptTProxy || p.mangleOnly() {
					fmt.Fprintf(&rules, "-A %s %s -m mark --mark 0x%x/0x%x -j DROP\n", chainApplyInput, scope, p.FWMark, p.FWMark)
				}
			}
		}
		if !hasSources {
			continue
		}
		rules.WriteString("COMMIT\n")
		if err := f.restore(ctx, fam, rules.String()); err != nil {
			return err
		}
		jumps := applyFenceJumps()
		if err := f.installJumps(ctx, fam, jumps); err != nil {
			return err
		}
		if failure := f.checkJumps(ctx, fam, jumps); failure != nil {
			return fmt.Errorf("verify apply fence: %s", failure.Error)
		}
	}
	return nil
}

// UnfenceApply is called after the replacement path is verified. Removing a
// partially installed fence is repeatable and leaves the ordinary hooks alone.
func (f *Firewall) UnfenceApply(ctx context.Context, ipv6 bool) error {
	for _, fam := range f.planFamilies(Plan{IPv6: ipv6}, true) {
		if err := f.remove(ctx, fam, applyFenceJumps()); err != nil {
			return err
		}
	}
	return nil
}
