package netfilter

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// probePrefix renames owned chains for the probe. The renamed chains have no
// entry jumps, so they never see traffic.
const probePrefix = "KPPROBE6_"

// probeChains are the owned chains a plan can declare, in table order.
var probeChains = map[string][]string{
	"nat":    {ChainDNS, ChainTCP},
	"mangle": {ChainUDP},
	"filter": {ChainQUIC, ChainDNSGuard},
}

// Reasons ProbeIPv6 can fail; any other failure means ip6tables could not
// load the interception targets.
var (
	ErrNoIP6Tables  = errors.New("ip6tables and ip6tables-restore are not installed")
	ErrNoKernelIPv6 = errors.New("IPv6 is disabled in the kernel")
	ErrIPv6Targets  = errors.New("ip6tables cannot load interception targets")
)

// IPv6Probe is the result of ProbeIPv6.
type IPv6Probe struct {
	// TProxy tells that only the mangle TPROXY plan loaded (Plan.TProxy6).
	TProxy bool
	// NATErr is why the nat plan failed; nil when it loaded or was not tried.
	NATErr error
	// Err is nil when the IPv6 part of any plan can be installed; otherwise
	// it is why the mangle-only plan failed as well.
	Err error
}

// ProbeIPv6 checks that the kernel has IPv6 and that ip6tables can load every
// rule an IPv6 plan in this mode can hold: interception, the encrypted-DNS
// guard and the recovery drops, with all their matches and targets. It loads
// such a plan into renamed, unattached chains and deletes them. The nat plan
// comes first; when it fails (KeeneticOS has no ip6tables nat table) the
// mangle-only TPROXY plan is tried.
func (f *Firewall) ProbeIPv6(ctx context.Context, mode model.InterceptMode) IPv6Probe {
	if !f.IPv6() {
		return IPv6Probe{Err: ErrNoIP6Tables}
	}
	if !f.kernelIPv6() {
		return IPv6Probe{Err: ErrNoKernelIPv6}
	}
	natErr := f.probeIPv6Plan(ctx, mode, false)
	if natErr == nil {
		return IPv6Probe{}
	}
	if err := f.probeIPv6Plan(ctx, mode, true); err != nil {
		return IPv6Probe{NATErr: natErr, Err: fmt.Errorf("%w without nat: %w", ErrIPv6Targets, err)}
	}
	return IPv6Probe{TProxy: true, NATErr: natErr}
}

func (f *Firewall) probeIPv6Plan(ctx context.Context, mode model.InterceptMode, tproxy bool) error {
	sample := Plan{
		BlockEncryptedDNS: true, Mode: mode, LAN: "lo", IPv6: true, v6: true, TProxy6: tproxy,
		DNSListen: netip.MustParseAddrPort("[::]:5354"), TCPPort: 7901, UDPPort: 7902, FWMark: 0x2000,
		Sources:  []netip.Prefix{netip.MustParsePrefix("fd00::/64")},
		Excluded: []netip.Addr{netip.MustParseAddr("fd00::1")},
		Bypass:   DefaultBypass6(),
	}
	var rules strings.Builder
	sample.renderPrerouting(&rules)
	sample.renderFilter(&rules, true)
	probe := strings.ReplaceAll(rules.String(), "KEENPROXY_", probePrefix)
	fam := family{f.IP6Tables, f.Restore6, sample}
	err := f.restore(ctx, fam, probe)
	// Flush before deleting: the TCP chain jumps to the DNS chain.
	for _, op := range []string{"-F", "-X"} {
		for table, chains := range probeChains {
			if tproxy && table == "nat" {
				continue
			}
			for _, chain := range chains {
				_ = f.Run.Run(ctx, "", f.IP6Tables, "-w", "-t", table, op, probePrefix+strings.TrimPrefix(chain, "KEENPROXY_"))
			}
		}
	}
	return err
}
