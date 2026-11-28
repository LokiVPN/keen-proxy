package netfilter

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// chainProbe6 is a temporary chain without an entry jump; it never sees traffic.
const chainProbe6 = "KEENPROXY_PROBE6"

// Reasons ProbeIPv6 can fail; any other failure means ip6tables could not
// load the interception targets.
var (
	ErrNoIP6Tables  = errors.New("ip6tables and ip6tables-restore are not installed")
	ErrNoKernelIPv6 = errors.New("IPv6 is disabled in the kernel")
	ErrIPv6Targets  = errors.New("ip6tables cannot load interception targets")
)

// ProbeIPv6 checks that the kernel has IPv6 and that ip6tables can load the
// targets mode needs, by loading them into an unattached chain and deleting
// it. A nil result means the IPv6 rules of a plan can be installed.
func (f *Firewall) ProbeIPv6(ctx context.Context, mode model.InterceptMode) error {
	if !f.IPv6() {
		return ErrNoIP6Tables
	}
	if _, err := os.Stat(cmp.Or(f.KernelIPv6, "/proc/net/if_inet6")); err != nil {
		return ErrNoKernelIPv6
	}
	tables := []string{"nat"}
	var rules strings.Builder
	fmt.Fprintf(&rules, "*nat\n:%s - [0:0]\n-A %s -p tcp -j REDIRECT --to-ports 9\nCOMMIT\n", chainProbe6, chainProbe6)
	if mode == model.InterceptTProxy {
		tables = append(tables, "mangle")
		fmt.Fprintf(&rules, "*mangle\n:%s - [0:0]\n-A %s -p udp -j TPROXY --on-port 9 --on-ip ::1 --tproxy-mark 0x1/0x1\nCOMMIT\n", chainProbe6, chainProbe6)
	}
	fam := family{f.IP6Tables, f.Restore6, Plan{v6: true}}
	err := f.restore(ctx, fam, rules.String())
	for _, table := range tables {
		_ = f.Run.Run(ctx, "", f.IP6Tables, "-w", "-t", table, "-F", chainProbe6)
		_ = f.Run.Run(ctx, "", f.IP6Tables, "-w", "-t", table, "-X", chainProbe6)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrIPv6Targets, err)
	}
	return nil
}
