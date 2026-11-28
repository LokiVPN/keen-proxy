package daemon

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/devices"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

// IPv6 interception states reported by Status.
const (
	IPv6On          = "on"
	IPv6Off         = "off"         // intercept.ipv6: off
	IPv6Unavailable = "unavailable" // the router cannot intercept IPv6; IPv4 continues
)

// addresses6 are the runtime IPv6 inputs of compilation.
type addresses6 struct {
	neighbors map[string][]netip.Addr         // client MAC to routable IPv6 addresses
	prefixes  map[netip.Prefix][]netip.Prefix // network CIDR to LAN IPv6 prefixes
}

func (a addresses6) equal(b addresses6) bool {
	return reflect.DeepEqual(a.neighbors, b.neighbors) && reflect.DeepEqual(a.prefixes, b.prefixes)
}

// Reasons Status gives for IPv6Unavailable.
const (
	IPv6NoTools   = "no_ip6tables"
	IPv6NoKernel  = "no_kernel_ipv6"
	IPv6NoTargets = "no_targets"
)

// ipv6State reports whether cfg intercepts IPv6 and, when it cannot, why
// (one of the IPv6No* reasons; the log keeps the command error).
// The probe result is cached per interception mode for the daemon's life:
// kernel modules and ip6tables do not appear while the router runs.
func (d *Daemon) ipv6State(cfg *model.Config) (state, reason string) {
	if cfg.Intercept.IPv6 == model.IPv6Off {
		return IPv6Off, ""
	}
	mode := cfg.Intercept.Mode
	err, probed := d.ipv6Probe[mode]
	if !probed {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = d.opt.Firewall.ProbeIPv6(ctx, mode)
		cancel()
		if d.ipv6Probe == nil {
			d.ipv6Probe = map[model.InterceptMode]error{}
		}
		d.ipv6Probe[mode] = err
		// Routers without ip6tables are common; Status reports that state.
		// A router whose ip6tables cannot load the targets is worth a warning.
		if err != nil && !errors.Is(err, netfilter.ErrNoIP6Tables) {
			d.log.Warn("IPv6 interception unavailable; IPv4 interception continues", "err", err)
		}
	}
	switch {
	case errors.Is(err, netfilter.ErrNoIP6Tables):
		return IPv6Unavailable, IPv6NoTools
	case errors.Is(err, netfilter.ErrNoKernelIPv6):
		return IPv6Unavailable, IPv6NoKernel
	case err != nil:
		return IPv6Unavailable, IPv6NoTargets
	}
	return IPv6On, ""
}

// readAddresses6 snapshots IPv6 neighbors and LAN prefixes when cfg
// intercepts IPv6, and nothing otherwise.
func (d *Daemon) readAddresses6(cfg *model.Config) addresses6 {
	if state, _ := d.ipv6State(cfg); state != IPv6On {
		return addresses6{}
	}
	neighbors, err := d.opt.Neighbors6(cfg.LAN.Interface)
	if err != nil {
		d.log.Warn("IPv6 neighbors unavailable, clients are matched by their networks", "err", err)
	}
	var networks []netip.Prefix
	for _, n := range cfg.Networks {
		if p, err := netip.ParsePrefix(n.CIDR); err == nil {
			networks = append(networks, p.Masked())
		}
	}
	return addresses6{neighbors: neighbors, prefixes: devices.LANPrefixes6(networks, d.opt.Interfaces())}
}

// neighbors6Change summarizes clients whose IPv6 addresses appeared or left.
func neighbors6Change(previous, next map[string][]netip.Addr) []string {
	var changed []string
	for _, mac := range slices.Sorted(maps.Keys(next)) {
		if !slices.Equal(previous[mac], next[mac]) {
			changed = append(changed, mac)
		}
	}
	return changed
}
