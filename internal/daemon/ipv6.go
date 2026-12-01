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
	IPv6Off         = "off"         // intercept.ipv6: off, or auto outside native OpenWrt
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

// Reasons Status gives for IPv6Unavailable, and for IPv6Off by default.
const (
	IPv6DefaultOff = "default_off" // auto outside native OpenWrt
	IPv6NoTools    = "no_ip6tables"
	IPv6NoKernel   = "no_kernel_ipv6"
	IPv6NoTargets  = "no_targets"
)

// ipv6State reports whether cfg intercepts IPv6 and, when it cannot, why
// (one of the IPv6No* reasons; the log keeps the command error).
func (d *Daemon) ipv6State(cfg *model.Config) (state, reason string) {
	switch cfg.Intercept.IPv6 {
	case model.IPv6Off:
		return IPv6Off, ""
	case "", model.IPv6Auto:
		// IPv6 interception is tested on OpenWrt only; Keenetic opts in with "on".
		if !d.opt.OpenWrt {
			return IPv6Off, IPv6DefaultOff
		}
	}
	if err := d.opt.Firewall.IPv6Err(); err != nil {
		if !d.ipv6Failed {
			d.ipv6Failed = true
			d.log.Warn("IPv6 rules could not be installed; IPv4 interception continues", "err", err)
		}
		return IPv6Unavailable, IPv6NoTargets
	}
	err := d.probeIPv6(cfg.Intercept.Mode).err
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

// ipv6Probe is a cached ProbeIPv6 result.
type ipv6Probe struct {
	tproxy bool
	err    error
}

// ipv6TProxy reports that cfg intercepts IPv6 through TPROXY because the
// router has no ip6tables nat table.
func (d *Daemon) ipv6TProxy(cfg *model.Config) bool {
	state, _ := d.ipv6State(cfg)
	return state == IPv6On && d.probeIPv6(cfg.Intercept.Mode).tproxy
}

// probeIPv6 runs ProbeIPv6 once per interception mode for the daemon's life:
// kernel modules and ip6tables do not appear while the router runs.
func (d *Daemon) probeIPv6(mode model.InterceptMode) ipv6Probe {
	result, probed := d.ipv6Probe[mode]
	if !probed {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		result.tproxy, result.err = d.opt.Firewall.ProbeIPv6(ctx, mode)
		cancel()
		if d.ipv6Probe == nil {
			d.ipv6Probe = map[model.InterceptMode]ipv6Probe{}
		}
		d.ipv6Probe[mode] = result
		err := result.err
		// Routers without ip6tables are common; Status reports that state.
		// A router whose ip6tables cannot load the targets is worth a warning.
		if err != nil && !errors.Is(err, netfilter.ErrNoIP6Tables) {
			d.log.Warn("IPv6 interception unavailable; IPv4 interception continues", "err", err)
		}
		if result.tproxy {
			d.log.Info("ip6tables has no nat table; IPv6 TCP and DNS are intercepted with TPROXY")
		}
	}
	return result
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
	return addresses6{neighbors: neighbors, prefixes: d.lanPrefixes6(cfg)}
}

// lanPrefixes6 maps each configured network to the routable IPv6 prefixes of
// its router interface; empty when the LAN has no IPv6.
func (d *Daemon) lanPrefixes6(cfg *model.Config) map[netip.Prefix][]netip.Prefix {
	var networks []netip.Prefix
	for _, n := range cfg.Networks {
		if p, err := netip.ParsePrefix(n.CIDR); err == nil {
			networks = append(networks, p.Masked())
		}
	}
	return devices.LANPrefixes6(networks, d.opt.Interfaces())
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
