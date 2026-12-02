package daemon

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/devices"
	"github.com/ordo-systems/keen-proxy/internal/journal"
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

// equal treats nil and empty maps alike: an IPv6-less LAN yields either.
func (a addresses6) equal(b addresses6) bool {
	return maps.EqualFunc(a.neighbors, b.neighbors, slices.Equal) && maps.EqualFunc(a.prefixes, b.prefixes, slices.Equal)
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
	probe := d.probeIPv6(cfg.Intercept.Mode)
	err := probe.Err
	if err == nil && probe.TProxy && !dualStackDNS(cfg) {
		return IPv6Unavailable, IPv6NoTargets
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

// ipv6TProxy reports that cfg intercepts IPv6 through TPROXY because the
// router has no ip6tables nat table.
func (d *Daemon) ipv6TProxy(cfg *model.Config) bool {
	state, _ := d.ipv6State(cfg)
	return state == IPv6On && d.probeIPv6(cfg.Intercept.Mode).TProxy
}

// probeIPv6 runs ProbeIPv6 once per interception mode for the daemon's life:
// kernel modules and ip6tables do not appear while the router runs.
func (d *Daemon) probeIPv6(mode model.InterceptMode) netfilter.IPv6Probe {
	result, probed := d.ipv6Probe[mode]
	if !probed {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		result = d.opt.Firewall.ProbeIPv6(ctx, mode)
		cancel()
		if d.ipv6Probe == nil {
			d.ipv6Probe = map[model.InterceptMode]netfilter.IPv6Probe{}
		}
		d.ipv6Probe[mode] = result
		// Routers without ip6tables are common; Status reports that state.
		// A router whose ip6tables cannot load the targets is worth a warning.
		if err := result.Err; err != nil && !errors.Is(err, netfilter.ErrNoIP6Tables) {
			d.log.Warn("IPv6 interception unavailable; IPv4 interception continues", "err", err, "nat_err", result.NATErr)
		}
		if result.TProxy {
			d.log.Info("ip6tables has no nat table; IPv6 TCP and DNS are intercepted with TPROXY", "nat_err", result.NATErr)
		}
	}
	return result
}

// dualStackDNS reports a DNS frontend on a wildcard address, which Go opens
// as one IPv6 socket that also takes IPv4. TPROXY hands IPv6 DNS to
// [::1]:<port>, so a frontend bound to one IPv4 address cannot receive it.
func dualStackDNS(cfg *model.Config) bool {
	listen, err := netip.ParseAddrPort(cfg.DNS.Listen)
	return err == nil && listen.Addr().IsUnspecified()
}

// blockIPv6 reports that cfg blocks IPv6 for VPN devices: IPv6 is not
// intercepted, the router has IPv6 and intercept.ipv6_block is not off.
func (d *Daemon) blockIPv6(cfg *model.Config) bool {
	state, reason := d.ipv6State(cfg)
	return state != IPv6On && reason != IPv6NoKernel && cfg.Intercept.IPv6Block != model.IPv6Off
}

// IPv6 block states in IPv6Status.Block.
const (
	BlockOn       = "on"       // VPN devices fall back to IPv4
	BlockDrop     = "drop"     // as on, with DROP because REJECT is missing
	BlockFailed   = "failed"   // the rules could not be installed
	BlockDegraded = "degraded" // an entry jump disappeared; the watchdog restores it
	BlockOff      = "off"      // intercept.ipv6_block: off lets VPN devices bypass
)

// block6StatusLocked fills the IPv6 block fields of st for the active plan.
func (d *Daemon) block6StatusLocked(cfg *model.Config, st *journal.IPv6Status) {
	if st.State == IPv6On {
		return
	}
	if _, reason := d.ipv6State(cfg); reason == IPv6NoKernel {
		return
	}
	if cfg.Intercept.IPv6Block == model.IPv6Off {
		st.Block = BlockOff
		return
	}
	if d.plan.Block6 == nil || !d.planOn {
		return
	}
	on, drop, err := d.opt.Firewall.Block6Status()
	switch {
	case errors.Is(err, netfilter.ErrNoKernelIPv6):
	case err != nil:
		st.Block, st.BlockFailure = BlockFailed, netfilter.FailureClass(err)
	case drop:
		st.Block, st.BlockFailure = BlockDrop, netfilter.FailNoReject
	case on:
		st.Block = BlockOn
	}
}

// IPv6Degraded is the state of installed IPv6 interception whose entry
// jump disappeared; the watchdog restores it.
const IPv6Degraded = "degraded"

// ipv6StatusLocked explains IPv6 interception for cfg with fixed labels.
func (d *Daemon) ipv6StatusLocked(cfg *model.Config) journal.IPv6Status {
	st := journal.IPv6Status{Setting: cmp.Or(cfg.Intercept.IPv6, model.IPv6Auto), Effective: IPv6On}
	st.State, _ = d.ipv6State(cfg)
	if st.State == IPv6Off {
		st.Effective = IPv6Off
		d.block6StatusLocked(cfg, &st)
		return st
	}
	if err := d.opt.Firewall.IPv6Err(); err != nil {
		st.Failure = netfilter.FailureClass(err)
	}
	if probe, ok := d.ipv6Probe[cfg.Intercept.Mode]; ok {
		st.NATFailure = netfilter.FailureClass(probe.NATErr)
		if st.Failure == "" {
			st.Failure = netfilter.FailureClass(probe.Err)
		}
		if st.Failure == "" && probe.TProxy && !dualStackDNS(cfg) {
			st.Failure = netfilter.FailDNSListen
		}
		if st.State == IPv6On {
			st.Path = "nat"
			if probe.TProxy {
				st.Path = "tproxy"
			}
		}
	}
	d.block6StatusLocked(cfg, &st)
	return st
}

// noteIPv6Locked journals each change of the IPv6 interception status.
func (d *Daemon) noteIPv6Locked(st journal.IPv6Status) {
	if d.ipv6Noted != nil && *d.ipv6Noted == st {
		return
	}
	d.ipv6Noted = &st
	result := map[string]string{IPv6On: "ok", IPv6Off: "info"}[st.State]
	details := "state=" + st.State
	for _, kv := range [][2]string{{"path", st.Path}, {"failure", st.Failure}, {"nat_failure", st.NATFailure},
		{"block", st.Block}, {"block_failure", st.BlockFailure}} {
		if kv[1] != "" {
			details += " " + kv[0] + "=" + kv[1]
		}
	}
	d.auditEntry(journal.Entry{Actor: "system", Action: IPv6AuditAction, Target: "ipv6",
		Result: cmp.Or(result, "warn"), Details: details, IPv6: &st})
}

// IPv6AuditAction journals IPv6 interception status changes.
const IPv6AuditAction = "IPv6 interception changed"

// readAddresses6 snapshots IPv6 neighbors and LAN prefixes when cfg
// intercepts IPv6, only the LAN prefixes when it blocks IPv6 instead, and
// nothing otherwise.
func (d *Daemon) readAddresses6(cfg *model.Config) addresses6 {
	if d.blockIPv6(cfg) {
		return addresses6{prefixes: d.lanPrefixes6(cfg)}
	}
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
