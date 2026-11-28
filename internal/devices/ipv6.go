package devices

import (
	"net"
	"net/netip"
	"slices"
)

// routable6 keeps global and unique-local unicast addresses: link-local
// addresses never reach the internet, so they need no interception.
func routable6(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.IsGlobalUnicast() && !a.IsLinkLocalUnicast()
}

// InterfaceAddrs lists one interface's addresses with their prefix lengths.
type InterfaceAddrs []netip.Prefix

// LANPrefixes6 maps each IPv4 network to the routable IPv6 prefixes of the
// interfaces that hold an address inside it, such as br-lan's ULA and
// delegated prefixes. Networks without such an interface are absent.
func LANPrefixes6(networks []netip.Prefix, interfaces []InterfaceAddrs) map[netip.Prefix][]netip.Prefix {
	out := map[netip.Prefix][]netip.Prefix{}
	for _, network := range networks {
		for _, addrs := range interfaces {
			if !slices.ContainsFunc(addrs, func(p netip.Prefix) bool { return p.Addr().Is4() && network.Contains(p.Addr()) }) {
				continue
			}
			for _, p := range addrs {
				if routable6(p.Addr()) && !slices.Contains(out[network], p.Masked()) {
					out[network] = append(out[network], p.Masked())
				}
			}
		}
		slices.SortFunc(out[network], func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	}
	return out
}

// SystemInterfaces reads every interface's addresses from the host.
func SystemInterfaces() []InterfaceAddrs {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []InterfaceAddrs
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var list InterfaceAddrs
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				ip, _ := netip.AddrFromSlice(ipnet.IP)
				ones, _ := ipnet.Mask.Size()
				list = append(list, netip.PrefixFrom(ip.Unmap(), ones))
			}
		}
		out = append(out, list)
	}
	return out
}

// Neighbor6 is one IPv6 neighbor table entry.
type Neighbor6 struct {
	MAC  string
	Addr netip.Addr
}

// GroupNeighbors6 maps canonical MAC addresses to their routable IPv6
// addresses in ascending order. A client can use several at once.
func GroupNeighbors6(entries []Neighbor6) map[string][]netip.Addr {
	out := map[string][]netip.Addr{}
	for _, e := range entries {
		mac, err := net.ParseMAC(e.MAC)
		if err != nil || !routable6(e.Addr) {
			continue
		}
		key := mac.String()
		if !slices.Contains(out[key], e.Addr) {
			out[key] = append(out[key], e.Addr)
		}
	}
	for _, addrs := range out {
		slices.SortFunc(addrs, netip.Addr.Compare)
	}
	return out
}
