//go:build linux

package devices

import (
	"net/netip"

	"github.com/vishvananda/netlink"
)

// ReadNeighbors6 reads the usable IPv6 neighbors of iface (all interfaces when
// empty). Failed and incomplete entries have no confirmed MAC address.
func ReadNeighbors6(iface string) (map[string][]netip.Addr, error) {
	index := 0
	if iface != "" {
		link, err := netlink.LinkByName(iface)
		if err != nil {
			return nil, err
		}
		index = link.Attrs().Index
	}
	neighs, err := netlink.NeighList(index, netlink.FAMILY_V6)
	if err != nil {
		return nil, err
	}
	var entries []Neighbor6
	for _, n := range neighs {
		if n.State&(netlink.NUD_FAILED|netlink.NUD_INCOMPLETE|netlink.NUD_NOARP) != 0 || len(n.HardwareAddr) == 0 {
			continue
		}
		addr, ok := netip.AddrFromSlice(n.IP)
		if ok {
			entries = append(entries, Neighbor6{MAC: n.HardwareAddr.String(), Addr: addr})
		}
	}
	return GroupNeighbors6(entries), nil
}
