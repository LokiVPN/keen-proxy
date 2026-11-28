// Package devices discovers LAN addresses and optional published hostnames.
package devices

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

const arpComplete = "0x2" // ATF_COM: completed ARP entry.

// ReadARP reads MAC-to-IPv4 mappings from a procfs ARP file on the configured
// LAN interface (every interface when it is empty), preferring addresses inside
// the configured policy networks.
func ReadARP(path string, cfg *model.Config) (map[string]netip.Addr, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var prefer []netip.Prefix
	for _, n := range cfg.Networks {
		if p, err := netip.ParsePrefix(n.CIDR); err == nil {
			prefer = append(prefer, p)
		}
	}
	return ParseARP(f, cfg.LAN.Interface, prefer), nil
}

// ParseARP extracts completed IPv4 neighbors, normalizing MAC addresses to
// lowercase. Policy matching uses one address per MAC, so link-local addresses
// are never chosen. When a MAC has several addresses, one inside a preferred
// prefix wins, then the lowest; procfs line order is not meaningful.
func ParseARP(r io.Reader, iface string, prefer []netip.Prefix) map[string]netip.Addr {
	out := map[string]netip.Addr{}
	sc := bufio.NewScanner(r)
	sc.Scan() // Header.
	for sc.Scan() {
		// IP address  HW type  Flags  HW address  Mask  Device
		f := strings.Fields(sc.Text())
		if len(f) < 6 || f[2] != arpComplete || (iface != "" && f[5] != iface) {
			continue
		}
		ip, err := netip.ParseAddr(f[0])
		if err != nil || ip.IsLinkLocalUnicast() {
			continue
		}
		mac, err := net.ParseMAC(f[3])
		if err != nil {
			continue
		}
		key := mac.String()
		if old, ok := out[key]; !ok || betterNeighbor(ip, old, prefer) {
			out[key] = ip
		}
	}
	return out
}

func betterNeighbor(ip, old netip.Addr, prefer []netip.Prefix) bool {
	if in, oldIn := inPrefixes(ip, prefer), inPrefixes(old, prefer); in != oldIn {
		return in
	}
	return ip.Less(old)
}

func inPrefixes(ip netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
