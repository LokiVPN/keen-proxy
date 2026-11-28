package devices

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestParseARP(t *testing.T) {
	const arp = `IP address       HW type     Flags       HW address            Mask     Device
192.168.7.104    0x1         0x2         02:00:00:00:00:10     *        br0
192.168.7.254    0x1         0x0         00:00:00:00:00:00     *        br0
10.1.30.5        0x1         0x2         aa:bb:cc:dd:ee:01     *        br1
`
	got := ParseARP(strings.NewReader(arp), "br0", nil)
	if len(got) != 1 || got["02:00:00:00:00:10"].String() != "192.168.7.104" {
		t.Errorf("ParseARP(br0) = %v", got)
	}
	if all := ParseARP(strings.NewReader(arp), "", nil); len(all) != 2 {
		t.Errorf("without interface filter want 2 entries, got %v", all)
	}
}

// A Windows client can keep an APIPA address next to its DHCP lease on one
// MAC. procfs order is arbitrary, so selection must not depend on it.
func TestParseARPPrefersRoutableAddressInPolicyNetwork(t *testing.T) {
	const arp = `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.33     0x1         0x2         04:00:00:00:00:01     *        br0
169.254.3.134    0x1         0x2         04:00:00:00:00:01     *        br0
192.168.1.40     0x1         0x2         04:00:00:00:00:02     *        br0
10.9.9.9         0x1         0x2         04:00:00:00:00:02     *        br0
169.254.7.7      0x1         0x2         04:00:00:00:00:03     *        br0
10.9.9.8         0x1         0x2         04:00:00:00:00:04     *        br0
10.9.9.7         0x1         0x2         04:00:00:00:00:04     *        br0
`
	got := ParseARP(strings.NewReader(arp), "br0", []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")})
	want := map[string]string{
		"04:00:00:00:00:01": "192.168.1.33", // link-local is never chosen
		"04:00:00:00:00:02": "192.168.1.40", // policy network beats order
		"04:00:00:00:00:04": "10.9.9.7",     // otherwise the lowest address
	}
	if len(got) != len(want) {
		t.Errorf("ParseARP = %v, want %v", got, want)
	}
	for mac, ip := range want {
		if got[mac].String() != ip {
			t.Errorf("ParseARP[%s] = %v, want %s", mac, got[mac], ip)
		}
	}
}

func TestReadARPPrefersConfiguredNetwork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "arp")
	const arp = `IP address       HW type     Flags       HW address            Mask     Device
10.9.9.9         0x1         0x2         04:00:00:00:00:02     *        br0
192.168.1.40     0x1         0x2         04:00:00:00:00:02     *        br0
`
	if err := os.WriteFile(path, []byte(arp), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &model.Config{LAN: model.LAN{Interface: "br0"}, Networks: []model.Network{{CIDR: "192.168.1.0/24"}}}
	got, err := ReadARP(path, cfg)
	if err != nil || got["04:00:00:00:00:02"].String() != "192.168.1.40" {
		t.Errorf("ReadARP = %v, %v; want the home address", got, err)
	}
}
