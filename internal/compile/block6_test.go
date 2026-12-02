package compile

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func compileBlock6(t *testing.T, edit func(*model.Config), in Input) Output {
	t.Helper()
	cfg, err := model.Parse([]byte(testYAML))
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(cfg)
	}
	in.Config, in.RuleSetDir = cfg, "/var/keenproxy"
	in.Neighbors = map[string]netip.Addr{
		"02:00:00:00:00:10": netip.MustParseAddr("192.168.7.104"),
		"02:00:00:00:00:20": netip.MustParseAddr("192.168.7.20"), // inherits the network
		"02:00:00:00:00:30": netip.MustParseAddr("10.9.0.30"),    // outside every network
	}
	in.Prefixes6 = map[netip.Prefix][]netip.Prefix{netip.MustParsePrefix("192.168.7.0/24"): {netip.MustParsePrefix("2001:db8:7::/64")}}
	out, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestBlock6CoversVPNDevicesOnly(t *testing.T) {
	// Quiet inherits the network but has neither a static IP nor an ARP entry.
	quiet := func(c *model.Config) {
		c.Clients = append(c.Clients, model.Client{Name: "Quiet", MAC: "02:00:00:00:00:99"})
	}
	b := compileBlock6(t, quiet, Input{BlockIPv6: true}).Plan.Block6
	if b == nil {
		t.Fatal("no IPv6 block while IPv6 is not intercepted")
	}
	if !b.Network || b.LAN != "br0" {
		t.Errorf("the split network must block its LAN interface: %+v", b)
	}
	if want := []string{"02:00:00:00:00:10", "aa:bb:cc:dd:ee:02"}; !slices.Equal(b.MACs, want) {
		t.Errorf("MACs = %v, want the full-tunnel clients %v", b.MACs, want)
	}
	// The off client and the device outside every network keep IPv6; the
	// devices that inherit the VPN network do not, with or without an IPv4.
	if want := []string{"aa:bb:cc:dd:ee:01", "02:00:00:00:00:30"}; !slices.Equal(b.Exempt, want) {
		t.Errorf("Exempt = %v, want %v", b.Exempt, want)
	}
	for _, want := range []string{"fe80::/10", "ff00::/8", "fc00::/7", "2001:db8:7::/64"} {
		if !slices.Contains(b.Allowed, netip.MustParsePrefix(want)) {
			t.Errorf("Allowed %v lacks LAN destination %s", b.Allowed, want)
		}
	}
}

func TestBlock6WithoutVPNNetworkMatchesClientsOnly(t *testing.T) {
	b := compileBlock6(t, func(c *model.Config) { c.Networks[0].Mode = model.ModeOff }, Input{BlockIPv6: true}).Plan.Block6
	if b == nil || b.Network || len(b.Exempt) != 0 || !slices.Equal(b.MACs, []string{"02:00:00:00:00:10", "aa:bb:cc:dd:ee:02"}) {
		t.Errorf("block = %+v, want the full-tunnel clients by MAC only", b)
	}
}

func TestBlock6Absent(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*model.Config)
		in   Input
	}{
		"setting off":      {nil, Input{}},
		"IPv6 intercepted": {nil, Input{BlockIPv6: true, IPv6: true}},
		"paused":           {func(c *model.Config) { c.Paused = true }, Input{BlockIPv6: true}},
		"nothing uses VPN": {func(c *model.Config) { c.Networks[0].Mode = model.ModeOff; c.Clients = nil }, Input{BlockIPv6: true}},
	} {
		if b := compileBlock6(t, tc.edit, tc.in).Plan.Block6; b != nil {
			t.Errorf("%s: unexpected IPv6 block %+v", name, b)
		}
	}
}
