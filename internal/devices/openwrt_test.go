package devices

import (
	"context"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestOpenWrtLeasesNameDevices(t *testing.T) {
	leases := strings.NewReader("1764340000 02:00:00:00:00:10 192.168.1.50 phone 01:02:00:00:00:00:10\n" +
		"1764340000 02:00:00:00:00:11 192.168.1.51 * *\n" +
		"broken line\n")
	hints := []byte(`{"02:00:00:00:00:12":{"ipaddrs":["192.168.1.52"],"ip6addrs":["fd00::52"],"name":"nas"},
		"02:00:00:00:00:13":{"ipaddrs":["192.168.1.53"]},"bad":{"name":"x","ipaddrs":["192.168.1.54"]}}`)
	got := append(ParseDnsmasqLeases(leases), ParseHostHints(hints)...)
	want := []LeaseName{
		{MAC: "02:00:00:00:00:10", IP: netip.MustParseAddr("192.168.1.50"), Hostname: "phone"},
		{MAC: "02:00:00:00:00:12", IP: netip.MustParseAddr("192.168.1.52"), Hostname: "nas"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("leases %+v, want %+v", got, want)
	}
	neighbors := map[string]netip.Addr{
		"02:00:00:00:00:10": netip.MustParseAddr("192.168.1.50"),
		"02:00:00:00:00:12": netip.MustParseAddr("192.168.1.52"),
	}
	r := NameResolver{Leases: func(context.Context) []LeaseName { return got },
		Reverse: func(context.Context, netip.Addr) (string, error) { return "", nil }}
	names := r.Lookup(t.Context(), neighbors)
	if names["02:00:00:00:00:10"].Hostname != "phone" || names["02:00:00:00:00:12"].Hostname != "nas" {
		t.Fatalf("names %+v", names)
	}
}
