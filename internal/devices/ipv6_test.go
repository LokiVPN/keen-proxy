package devices

import (
	"net/netip"
	"reflect"
	"testing"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func TestLANPrefixes6FollowTheInterfaceOfEachNetwork(t *testing.T) {
	interfaces := []InterfaceAddrs{
		{pfx("192.168.1.1/24"), pfx("fd00:1::1/60"), pfx("2001:db8:1:10::1/64"), pfx("fe80::1/64")},
		{pfx("10.0.2.15/24"), pfx("2001:db8:ffff::15/64")}, // WAN
		{pfx("192.168.2.1/24")}, // guest without IPv6
	}
	got := LANPrefixes6([]netip.Prefix{pfx("192.168.1.0/24"), pfx("192.168.2.0/24"), pfx("192.168.9.0/24")}, interfaces)
	want := map[netip.Prefix][]netip.Prefix{pfx("192.168.1.0/24"): {pfx("2001:db8:1:10::/64"), pfx("fd00:1::/60")}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("prefixes %v, want %v", got, want)
	}
}

func TestGroupNeighbors6KeepsRoutableAndLinkLocalAddresses(t *testing.T) {
	got := GroupNeighbors6([]Neighbor6{
		{MAC: "02:00:00:00:00:10", Addr: netip.MustParseAddr("fd00:1::10")},
		{MAC: "02:00:00:00:00:10", Addr: netip.MustParseAddr("2001:db8:1:10::a")},
		{MAC: "02:00:00:00:00:10", Addr: netip.MustParseAddr("fe80::10")},
		{MAC: "02:00:00:00:00:10", Addr: netip.MustParseAddr("fd00:1::10")},
		{MAC: "02:00:00:00:00:10", Addr: netip.MustParseAddr("ff02::1")},
		{MAC: "bad", Addr: netip.MustParseAddr("fd00:1::11")},
	})
	want := map[string][]netip.Addr{"02:00:00:00:00:10": {
		netip.MustParseAddr("2001:db8:1:10::a"), netip.MustParseAddr("fd00:1::10"), netip.MustParseAddr("fe80::10")}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("neighbors %v, want %v", got, want)
	}
}
