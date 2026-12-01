package compile

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"

	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

func compileIPv6(t *testing.T, ipv6 bool) Output {
	t.Helper()
	return compileIPv6Mode(t, ipv6, false)
}

func compileIPv6Mode(t *testing.T, ipv6, tproxy6 bool) Output {
	t.Helper()
	cfg, err := model.Parse([]byte(testYAML))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Compile(Input{
		Config: cfg, RuleSetDir: "/var/keenproxy", IPv6: ipv6, IPv6TProxy: tproxy6,
		Neighbors: map[string]netip.Addr{"02:00:00:00:00:10": netip.MustParseAddr("192.168.7.104")},
		Neighbors6: map[string][]netip.Addr{
			"02:00:00:00:00:10": {netip.MustParseAddr("2001:db8:7::10"), netip.MustParseAddr("fd00:7::10")},
			"aa:bb:cc:dd:ee:01": {netip.MustParseAddr("2001:db8:7::88")},
		},
		Prefixes6: map[netip.Prefix][]netip.Prefix{
			netip.MustParsePrefix("192.168.7.0/24"): {netip.MustParsePrefix("2001:db8:7::/64"), netip.MustParsePrefix("fd00:7::/64")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestIPv6InterceptsClientsAndNetworks(t *testing.T) {
	out := compileIPv6(t, true)
	p := out.Plan
	if !p.IPv6 {
		t.Fatal("plan does not enable IPv6")
	}
	for _, want := range []string{"2001:db8:7::/64", "fd00:7::/64", "2001:db8:7::10/128", "fd00:7::10/128"} {
		if !slices.Contains(p.Sources, netip.MustParsePrefix(want)) {
			t.Errorf("sources %v lack %s", p.Sources, want)
		}
	}
	if !slices.Contains(p.Excluded, netip.MustParseAddr("2001:db8:7::88")) {
		t.Errorf("excluded %v lack the off client's IPv6 address", p.Excluded)
	}
	if !slices.Contains(p.Bypass, netip.MustParsePrefix("fe80::/10")) {
		t.Errorf("bypass %v lacks IPv6 link-local", p.Bypass)
	}
	// DNS to the router's link-local address comes from link-local sources.
	if !slices.Contains(p.Sources, netip.MustParsePrefix("fe80::/10")) {
		t.Errorf("sources %v lack the link-local range for DNS", p.Sources)
	}
	// Traffic to the LAN's own global prefix stays local.
	if !slices.Contains(p.Bypass, netip.MustParsePrefix("2001:db8:7::/64")) {
		t.Errorf("bypass %v lacks the delegated LAN prefix", p.Bypass)
	}
	if set := string(out.RuleSets["network6-0.json"]); !strings.Contains(set, "2001:db8:7::/64") || !strings.Contains(set, "fd00:7::/64") {
		t.Errorf("network set %s lacks the LAN prefixes", set)
	}
	if set := string(out.RuleSets["clients-full-fi.json"]); !strings.Contains(set, "2001:db8:7::10/128") || !strings.Contains(set, "192.168.7.104/32") {
		t.Errorf("phone class %s lacks both families", set)
	}
	if !out.Split.Contains(netip.MustParseAddr("2001:db8:7::99")) || out.Split.Contains(netip.MustParseAddr("2001:db8:7::10")) {
		t.Error("IPv6 split addresses do not follow the network and the full-tunnel phone")
	}
	var cfg struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(out.SingBox, &cfg); err != nil {
		t.Fatal(err)
	}
	for _, in := range cfg.Inbounds {
		if in["listen"] != "::" {
			t.Errorf("inbound %v does not listen on both families", in)
		}
	}
}

func TestIPv6PrefixesChangeOnlyRuleSets(t *testing.T) {
	cfg, err := model.Parse([]byte(testYAML))
	if err != nil {
		t.Fatal(err)
	}
	in := Input{Config: cfg, RuleSetDir: "/var/keenproxy", IPv6: true}
	before, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	in.Prefixes6 = map[netip.Prefix][]netip.Prefix{netip.MustParsePrefix("192.168.7.0/24"): {netip.MustParsePrefix("2001:db8:9::/64")}}
	after, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if string(before.SingBox) != string(after.SingBox) {
		t.Error("a new delegated prefix changed the engine configuration and would restart it")
	}
	if string(before.RuleSets["network6-0.json"]) == string(after.RuleSets["network6-0.json"]) {
		t.Error("the network set did not follow the new prefix")
	}
}

func TestIPv4OnlyKeepsIPv6Out(t *testing.T) {
	out := compileIPv6(t, false)
	if out.Plan.IPv6 || slices.ContainsFunc(out.Plan.Sources, func(p netip.Prefix) bool { return p.Addr().Is6() }) {
		t.Errorf("IPv4-only plan %+v carries IPv6", out.Plan)
	}
	if _, ok := out.RuleSets["network6-0.json"]; ok || strings.Contains(string(out.SingBox), "network6-") || strings.Contains(string(out.SingBox), `"::"`) {
		t.Error("IPv4-only engine configuration references IPv6 sets or listeners")
	}
	if string(out.SingBox) != string(compileTest(t).SingBox) {
		t.Error("IPv6 neighbors changed the IPv4-only engine configuration")
	}
}

// sing-box must accept the IPv6 rules: nested logical rules and network sets.
func TestSingBoxAcceptsIPv6Config(t *testing.T) {
	t.Run("nat", func(t *testing.T) { checkSingBoxAccepts(t, compileIPv6Mode(t, true, false)) })
	// Without the ip6tables nat table the TPROXY inbound also takes TCP.
	t.Run("tproxy", func(t *testing.T) {
		out := compileIPv6Mode(t, true, true)
		if !out.Plan.TProxy6 || !strings.Contains(string(out.SingBox), `"type": "tproxy"`) {
			t.Fatalf("TProxy6 %v:\n%s", out.Plan.TProxy6, out.SingBox)
		}
		checkSingBoxAccepts(t, out)
	})
}

func checkSingBoxAccepts(t *testing.T, out Output) {
	t.Helper()
	dir := t.TempDir()
	for name, raw := range out.RuleSets {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	config := []byte(strings.ReplaceAll(string(out.SingBox), "/var/keenproxy/", dir+"/"))
	ctx := engine.Context(context.Background())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, config)
	if err != nil {
		t.Fatalf("sing-box could not parse configuration: %v\n%s", err, out.SingBox)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("sing-box rejected configuration: %v\n%s", err, out.SingBox)
	}
	instance.Close()
}
