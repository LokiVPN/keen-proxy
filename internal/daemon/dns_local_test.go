package daemon

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestLocalNamesGoToTheSystemResolverOnEveryRoute(t *testing.T) {
	dhcp := filepath.Join(t.TempDir(), "dhcp")
	if err := os.WriteFile(dhcp, []byte("config dnsmasq\n\toption domain 'home'\n\toption local '/home/'\nconfig dhcp 'lan'\n\toption interface 'lan'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := New(Options{DHCPConfigPath: dhcp})
	for _, route := range []string{"", "connection"} {
		cfg := &model.Config{}
		cfg.Defaults()
		cfg.DNS.Route = route
		c := d.dnsConfig(cfg.DNS)
		if c.Local != "127.0.0.1:53" || !slices.Equal(c.LocalDomains, []string{"home"}) {
			t.Errorf("route %q: local %q domains %v, want 127.0.0.1:53 [home]", route, c.Local, c.LocalDomains)
		}
	}
}

func TestFrontendOnPort53IsNotItsOwnLocalResolver(t *testing.T) {
	d := New(Options{DHCPConfigPath: filepath.Join(t.TempDir(), "missing")})
	cfg := &model.Config{}
	cfg.Defaults()
	cfg.DNS.Listen = "0.0.0.0:53"
	if c := d.dnsConfig(cfg.DNS); c.Local != "" || c.LocalDomains != nil {
		t.Errorf("local %q domains %v, want no local resolver loop", c.Local, c.LocalDomains)
	}
}
