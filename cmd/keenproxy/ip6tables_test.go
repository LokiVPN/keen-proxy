package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIPv6CommandsDefaultToSiblingsOfIPv4Commands(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ip6tables"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	ipv4 := filepath.Join(dir, "iptables")
	for _, tc := range []struct{ explicit, name, want string }{
		{"", "ip6tables", filepath.Join(dir, "ip6tables")}, // Entware /opt/sbin or OpenWrt /usr/sbin
		{"", "ip6tables-restore", ""},                      // missing on this router: IPv4 only
		{"off", "ip6tables", ""},
		{"/custom/ip6tables", "ip6tables", "/custom/ip6tables"},
	} {
		if got := siblingTool(tc.explicit, ipv4, tc.name); got != tc.want {
			t.Errorf("siblingTool(%q, %q) = %q, want %q", tc.explicit, tc.name, got, tc.want)
		}
	}
}
