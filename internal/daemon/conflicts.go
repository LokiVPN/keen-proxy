package daemon

import (
	"path/filepath"
	"slices"
)

// conflictingServices are OpenWrt services that intercept traffic, change
// policy routing or take over LAN DNS, and so can claim what KeenProxy routes.
// The bootstrap warns about the same list.
var conflictingServices = []string{
	"adguardhome", "homeproxy", "https-dns-proxy", "mihomo", "mwan3", "nikki", "openclash",
	"passwall", "passwall2", "pbr", "podkop", "sing-box", "v2raya", "xray",
}

// enabledConflicts lists the conflicting services that start at boot, found
// by their procd start links under rcDir (/etc/rc.d). Keenetic has none.
func enabledConflicts(rcDir string) []string {
	var out []string
	for _, name := range conflictingServices {
		if links, _ := filepath.Glob(filepath.Join(rcDir, "S[0-9][0-9]"+name)); len(links) > 0 {
			out = append(out, name)
		}
	}
	return slices.Clip(out)
}
