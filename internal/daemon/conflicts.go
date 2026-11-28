package daemon

import (
	"path/filepath"
	"slices"
)

// conflictingServices are OpenWrt services that intercept traffic or change
// policy routing themselves and can claim the traffic KeenProxy routes.
var conflictingServices = []string{"homeproxy", "mwan3", "passwall", "passwall2", "pbr", "podkop"}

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
