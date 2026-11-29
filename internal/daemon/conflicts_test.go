package daemon

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestEnabledConflictsFollowBootLinks(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"S99podkop", "S19mwan3", "S50dnsmasq", "K10pbr", "S90passwall2", "S99openclash", "S95sing-box"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := enabledConflicts(dir), []string{"mwan3", "openclash", "passwall2", "podkop", "sing-box"}; !slices.Equal(got, want) {
		t.Errorf("conflicts %v, want %v", got, want)
	}
	if got := enabledConflicts(filepath.Join(dir, "missing")); got != nil {
		t.Errorf("without rc.d: %v", got)
	}
}
