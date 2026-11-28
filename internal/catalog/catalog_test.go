package catalog

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The bundled catalog, its source attribution and license texts match the
// pinned checksums, so an edit is a deliberate catalog update.
func TestBundledCatalogMatchesPinnedChecksums(t *testing.T) {
	sums, err := os.Open("presets.sha256")
	if err != nil {
		t.Fatal(err)
	}
	defer sums.Close()
	lines := 0
	for scanner := bufio.NewScanner(sums); scanner.Scan(); lines++ {
		want, path, ok := strings.Cut(scanner.Text(), "  ")
		if !ok {
			t.Fatalf("malformed line %q", scanner.Text())
		}
		raw, err := os.ReadFile(filepath.Join("..", "..", path))
		if err != nil {
			t.Fatal(err)
		}
		if got := sha256.Sum256(raw); hex.EncodeToString(got[:]) != want {
			t.Errorf("%s does not match its pinned checksum", path)
		}
	}
	if lines == 0 {
		t.Fatal("no checksums")
	}
}

func TestCatalogLookup(t *testing.T) {
	if len(All()) < 60 || Version() == "" {
		t.Fatalf("catalog has %d presets, version %q", len(All()), Version())
	}
	seen := map[string]bool{}
	for _, p := range All() {
		if p.ID == "" || p.Name == "" || len(p.Domains)+len(p.Prefixes) == 0 || seen[p.ID] {
			t.Fatalf("invalid or duplicate preset %+v", p.ID)
		}
		seen[p.ID] = true
	}
	youtube, ok := Find("youtube")
	if !ok || youtube.Name != "YouTube" {
		t.Fatalf("youtube = %+v, %t", youtube.Name, ok)
	}
	entries := youtube.Entries()
	entries[0] = "changed.example"
	if again, _ := Find("youtube"); again.Domains[0] == "changed.example" {
		t.Fatal("Entries shares the catalog's storage")
	}
	if _, ok := Find("missing"); ok {
		t.Fatal("found a missing preset")
	}
}
