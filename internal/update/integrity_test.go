package update

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestIntegrityReportsInstalledFilesThatChanged(t *testing.T) {
	prefix := t.TempDir()
	write := func(rel, data string) string {
		path := filepath.Join(prefix, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(data))
		return hex.EncodeToString(sum[:])
	}
	binary := write("bin/keenproxy", "binary")
	service := write("etc/init.d/S99keenproxy", "#!/bin/sh\n")
	record := filepath.Join(prefix, "share/keenproxy/release")
	write("share/keenproxy/release", "current v0.16.1\nprevious v0.16.0\nvariant full\n"+
		"sha256:bin/keenproxy "+binary+"\nsha256:etc/init.d/S99keenproxy "+service+"\n"+
		"sha256:../outside "+binary+"\n")

	if got := checkIntegrity(record, prefix); !got.Checked || len(got.Mismatched) != 0 {
		t.Fatalf("intact installation = %+v", got)
	}
	write("etc/init.d/S99keenproxy", "+!/bin/sh\n")
	if err := os.Remove(filepath.Join(prefix, "bin/keenproxy")); err != nil {
		t.Fatal(err)
	}
	got := checkIntegrity(record, prefix)
	if !got.Checked || !slices.Equal(got.Mismatched, []string{"bin/keenproxy", "etc/init.d/S99keenproxy"}) {
		t.Fatalf("damaged installation = %+v", got)
	}
	// Records written by older installers have no hashes.
	write("share/keenproxy/release", "current v0.16.0\nprevious \nvariant full\n")
	if got := checkIntegrity(record, prefix); got.Checked {
		t.Fatalf("record without hashes = %+v", got)
	}
}

func TestReadInstallIgnoresHashLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "release")
	data := "current v0.16.1\nprevious v0.16.0\nvariant lite\n" +
		"sha256:usr/bin/keenproxy " + string(slices.Repeat([]byte("a"), 64)) + "\n" +
		"sha256:etc/init.d/keenproxy " + string(slices.Repeat([]byte("b"), 64)) + "\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := readInstall(mustOpen(t, path)); s.Current != "v0.16.1" || s.Previous != "v0.16.0" || s.Variant != "lite" {
		t.Fatalf("install state = %+v", s)
	}
}

func mustOpen(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}
