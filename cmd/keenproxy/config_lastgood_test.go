package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const brokenSchema3 = `schema_version: 3
lan: {interface: br0}
groups:
  - name: Video
    target: finland
    entries: [video.example]
`

func TestStartupUsesTheLastWorkingConfigurationForABrokenFile(t *testing.T) {
	dir, path := writeConfigFile(t, brokenSchema3+"# credential-like note: vless://fixture-secret@example\n")
	log, logs := bufferLog()
	if _, _, err := startupOrLastGood(path, log); err == nil {
		t.Fatal("a broken file without a last working copy started")
	}
	good := "schema_version: 3\nlan: {interface: br7}\n"
	if err := os.WriteFile(filepath.Join(dir, "config.last-good.yaml"), []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, broken, err := startupOrLastGood(path, log)
	if err != nil || cfg.LAN.Interface != "br7" || broken == nil || broken.LastGood.IsZero() {
		t.Fatalf("fallback = %+v, %+v, %v", cfg, broken, err)
	}
	if len(broken.Problems) != 1 || broken.Problems[0].Line != 4 || !strings.Contains(broken.Problems[0].Text, `unknown target "finland"`) {
		t.Fatalf("problems = %+v", broken.Problems)
	}
	if strings.Contains(logs.String(), "fixture-secret") || strings.Contains(logs.String(), "finland") {
		t.Fatalf("the log quotes the file: %s", logs)
	}
	if after, _ := os.ReadFile(path); !strings.HasPrefix(string(after), brokenSchema3) {
		t.Fatal("startup changed the broken file")
	}
}
