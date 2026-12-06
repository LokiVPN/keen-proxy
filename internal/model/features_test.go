package model

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/catalog"
)

func TestSchemaAndDNSPolicy(t *testing.T) {
	for _, raw := range []string{"schema_version: 9", "{}\n---\n{}", "redacted: true"} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	c, err := Parse([]byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if c.SchemaVersion != SchemaVersion {
		t.Fatal(c.SchemaVersion)
	}
	c.DNS.Route = "connection"
	c.DNS.Connection = "missing"
	c.DNS.Failure = "strict"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "dns") {
		t.Fatal(err)
	}
	c.DNS.Route = "direct"
	c.DNS.Connection = ""
	c.DNS.Upstreams = []string{"https://dns.google/dns-query"}
	if err := c.Validate(); err == nil {
		t.Fatal("bootstrap missing accepted")
	}
	c.DNS.Bootstrap = map[string]string{"dns.google": "8.8.8.8"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

// Files written by older releases keep loading as versions 1 and 2; this
// release writes version 3 and rejects versions it does not know.
func TestSchemaVersionsOneToSixLoad(t *testing.T) {
	for raw, want := range map[string]int{"schema_version: 1": 1, "schema_version: 2": 2, "schema_version: 3": 3, "schema_version: 4": 4, "schema_version: 5": 5, "schema_version: 6": 6} {
		c, err := Parse([]byte(raw))
		if err != nil || c.SchemaVersion != want {
			t.Fatalf("Parse(%q) = %v, %v; want version %d", raw, c, err, want)
		}
	}
	for _, raw := range []string{"schema_version: 7", "schema_version: -1"} {
		if _, err := Parse([]byte(raw)); err == nil || !strings.Contains(err.Error(), "schema_version") {
			t.Fatalf("Parse(%q) error = %v", raw, err)
		}
	}
	for raw, want := range map[string]int{
		"schema_version: 1\n# operator note\n":   1,
		"schema_version: 2\nfilters: [legacy]\n": 2,
		"api: {listen: 127.0.0.1:8086}\n":        0,
		"\x00{{ not yaml":                        0,
		"- not\n- a mapping\n":                   0,
	} {
		if got := FileSchemaVersion([]byte(raw)); got != want {
			t.Errorf("FileSchemaVersion(%q) = %d, want %d", raw, got, want)
		}
	}
}

// Installer starter files hold only schema_version, lan and api. Any other key,
// a document that is not a mapping and unreadable YAML are worth keeping.
func TestFileIsPlaceholder(t *testing.T) {
	for raw, want := range map[string]bool{
		"":                    true,
		"schema_version: 1\n": true,
		"schema_version: 1\nlan:\n  interface: br-lan\n":                                            true,
		"schema_version: 1\napi:\n  token_file: /etc/keenproxy/token\nlan:\n  interface: br-lan\n":  true,
		"schema_version: 1\ndns:\n  listen: 0.0.0.0:5354\n":                                         false,
		"schema_version: 1\ngroups:\n  - {name: Video, target: direct, entries: [video.example]}\n": false,
		"schema_version: 1\nfilters: []\n":                                                          false,
		"connections: []\nsubscriptions: []\n":                                                      false,
		"connections: [{id: vpn}]\n":                                                                false,
		"subscriptions: [{id: provider}]\n":                                                         false,
		"- not\n- a mapping\n":                                                                      false,
		"\x00{{ not yaml":                                                                           false,
	} {
		if got := FileIsPlaceholder([]byte(raw)); got != want {
			t.Errorf("FileIsPlaceholder(%q) = %t, want %t", raw, got, want)
		}
	}
}

func TestDNSRejectsHiddenDirect(t *testing.T) {
	c := &Config{Connections: []Connection{{ID: "hidden", Type: ConnSingBox, Outbound: map[string]any{"type": "direct"}}}}
	c.Defaults()
	c.DNS.Route = "connection"
	c.DNS.Connection = "hidden"
	c.DNS.Failure = "strict"
	c.DNS.Upstreams = []string{"https://1.1.1.1/dns-query"}
	if err := c.Validate(); err == nil {
		t.Fatal("direct under arbitrary id accepted")
	}
	c.Connections[0].Outbound = map[string]any{"type": "selector", "outbounds": []string{"direct"}}
	if err := c.Validate(); err == nil {
		t.Fatal("selector with hidden direct accepted")
	}
}

func TestDNSBypassSourcesValidation(t *testing.T) {
	c, err := Parse([]byte("dns: {bypass_sources: [192.168.31.53, 169.254.7.12, 203.0.113.31]}"))
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		"", " 192.168.31.53 ", "192.168.031.53", "192.168.31.0/24", "192.168.31.53/32",
		"192.168.31.53:53", "resolver.example", "2001:db8::53", "::ffff:192.168.31.53",
		"0.0.0.0", "127.0.0.1", "224.0.0.53", "255.255.255.255",
	} {
		t.Run(invalid, func(t *testing.T) {
			c.DNS.BypassSources = []string{"192.168.31.53", invalid}
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "dns.bypass_sources[1]: expected a unicast IPv4 address") {
				t.Fatalf("Validate() = %v", err)
			}
		})
	}
}

// Schema 3 files already hold preset references. Loading one must not fold a
// user's own copy of a preset back into the preset; older files still fold.
func TestSchema3OwnPresetCopyStaysOwn(t *testing.T) {
	p := catalog.All()[0]
	entries := append(append([]string{}, p.Domains...), p.Prefixes...)
	for version, wantPreset := range map[int]string{2: p.ID, 3: ""} {
		raw := fmt.Sprintf("schema_version: %d\ngroups:\n  - {name: %q, target: direct, entries: [%s]}\n",
			version, p.Name, `"`+strings.Join(entries, `", "`)+`"`)
		c, err := Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if c.Groups[0].Preset != wantPreset {
			t.Errorf("schema %d: preset %q, want %q", version, c.Groups[0].Preset, wantPreset)
		}
	}
}
