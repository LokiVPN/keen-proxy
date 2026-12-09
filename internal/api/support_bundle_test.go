package api

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/daemon"
	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

const bundlePath = "/diagnostics/bundle.zip"

// Mount the archive behind the same authorization policy as the page wiring.
func supportBundleHandler(s *Server) http.Handler {
	pages := http.NewServeMux()
	pages.HandleFunc("GET "+bundlePath, s.ServeSupportBundle)
	s.Pages = pages
	return s.Handler()
}

func TestSupportBundleAuthorization(t *testing.T) {
	s, _ := newServer()
	h := supportBundleHandler(s)
	if got := do(t, h, "GET", bundlePath, "", "", lan).Code; got != http.StatusForbidden {
		t.Errorf("unauthenticated status = %d", got)
	}
	if got := do(t, h, "GET", bundlePath, "", "secret", "8.8.8.8:1234").Code; got != http.StatusForbidden {
		t.Errorf("non-LAN status = %d", got)
	}
	viewer, _, _ := keeneticFixtureTags(t, []string{"http", "readonly"})
	w := httptest.NewRecorder()
	supportBundleHandler(viewer).ServeHTTP(w, keeneticRequest("GET", bundlePath, "", true))
	if w.Code != http.StatusForbidden || w.Header().Get("Content-Type") == "application/zip" {
		t.Fatalf("view-only archive request: HTTP %d, Content-Type %q", w.Code, w.Header().Get("Content-Type"))
	}
}

func TestSupportBundleIncludesRetainedHistoryWithoutPrivateValues(t *testing.T) {
	s, d := newServer()
	d.cfg.API.TokenFile = "/private/router/user/token"
	d.cfg.DNS.BypassSources = []string{"192.168.37.53"}
	d.cfg.Clients = []model.Client{{IP: "192.168.7.42", MAC: "aa:bb:cc:dd:ee:ff", Name: "private-device-name"}}
	d.cfg.Connections = []model.Connection{{ID: "private-connection", Name: "private-tunnel-name", Type: model.ConnLink, Link: "vless://secret@example.net"}}
	d.cfg.Groups = []model.Group{{Name: "private rule name", Target: "private-connection", Entries: []string{"private-host.example"}}}
	path := t.TempDir() + "/routes.jsonl"
	d.journals[journal.Routes] = journal.New(journal.Options{File: path, Memory: 1})
	e := journal.Entry{Time: time.Now().Add(-72 * time.Hour), Client: "192.168.7.42:4040", Host: "private-host.example", IP: "203.0.113.9", DestinationPort: 443, Network: "tcp", Outbound: "private-connection", Rule: "DNS IP fallback: group «private rule name»"}
	d.journals[journal.Routes].Add(e)
	// Seed retained history in the backup and reopen for current entries.
	d.journals[journal.Routes].Close()
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	d.journals[journal.Routes] = journal.New(journal.Options{File: path, Memory: 1})
	defer d.journals[journal.Routes].Close()
	e.Time = time.Now()
	e.Client = "192.168.7.42:5050"
	e.Rule = "group «private rule name»"
	d.journals[journal.Routes].Add(e)
	d.journals[journal.Routes].Add(journal.Entry{Client: e.Client, Host: e.Host, Network: "dns", Outbound: "block", Rule: "DNS: private-list-name"})
	// System/audit fields can contain arbitrary text from an old configuration.
	d.journals[journal.Audit].Add(journal.Entry{Actor: "user", Action: "Configuration rejected", Result: "error", Target: "config", Details: "retired-password https://private-url.example"})
	d.journals[journal.System].Add(journal.Entry{Source: "sing-box", Level: "WARN", Message: "connect failed: private-host.example: i/o timeout", Count: 4})
	d.journals[journal.System].Add(journal.Entry{Source: "keenproxy", Level: "WARN", Message: `journal persistence paused for "/private/journal.jsonl": no space left on device`})
	h := supportBundleHandler(s)
	read := func() map[string]string {
		t.Helper()
		w := do(t, h, "GET", bundlePath, "", "secret", local)
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/zip" || w.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment;") {
			t.Fatalf("unexpected download: %d %v", w.Code, w.Header())
		}
		z, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
		if err != nil {
			t.Fatal(err)
		}
		files := map[string]string{}
		for _, f := range z.File {
			r, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := io.ReadAll(r)
			r.Close()
			if err != nil {
				t.Fatal(err)
			}
			files[f.Name] = string(raw)
		}
		return files
	}
	archives := []map[string]string{read(), read()}
	var previous string
	for _, files := range archives {
		for _, name := range []string{"README.txt", "config.json", "status.json", "journals/routes.jsonl", "journals/audit.jsonl", "journals/system.jsonl"} {
			if files[name] == "" {
				t.Errorf("missing %s", name)
			}
		}
		var status struct {
			Build struct {
				Arch string `json:"arch"`
			} `json:"build"`
			CorruptRecords *int                        `json:"corrupt_records"`
			SystemResolver *daemon.SystemResolverStats `json:"system_resolver"`
			Integrity      *struct{}                   `json:"install_integrity"`
		}
		if err := json.Unmarshal([]byte(files["status.json"]), &status); err != nil || status.Build.Arch != runtime.GOARCH {
			t.Errorf("archive missing build identity: %s", files["status.json"])
		}
		if status.CorruptRecords == nil || *status.CorruptRecords != 0 || status.SystemResolver == nil || status.Integrity == nil {
			t.Errorf("archive missing storage and resolver health: %s", files["status.json"])
		}
		for name, data := range files {
			for _, secret := range []string{"private", "retired-password", "192.168.7.42", "192.168.37.53", "aa:bb:cc:dd:ee:ff", "203.0.113.9", "vless://", "example.net"} {
				if strings.Contains(data, secret) {
					t.Errorf("%s contains raw value %q", name, secret)
				}
			}
		}
		routeLines := strings.Split(strings.TrimSpace(files["journals/routes.jsonl"]), "\n")
		if len(routeLines) != 3 {
			t.Fatalf("expected rotated and current routes, got %d", len(routeLines))
		}
		var first, second, blocked journal.Entry
		if json.Unmarshal([]byte(routeLines[0]), &first) != nil || json.Unmarshal([]byte(routeLines[1]), &second) != nil ||
			json.Unmarshal([]byte(routeLines[2]), &blocked) != nil {
			t.Fatal("invalid JSONL")
		}
		if blocked.Network != "dns" || blocked.Outbound != "block" || blocked.Rule != "DNS blocked" || blocked.Host != first.Host {
			t.Errorf("DNS blocking context missing: %+v", blocked)
		}
		if first.Rule != "DNS IP fallback: "+second.Rule || !strings.Contains(files["config.json"], second.Rule) {
			t.Errorf("DNS IP fallback context missing: %+v %+v", first, second)
		}
		if first.Client == "" || first.Client != second.Client || first.Outbound == "" || first.Outbound == previous ||
			first.DestinationPort != 443 || first.Network != "tcp" || first.Time.After(time.Now().Add(-48*time.Hour)) ||
			!strings.Contains(files["config.json"], first.Outbound) {
			t.Errorf("routing correlation or anonymization failed: %+v %+v", first, second)
		}
		previous = first.Outbound
		if !strings.Contains(files["journals/audit.jsonl"], "Configuration rejected") ||
			!strings.Contains(files["journals/system.jsonl"], "timeout") ||
			!strings.Contains(files["journals/system.jsonl"], "journal persistence paused: out of storage") ||
			!strings.Contains(files["journals/system.jsonl"], `"count":4`) {
			t.Errorf("diagnostic event classes missing")
		}
	}
}
