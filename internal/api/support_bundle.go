package api

import (
	"archive/zip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/daemon"
	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

const bundleReadme = `KeenProxy diagnostic archive, format 1

config.json describes the applied configuration. It cannot be restored.
status.json summarizes runtime health at export time.
journals/ contains all readable retained routing, audit and system records.
In status.json, corrupt_records counts retained journal records that could
not be read and install_integrity lists installed files that no longer match
the SHA256 recorded at installation. Either one points to failing storage.

Aliases are consistent only within this archive. Credentials, raw profiles
and free-form log messages are excluded. Known event categories replace
message details. Event times, port numbers, policies and counts remain.
Review the archive before sharing, since these details can be identifying.
`

type supportAlias func(kind, value string) string

// archiveAliases uses a fresh key for each download so exported aliases
// cannot be correlated across archives or checked against a list of guesses.
func archiveAliases() supportAlias {
	var key [32]byte
	rand.Read(key[:])
	return func(kind, value string) string {
		if value == "" || (kind == "connection" && (value == "direct" || value == "block")) {
			return value
		}
		if kind == "ip" || kind == "host" {
			if addr, err := netip.ParseAddr(value); err == nil {
				kind, value = "ip", addr.WithZone("").Unmap().String()
			} else if kind == "host" {
				value = strings.ToLower(strings.TrimSuffix(value, "."))
			}
		}
		mac := hmac.New(sha256.New, key[:])
		io.WriteString(mac, kind+"\x00"+value)
		return kind + "-" + hex.EncodeToString(mac.Sum(nil)[:8])
	}
}

func journalClientHost(value string) string {
	if host, _, err := net.SplitHostPort(value); err == nil {
		return host
	}
	return strings.Trim(value, "[]")
}

// ServeSupportBundle streams a redacted archive from the diagnostics page.
// Use it behind the server's authorization middleware.
func (s *Server) ServeSupportBundle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if RoleFrom(r.Context()) != RoleManage {
		s.refuse(w, r, http.StatusForbidden, "diagnostic archive requires management access")
		return
	}
	if !s.supportBusy.CompareAndSwap(false, true) {
		writeError(w, http.StatusServiceUnavailable, "another diagnostic archive is being generated")
		return
	}
	defer s.supportBusy.Store(false)
	limit := 2 * time.Minute
	if LuCIBaseFrom(r.Context()) != "" {
		// uhttpd stops a LuCI request 60 s after it starts and the relay
		// gives up at 50 s; finish the archive before that.
		limit = 40 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), limit)
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = http.NewResponseController(w).SetWriteDeadline(deadline)

	cfg := s.D.Config()
	if cfg == nil {
		writeError(w, http.StatusServiceUnavailable, "configuration unavailable")
		return
	}
	alias := archiveAliases()
	status := supportStatus(s.D.Status(ctx), alias)
	now := time.Now().UTC().Truncate(time.Second)
	status["archive_format"] = 1
	status["generated_at"] = now
	status["installed_release"] = s.Updates.Status().Current
	status["install_integrity"] = s.Updates.Integrity()
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", `attachment; filename="keenproxy-diagnostics-`+now.Format("20060102-150405")+`.zip"`)
	if err := s.writeSupportBundle(ctx, w, alias, supportConfig(cfg, alias), status); err != nil {
		// An incomplete archive must not look like a successful download.
		if s.Log != nil {
			s.Log.Warn("diagnostic archive interrupted", "err", err)
		}
		panic(http.ErrAbortHandler)
	}
}

// writeSupportBundle writes status.json after the journals so that its
// corrupt_records reflects the read that produced the archived journals.
func (s *Server) writeSupportBundle(ctx context.Context, out io.Writer, alias supportAlias, config any, status map[string]any) error {
	z := zip.NewWriter(out)
	readme, err := z.Create("README.txt")
	if err != nil {
		return err
	}
	if _, err := io.WriteString(readme, bundleReadme); err != nil {
		return err
	}
	if err := writeBundleJSON(z, "config.json", config); err != nil {
		return err
	}
	corrupt := 0
	for _, kind := range journal.Kinds {
		j := s.D.Journal(kind)
		if err := writeSupportJournal(ctx, z, kind, j, alias); err != nil {
			return err
		}
		corrupt += j.CorruptRecords()
	}
	status["corrupt_records"] = corrupt
	if err := writeBundleJSON(z, "status.json", status); err != nil {
		return err
	}
	return z.Close()
}

func writeBundleJSON(z *zip.Writer, name string, value any) error {
	out, err := z.Create(name)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

func writeSupportJournal(ctx context.Context, z *zip.Writer, kind journal.Kind, j *journal.Journal, alias supportAlias) error {
	out, err := z.Create("journals/" + string(kind) + ".jsonl")
	if err != nil || j == nil {
		return err
	}
	enc := json.NewEncoder(out)
	return j.Visit(func(entry journal.Entry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return enc.Encode(supportEntry(kind, entry, alias))
	})
}

// supportStatus copies operational measurements and aliases runtime connection IDs.
func supportStatus(st daemon.Status, alias supportAlias) map[string]any {
	health := make(map[string]any, len(st.Health))
	for id, h := range st.Health {
		health[alias("connection", id)] = map[string]any{
			"ok": h.OK, "checked": h.Checked.UTC().Truncate(time.Second),
			"latency_ms": h.Latency, "error_class": failureClass(h.Error),
		}
	}
	active := make(map[string]string, len(st.Failover))
	for id, f := range st.Failover {
		active[alias("connection", id)] = alias("connection", f.Active)
	}
	out := map[string]any{
		"os": runtime.GOOS, "arch": runtime.GOARCH, "build": runningBuild,
		"started": st.Started.UTC().Truncate(time.Second), "mode": known(st.Mode, "redirect", "tproxy"),
		"firewall": st.Firewall, "firewall_restorations": st.Restored, "dns_listening": st.DNS != "",
		"online_devices": st.OnlineDevices, "intercept_sources": st.Sources,
		"country_databases": st.GeoIP.Active, "category_databases": st.GeoIP.Categories,
		"connection_health": health, "active_fallbacks": active,
		"ipv6":            supportIPv6(&st.IPv6Detail),
		"corrupt_records": st.CorruptRecords, "system_resolver": st.SystemResolver,
	}
	if netfilter.KnownFailureClass(st.PortForwardFailure) {
		out["port_forward_failure"] = st.PortForwardFailure
	}
	return out
}
