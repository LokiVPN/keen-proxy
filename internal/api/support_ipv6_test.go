package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/daemon"
	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestSupportArchiveExplainsIPv6WithLabelsOnly(t *testing.T) {
	alias := archiveAliases()
	cfg := &model.Config{}
	cfg.Defaults()
	raw, _ := json.Marshal(supportConfig(cfg, alias))
	if !strings.Contains(string(raw), `"ipv6":"auto"`) || !strings.Contains(string(raw), `"ipv6_block":"auto"`) {
		t.Errorf("config lacks intercept.ipv6: %s", raw)
	}

	detail := journal.IPv6Status{Setting: "on", Effective: "on", State: "unavailable",
		Failure: "no_tproxy_target", NATFailure: "no_nat_table"}
	raw, _ = json.Marshal(supportStatus(daemon.Status{IPv6: "unavailable", IPv6Detail: detail}, alias))
	for _, want := range []string{`"state":"unavailable"`, `"failure":"no_tproxy_target"`, `"nat_failure":"no_nat_table"`, `"setting":"on"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("status lacks %s: %s", want, raw)
		}
	}

	// Journal records are untrusted: free text never passes.
	entry := journal.Entry{Actor: "system", Action: daemon.IPv6AuditAction, Target: "ipv6", Result: "warn",
		Details: "state=unavailable secret=192.0.2.1", IPv6: &journal.IPv6Status{Setting: "on", Effective: "on",
			State: "unavailable", Path: "via 192.0.2.1", Failure: "ip6tables: line 3 failed at 192.0.2.1", NATFailure: "rule_failed:nat/KEENPROXY_TCP"}}
	raw, _ = json.Marshal(supportEntry(journal.Audit, entry, alias))
	if strings.Contains(string(raw), "192.0.2.1") || strings.Contains(string(raw), "line 3") {
		t.Errorf("free text exported: %s", raw)
	}
	for _, want := range []string{`"action":"IPv6 interception changed"`, `"target":"ipv6"`, `"nat_failure":"rule_failed:nat/KEENPROXY_TCP"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("entry lacks %s: %s", want, raw)
		}
	}

	entry = journal.Entry{Actor: "system", Action: daemon.IPv6AuditAction, Target: "ipv6", Result: "info",
		IPv6: &journal.IPv6Status{Setting: "auto", Effective: "off", State: "off", Block: "failed", BlockFailure: "no_mac_match"}}
	raw, _ = json.Marshal(supportEntry(journal.Audit, entry, alias))
	if !strings.Contains(string(raw), `"block":"failed"`) || !strings.Contains(string(raw), `"block_failure":"no_mac_match"`) {
		t.Errorf("block status lost: %s", raw)
	}
	entry.IPv6.Block, entry.IPv6.BlockFailure = "blocked at 192.0.2.9", "mac 02:00:00:00:00:10"
	raw, _ = json.Marshal(supportEntry(journal.Audit, entry, alias))
	if strings.Contains(string(raw), "192.0.2.9") || strings.Contains(string(raw), "02:00:00") {
		t.Errorf("free block text exported: %s", raw)
	}

	entry = journal.Entry{Actor: "user", Action: daemon.TProxyAutoloadAction, Target: "xt_TPROXY", Result: "error",
		Details: "enabled=true: load xt_TPROXY: unknown symbol (from 192.0.2.7)"}
	raw, _ = json.Marshal(supportEntry(journal.Audit, entry, alias))
	if !strings.Contains(string(raw), `"details":"enabled=true"`) || strings.Contains(string(raw), "192.0.2.7") {
		t.Errorf("autoload entry: %s", raw)
	}
}
