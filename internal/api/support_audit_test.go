package api

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/daemon"
	"github.com/ordo-systems/keen-proxy/internal/journal"
)

// Apply failures keep their fixed phase and subscription events keep their
// action and cause class; free-form details never enter the archive.
func TestSupportAuditKeepsApplyPhaseAndSubscriptionEvents(t *testing.T) {
	alias := archiveAliases()
	for _, tc := range []struct {
		in                     journal.Entry
		action, details, phase string
	}{
		{in: journal.Entry{Actor: "user", Action: "Configuration apply failed", Target: "config", Result: "error",
			Details: "sing-box: open /opt/var/lib/rule-set.srs: input/output error", ApplyPhase: daemon.ApplyPhaseRuleSets},
			action: "Configuration apply failed", phase: daemon.ApplyPhaseRuleSets},
		{in: journal.Entry{Actor: "user", Action: "Configuration apply failed", Target: "config", Result: "error", ApplyPhase: "private phase"},
			action: "Configuration apply failed"},
		{in: journal.Entry{Actor: "system", Action: "Subscription refresh failed", Target: "sub-private", Result: "warn",
			Details: "Get https://private-sub.example/token: dial tcp: lookup private-sub.example: no such host"},
			action: "Subscription refresh failed", details: "DNS resolution failed"},
		{in: journal.Entry{Actor: "system", Action: "Subscription probe report sent", Target: "sub-private", Result: "ok", Details: "12 nodes"},
			action: "Subscription probe report sent"},
		{in: journal.Entry{Actor: "system", Action: "Provider private-name file not downloaded", Target: "sub-private", Result: "warn"},
			action: "Other audit event"},
	} {
		got := supportEntry(journal.Audit, tc.in, alias)
		if got.Action != tc.action || got.Details != tc.details || got.ApplyPhase != tc.phase || got.Target == tc.in.Target && tc.in.Target != "config" {
			t.Errorf("%q: got action=%q details=%q phase=%q target=%q", tc.in.Action, got.Action, got.Details, got.ApplyPhase, got.Target)
		}
	}
}
