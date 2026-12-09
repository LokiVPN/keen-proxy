package api

import (
	"slices"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/daemon"
	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

func known(value string, allowed ...string) string {
	if slices.Contains(allowed, value) {
		return value
	}
	return ""
}

// supportEntry writes only known event labels and aliased routing fields.
// Historical errors may include credentials no longer in the active config.
func supportEntry(kind journal.Kind, e journal.Entry, alias supportAlias) journal.Entry {
	safe := journal.Entry{ID: e.ID, Time: e.Time.UTC().Truncate(time.Second), Count: e.Count}
	switch kind {
	case journal.Routes:
		safe.Client = alias("ip", journalClientHost(e.Client))
		safe.Host = alias("host", e.Host)
		safe.IP = alias("ip", e.IP)
		safe.Outbound = alias("connection", e.Outbound)
		safe.Network = known(e.Network, "tcp", "udp", "dns")
		safe.DestinationPort = e.DestinationPort
		safe.Rule = supportRule(e, alias)
	case journal.Audit:
		safe.Actor = known(e.Actor, "user", "system", "watchdog", "dns")
		safe.Action = known(e.Action, "Start keenProxy", "Stop keenProxy", "Panel login",
			"Apply configuration", "Configuration rejected", "Configuration apply failed",
			"Configuration applied but not saved", "Device addresses updated", "Interception rules restored",
			"Interception rules not restored", "Direct DNS fallback", "Restore selected DNS route",
			"IP database updated", "IP database update failed", "DNS query blocked",
			"Switch to fallback", "No working connection", "Return to primary", "Return to higher priority",
			daemon.IPv6AuditAction, daemon.TProxyAutoloadAction, daemon.RouteRestoredAction)
		if safe.Action == "" {
			safe.Action = known(e.Action, subscriptionAuditActions...)
		}
		if safe.Action == "" {
			safe.Action = "Other audit event"
		}
		safe.Result = known(e.Result, "ok", "info", "warn", "error")
		safe.Target = supportAuditTarget(e.Target, alias)
		safe.Details = failureClass(e.Details)
		safe.Firewall = supportFirewall(e)
		safe.FirewallApply = supportFirewallApply(e)
		safe.ApplyPhase = known(e.ApplyPhase, daemon.ApplyPhases...)
		switch safe.Action {
		case daemon.IPv6AuditAction:
			safe.IPv6 = supportIPv6(e.IPv6)
		case daemon.TProxyAutoloadAction:
			for _, choice := range []string{"enabled=true", "enabled=false"} {
				if strings.HasPrefix(e.Details, choice) {
					safe.Details = choice
				}
			}
		}
	case journal.System:
		safe.Level = known(e.Level, "INFO", "WARN", "ERROR")
		safe.Source = known(e.Source, "keenproxy", "sing-box")
		safe.Message = systemEvent(e.Message)
	}
	return safe
}

// subscriptionAuditActions are fixed subscription and provider actions. Their
// details can quote provider responses, so only failureClass keeps a cause.
var subscriptionAuditActions = []string{
	"Subscription refreshed", "Subscription refresh failed", "Subscription nodes unavailable",
	"Subscription node selected", "Subscription reserve in use", "Subscription selection blocked",
	"Subscription selection not saved", "Subscription rollback failed", "Subscription snapshot rejected",
	"Subscription snapshots unavailable", "Subscription snapshots could not be pruned",
	"Subscription probe report sent", "Subscription probe report failed",
	"Subscription probe report skipped", "Subscription probe report refresh failed",
	"Provider rules not updated",
}

// supportIPv6 keeps only the fixed labels of an IPv6 status. Journal
// records are untrusted, so every field is checked against its label set.
func supportIPv6(st *journal.IPv6Status) *journal.IPv6Status {
	if st == nil {
		return nil
	}
	class := func(value string) string {
		if netfilter.KnownFailureClass(value) {
			return value
		}
		return ""
	}
	return &journal.IPv6Status{
		Setting:      supportEnum(st.Setting, "auto", "on", "off"),
		Effective:    supportEnum(st.Effective, "on", "off"),
		State:        supportEnum(st.State, "on", "off", "unavailable", "degraded"),
		Path:         known(st.Path, "nat", "tproxy"),
		Failure:      class(st.Failure),
		NATFailure:   class(st.NATFailure),
		Block:        known(st.Block, "on", "drop", "failed", "degraded", "off"),
		BlockFailure: class(st.BlockFailure),
	}
}

func supportAuditTarget(target string, alias supportAlias) string {
	if section := known(target, "config", "core", "auth", "dns", "firewall", "geoip", "clients", "ipv6", "xt_TPROXY"); section != "" {
		return section
	}
	return alias("connection", target)
}

// supportRule keeps recognized rule families and uses an alias for everything else.
func supportRule(e journal.Entry, alias supportAlias) string {
	if e.Network == "dns" && e.Outbound == "block" {
		return "DNS blocked"
	}
	if group := supportGroupRule(e.Rule, alias); group != "" {
		return group
	}
	if label := known(e.Rule, "no rule matched — direct", "private address — always direct",
		"device excluded", "device in full tunnel", "device: no group matched — direct"); label != "" {
		return label
	}
	return alias("rule", e.Rule)
}

func supportGroupRule(rule string, alias supportAlias) string {
	prefix, tail, found := strings.Cut(rule, "group «")
	name, _, closed := strings.Cut(tail, "»")
	if !found || !closed {
		return ""
	}
	group := alias("group", name)
	if strings.HasSuffix(prefix, "DNS IP fallback: ") {
		return "DNS IP fallback: " + group
	}
	return group
}

func systemEvent(message string) string {
	for _, prefix := range []string{
		"keenProxy started", "stopping keenProxy", "configuration applied and saved",
		"new configuration failed to apply", "rollback also failed", "sing-box core restarted",
		"interception rules disappeared", "rule restoration", "rule update", "remove rules",
		"netfilter event hook enabled", "netfilter event hook unavailable", "netfilter event watcher error",
		"ARP unavailable", "IP database loaded", "IP database download failed",
		"upstream DNS did not respond", "system resolver did not respond",
		"scheduled update failed to start", "no connection in the chain is available",
		"journal persistence paused",
		"connection is unavailable", "connection is available again", "selector did not switch",
	} {
		if strings.HasPrefix(message, prefix) {
			if failure := failureClass(message); failure != "" {
				return prefix + ": " + failure
			}
			return prefix
		}
	}
	if failure := failureClass(message); failure != "" {
		return failure
	}
	return "Other system event"
}

// failureClass derives a coarse reason without copying any portion of an error.
func failureClass(text string) string {
	text = strings.ToLower(text)
	for _, category := range []struct{ needle, label string }{
		{"timeout", "timeout"}, {"deadline exceeded", "timeout"},
		{"connection refused", "connection refused"}, {"connection reset", "connection reset"},
		{"certificate", "certificate error"}, {"permission denied", "permission denied"},
		{"no space left", "out of storage"}, {"network is unreachable", "network unreachable"},
		{"no such host", "DNS resolution failed"}, {"handshake", "handshake failed"},
	} {
		if strings.Contains(text, category.needle) {
			return category.label
		}
	}
	return ""
}
