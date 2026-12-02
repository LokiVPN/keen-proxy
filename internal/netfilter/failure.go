package netfilter

import (
	"errors"
	"regexp"
	"slices"
	"strings"
)

// Failure classes name why ip6tables could not load interception rules.
// They are fixed labels, never command output, so diagnostics can export
// them. A class is one of the constants below, "no_<name>_match", or
// "rule_failed:<table>/<chain>".
const (
	FailNoIP6Tables  = "no_ip6tables"
	FailNoKernelIPv6 = "no_kernel_ipv6"
	FailNoNATTable   = "no_nat_table"
	FailNoMangle     = "no_mangle"
	FailNoFilter     = "no_filter"
	FailNoTProxy     = "no_tproxy_target"
	FailNoRedirect   = "no_redirect_target"
	FailNoReject     = "no_reject_target"
	FailRestore      = "restore_failed" // restore failed without naming a line
	FailCommand      = "command_failed" // any other command failure
	FailRouteMissing = "route_missing"  // the TPROXY policy route disappeared
	// FailDNSListen means the TPROXY path needs dns.listen on a wildcard address.
	FailDNSListen = "dns_listen_not_wildcard"
	// JumpMissing prefixes "<table>/<chain>" of an owned IPv6 chain whose
	// entry jump disappeared after installation.
	JumpMissing = "jump_missing:"
)

var (
	tableClasses = map[string]string{"nat": FailNoNATTable, "mangle": FailNoMangle, "filter": FailNoFilter}
	// Targets and matches the plans use; others are reported by rule.
	targetClasses = map[string]string{"tproxy": FailNoTProxy, "redirect": FailNoRedirect, "reject": FailNoReject}
	matchNames    = []string{"addrtype", "conntrack", "mac", "mark", "tcp", "udp"}
	ownedChains   = []string{ChainDNS, ChainTCP, ChainUDP, ChainQUIC, ChainDNSGuard, ChainBlock6In, ChainBlock6Fwd, chainBlock6DNS, chainBlock6Reject}

	// Legacy: "can't initialize ip6tables table `nat': Table does not exist";
	// restore: "unable to initialize table 'nat'".
	missingTable = regexp.MustCompile("initiali[sz]e (?:ip6?tables )?table [`'\"]?(nat|mangle|filter)\\b")
	missingExt   = regexp.MustCompile("couldn't load (target|match) [`'\"]?([a-z0-9_]+)")
)

// FailureClass classifies an IPv6 probe or rule installation error.
func FailureClass(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrNoIP6Tables):
		return FailNoIP6Tables
	case errors.Is(err, ErrNoKernelIPv6):
		return FailNoKernelIPv6
	}
	text := strings.ToLower(err.Error())
	if m := missingTable.FindStringSubmatch(text); m != nil {
		return tableClasses[m[1]]
	}
	if m := missingExt.FindStringSubmatch(text); m != nil {
		if m[1] == "target" && targetClasses[m[2]] != "" {
			return targetClasses[m[2]]
		}
		if m[1] == "match" && slices.Contains(matchNames, m[2]) {
			return "no_" + m[2] + "_match"
		}
	}
	var restore *RestoreFailure
	if !errors.As(err, &restore) {
		return FailCommand
	}
	if restore.Operation == "table" && tableClasses[restore.Table] != "" {
		return tableClasses[restore.Table]
	}
	chain := strings.Replace(restore.Chain, probePrefix, "KEENPROXY_", 1)
	if tableClasses[restore.Table] != "" && slices.Contains(ownedChains, chain) {
		return "rule_failed:" + restore.Table + "/" + chain
	}
	return FailRestore
}

// KnownFailureClass reports whether class is a label FailureClass returns,
// so untrusted journal data can be checked before export.
func KnownFailureClass(class string) bool {
	switch class {
	case FailNoIP6Tables, FailNoKernelIPv6, FailNoNATTable, FailNoMangle, FailNoFilter,
		FailNoTProxy, FailNoRedirect, FailNoReject, FailRestore, FailCommand, FailRouteMissing, FailDNSListen:
		return true
	}
	if name, ok := strings.CutPrefix(class, "no_"); ok {
		name, ok = strings.CutSuffix(name, "_match")
		return ok && slices.Contains(matchNames, name)
	}
	for _, prefix := range []string{"rule_failed:", JumpMissing} {
		if rule, ok := strings.CutPrefix(class, prefix); ok {
			table, chain, _ := strings.Cut(rule, "/")
			return tableClasses[table] != "" && slices.Contains(ownedChains, chain)
		}
	}
	return false
}
