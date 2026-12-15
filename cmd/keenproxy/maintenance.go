package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

const maintenanceTable = "keenproxy_maintenance"

var managementInterface = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

type maintenanceScope struct {
	LAN     string
	Sources []netip.Prefix
}

// maintenanceBarrier owns a kernel-only fence for the sources found in
// the running legacy LAN DNS rules. It cannot be cleared based on a
// startup file or an installer process still being present.
func maintenanceBarrier(action, state, iptables, previous, candidate string) error {
	if !isOpenWrt() || os.Geteuid() != 0 {
		return errors.New("requires native OpenWrt root")
	}
	if info, err := os.Lstat(filepath.Join(state, "action.lock", "owner")); err != nil || !info.Mode().IsRegular() {
		return errors.New("requires the maintenance service lock")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	run := netfilter.ExecRunner{}
	path := filepath.Join(state, "maintenance-policy.json")
	if action == "prepare" {
		return prepareMaintenance(ctx, run, path, iptables, previous, candidate)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var saved maintenanceScope
	if err := json.Unmarshal(raw, &saved); err != nil {
		return err
	}
	if err := run.Run(ctx, "", "nft", "list", "table", "inet", maintenanceTable); err != nil {
		return errors.New("maintenance barrier is absent or cannot be verified")
	}
	if action == "verify" {
		return nil
	}
	if action != "release" && action != "recheck" {
		return errors.New("unknown maintenance barrier action")
	}
	live, err := inspectMaintenance(ctx, run, iptables)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(saved, live) {
		return errors.New("live DNS interception sources differ from the guarded sources")
	}
	if action == "recheck" {
		return nil
	}
	if err := run.Run(ctx, "", "nft", "delete", "table", "inet", maintenanceTable); err != nil {
		return err
	}
	return os.Remove(path)
}

func prepareMaintenance(ctx context.Context, run netfilter.ExecRunner, path, iptables, previous, candidate string) error {
	raw, err := run.Output(ctx, "nft", "-j", "-t", "list", "ruleset")
	if err != nil {
		return err
	}
	var ruleset struct {
		Objects []struct {
			Flowtable json.RawMessage `json:"flowtable"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &ruleset); err != nil || ruleset.Objects == nil {
		return errors.New("cannot verify the nftables flowtable inventory")
	}
	for _, object := range ruleset.Objects {
		if len(object.Flowtable) != 0 {
			return errors.New("maintenance requires flow offload to be disabled")
		}
	}
	scope, err := inspectMaintenance(ctx, run, iptables)
	if err != nil {
		return err
	}
	for _, config := range []string{previous, candidate} {
		expected, err := configuredMaintenanceScope(config)
		if err != nil || !reflect.DeepEqual(scope, expected) {
			return errors.New("maintenance requires both saved configurations to match the live static source scope")
		}
	}
	local, err := maintenanceLocalAddresses()
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := errors.Join(json.NewEncoder(file).Encode(scope), file.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	if err := run.Run(ctx, maintenanceRules(scope, local), "nft", "-f", "-"); err != nil {
		if ctx.Err() == nil {
			_ = os.Remove(path)
		}
		return err
	}
	return nil
}

// configuredMaintenanceScope limits replacement to a statically visible
// source boundary. DNS routing and domain rules may change inside it.
func configuredMaintenanceScope(path string) (maintenanceScope, error) {
	cfg, err := model.Load(path)
	if err != nil || cfg.Paused || cfg.Intercept.IPv6 == model.IPv6Off ||
		len(cfg.Clients) != 0 || len(cfg.DNS.BypassSources) != 0 {
		return maintenanceScope{}, errors.New("unsupported maintenance configuration")
	}
	scope := maintenanceScope{LAN: cfg.LAN.Interface, Sources: []netip.Prefix{netip.MustParsePrefix("fe80::/10")}}
	for _, network := range cfg.Networks {
		if network.Mode == model.ModeOff {
			continue
		}
		prefix, err := netip.ParsePrefix(network.CIDR)
		if err != nil {
			return maintenanceScope{}, err
		}
		scope.Sources = append(scope.Sources, prefix.Masked())
	}
	sortMaintenanceSources(scope.Sources)
	scope.Sources = slices.Compact(scope.Sources)
	return scope, nil
}

func inspectMaintenance(ctx context.Context, run netfilter.ExecRunner, iptables string) (maintenanceScope, error) {
	var scope maintenanceScope
	port := 0
	tools := []string{iptables, siblingTool("", iptables, "ip6tables")}
	for i, tool := range tools {
		version, err := run.Output(ctx, tool, "--version")
		if err != nil || !strings.Contains(string(version), "(nf_tables)") {
			return scope, errors.New("maintenance requires both iptables-nft families")
		}
		if err := run.Run(ctx, "", tool, "-w", "-t", "nat", "-C", "PREROUTING", "-j", netfilter.ChainDNS); err != nil {
			return scope, fmt.Errorf("live DNS hook: %w", err)
		}
		raw, err := run.Output(ctx, tool, "-w", "-t", "nat", "-S", netfilter.ChainDNS)
		if err != nil {
			return scope, err
		}
		ipv6 := i == 1
		sources, err := maintenanceSources(string(raw), ipv6, &scope.LAN, &port)
		if err != nil {
			return scope, err
		}
		scope.Sources = append(scope.Sources, sources...)
	}
	if err := probeReleaseDNS(ctx, uint16(port), ""); err != nil {
		return scope, fmt.Errorf("live maintenance DNS sockets: %w", err)
	}
	return scope, nil
}

// maintenanceSources accepts the existing static REDIRECT rule grammar.
// Exceptions, incomplete protocol pairs and unfamiliar matches stop the
// migration before the old service is stopped.
func maintenanceSources(rules string, ipv6 bool, lan *string, port *int) ([]netip.Prefix, error) {
	protocols := map[netip.Prefix]uint8{}
	for line := range strings.Lines(rules) {
		line = strings.TrimSpace(line)
		if line == "-N "+netfilter.ChainDNS || line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 16 || f[0] != "-A" || f[1] != netfilter.ChainDNS || f[2] != "-s" ||
			f[4] != "-i" || f[6] != "-p" || f[8] != "-m" || f[9] != f[7] ||
			f[10] != "--dport" || f[11] != "53" || f[12] != "-j" || f[13] != "REDIRECT" ||
			f[14] != "--to-ports" || !managementInterface.MatchString(f[5]) {
			return nil, errors.New("unsupported rule in the live DNS chain")
		}
		value, parseErr := strconv.Atoi(f[15])
		prefix, addressErr := netip.ParsePrefix(f[3])
		if addressErr != nil {
			if address, err := netip.ParseAddr(f[3]); err == nil {
				prefix = netip.PrefixFrom(address, address.BitLen())
				addressErr = nil
			}
		}
		if parseErr != nil || value <= 0 || value > 65535 || addressErr != nil ||
			prefix.Addr().Is6() != ipv6 || prefix.Addr().Is4In6() {
			return nil, errors.New("invalid live DNS source or port")
		}
		if *lan == "" {
			*lan, *port = f[5], value
		}
		if *lan != f[5] || *port != value {
			return nil, errors.New("maintenance requires one LAN and the same port on both families")
		}
		switch f[7] {
		case "tcp":
			protocols[prefix.Masked()] |= 1
		case "udp":
			protocols[prefix.Masked()] |= 2
		default:
			return nil, errors.New("maintenance accepts only UDP and TCP DNS")
		}
	}
	if len(protocols) == 0 || len(protocols) > 128 {
		return nil, errors.New("maintenance requires a bounded set of live DNS sources in each family")
	}
	var sources []netip.Prefix
	for prefix, pair := range protocols {
		if pair != 3 {
			return nil, errors.New("maintenance requires both DNS protocols for every source")
		}
		sources = append(sources, prefix)
	}
	sortMaintenanceSources(sources)
	return sources, nil
}

func sortMaintenanceSources(sources []netip.Prefix) {
	slices.SortFunc(sources, func(a, b netip.Prefix) int {
		if cmp := a.Addr().Compare(b.Addr()); cmp != 0 {
			return cmp
		}
		return a.Bits() - b.Bits()
	})
}

func maintenanceLocalAddresses() (map[string][]string, error) {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	local := make(map[string][]string)
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err != nil {
			continue
		}
		addr := prefix.Addr().Unmap()
		family := "ip"
		if addr.Is6() {
			family = "ip6"
		}
		local[family] = append(local[family], addr.String())
	}
	for _, family := range []string{"ip", "ip6"} {
		if len(local[family]) == 0 {
			return nil, errors.New("cannot protect maintenance without both local address families")
		}
		slices.Sort(local[family])
		local[family] = slices.Compact(local[family])
	}
	return local, nil
}

func maintenanceRules(scope maintenanceScope, local map[string][]string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "create table inet %s\n", maintenanceTable)
	fmt.Fprintf(&b, "add chain inet %s local_guard { type filter hook input priority -5; policy accept; }\n", maintenanceTable)
	fmt.Fprintf(&b, "add chain inet %s forward_guard { type filter hook forward priority -5; policy accept; }\n", maintenanceTable)
	for _, prefix := range scope.Sources {
		family := "ip"
		if prefix.Addr().Is6() {
			family = "ip6"
		}
		source := fmt.Sprintf("iifname %q %s saddr %s", scope.LAN, family, prefix)
		fmt.Fprintf(&b, "add rule inet %s local_guard %s meta l4proto { tcp, udp } th dport 53 drop\n", maintenanceTable, source)
		fmt.Fprintf(&b, "add rule inet %s local_guard %s ct status dnat drop\n", maintenanceTable, source)
		// TPROXY keeps the original destination on INPUT. Allow only the
		// router's own destinations so a marked remote flow cannot pass.
		fmt.Fprintf(&b, "add rule inet %s local_guard %s %s daddr != { %s } meta l4proto { tcp, udp } drop\n",
			maintenanceTable, source, family, strings.Join(local[family], ", "))
		fmt.Fprintf(&b, "add rule inet %s forward_guard %s drop\n", maintenanceTable, source)
	}
	return b.String()
}
