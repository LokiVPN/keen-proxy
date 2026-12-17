package main

import (
	"context"
	"crypto/rand"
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
	token, err := installerToken(state)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	run := netfilter.ExecRunner{}
	path := filepath.Join(state, "maintenance-policy.json")
	if action == "prepare" {
		return prepareMaintenance(ctx, run, path, token, iptables, previous, candidate)
	}
	owner, err := readMaintenanceOwner(path, token)
	if err != nil {
		return err
	}
	if err := verifyMaintenanceNoOffload(ctx, run); err != nil {
		return err
	}
	if action == "released" {
		if !owner.Releasing {
			return errors.New("maintenance barrier release has not been authorized")
		}
		tables, err := run.Output(ctx, "nft", "list", "tables")
		if err != nil {
			return err
		}
		if slices.Contains(strings.Split(string(tables), "\n"), "table inet "+maintenanceTable) {
			return errors.New("maintenance barrier is still installed")
		}
		return verifyMaintenanceRelease(ctx, run, iptables, owner)
	}
	if err := verifyMaintenanceBarrier(ctx, run, owner); err != nil {
		return err
	}
	switch action {
	case "verify":
		return nil
	case "rollback-check":
		running, err := verifyMaintenanceRollbackProcess(ctx, run, "/usr/bin/keenproxy")
		if err != nil {
			return err
		}
		if running {
			fmt.Println("running")
		} else {
			fmt.Println("stopped")
		}
		return nil
	case "recheck":
		live, port, err := inspectMaintenance(ctx, run, iptables)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(owner.Scope, live) {
			return errors.New("live DNS interception sources differ from the guarded sources")
		}
		cfg, err := model.Load("/etc/keenproxy/config.yaml")
		if err != nil {
			return err
		}
		if err := verifyNativeReleasePath(ctx, run, iptables, cfg, live.LAN, live.Sources, port); err != nil {
			return err
		}
		return nil
	case "release":
		if err := verifyMaintenanceRelease(ctx, run, iptables, owner); err != nil {
			return err
		}
		owner.Releasing = true
		if err := writeMaintenanceOwner(path, owner, false); err != nil {
			return err
		}
		return run.Run(ctx, "", "nft", "delete", "table", "inet", maintenanceTable)
	default:
		return errors.New("unknown maintenance barrier action")
	}
}

func prepareMaintenance(ctx context.Context, run dnsHandoffRunner, path, token, iptables, previous, candidate string) error {
	if err := verifyMaintenanceNoOffload(ctx, run); err != nil {
		return err
	}
	scope, _, err := inspectMaintenance(ctx, run, iptables)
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
	owner := maintenanceOwner{ID: strings.ToLower(rand.Text()), Token: token, Scope: scope, Local: local}
	batch, err := owner.batch()
	if err != nil {
		return err
	}
	if err := writeMaintenanceOwner(path, owner, true); err != nil {
		return err
	}
	if err := run.Run(ctx, string(batch), "nft", "-j", "-f", "-"); err != nil {
		if ctx.Err() == nil {
			_ = os.Remove(path)
		}
		return err
	}
	return verifyMaintenanceBarrier(ctx, run, owner)
}

func writeMaintenanceOwner(path string, owner maintenanceOwner, newRecord bool) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".maintenance-policy-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := errors.Join(json.NewEncoder(tmp).Encode(owner), tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if newRecord {
		return os.Link(tmp.Name(), path)
	}
	return os.Rename(tmp.Name(), path)
}

func verifyMaintenanceRelease(ctx context.Context, run dnsHandoffRunner, iptables string, owner maintenanceOwner) error {
	if running, err := verifyMaintenanceProcess(ctx, run, "/proc", "/usr/bin/keenproxy"); err != nil || !running {
		return errors.New("cannot verify the running managed process; retaining maintenance state")
	}
	live, port, err := inspectMaintenance(ctx, run, iptables)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(owner.Scope, live) {
		return errors.New("live DNS interception sources differ from the guarded sources")
	}
	cfg, err := model.Load("/etc/keenproxy/config.yaml")
	if err != nil {
		return err
	}
	return verifyNativeReleasePath(ctx, run, iptables, cfg, live.LAN, live.Sources, port)
}

func verifyMaintenanceNoOffload(ctx context.Context, run netfilter.Lister) error {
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

func inspectMaintenance(ctx context.Context, run dnsHandoffRunner, iptables string) (maintenanceScope, uint16, error) {
	scope, port, err := inspectMaintenanceHooks(ctx, run, iptables)
	if err != nil {
		return scope, 0, err
	}
	if err := probeReleaseDNS(ctx, port, ""); err != nil {
		return scope, 0, fmt.Errorf("live maintenance DNS sockets: %w", err)
	}
	return scope, port, nil
}

// Native release supports the dual-stack NAT DNS shape checked above. Derive
// expected data interception from the same saved mode, marks and socket ports.
func verifyNativeReleasePath(ctx context.Context, run netfilter.Runner, iptables string, cfg *model.Config, lan string, sources []netip.Prefix, port uint16) error {
	fw := netfilter.NewFirewall()
	fw.Run, fw.IPTables = run, iptables
	fw.IP6Tables = siblingTool("", iptables, "ip6tables")
	fw.Restore6 = siblingTool("", iptables, "ip6tables-restore")
	p := netfilter.Plan{
		Mode: cfg.Intercept.Mode, IPv6: true, LAN: lan, Sources: sources,
		DNSListen: netip.AddrPortFrom(netip.IPv6Unspecified(), port), FWMark: cfg.Intercept.FWMark,
		TCPPort: cfg.Intercept.TCPPort, UDPPort: cfg.Intercept.UDPPort,
	}
	return fw.VerifyReleasePath(ctx, p, cfg.Intercept.RouteTable)
}

func inspectMaintenanceHooks(ctx context.Context, run dnsHandoffRunner, iptables string) (maintenanceScope, uint16, error) {
	var scope maintenanceScope
	port := 0
	tools := []string{iptables, siblingTool("", iptables, "ip6tables")}
	for i, tool := range tools {
		version, err := run.Output(ctx, tool, "--version")
		if err != nil || !strings.Contains(string(version), "(nf_tables)") {
			return scope, 0, errors.New("maintenance requires both iptables-nft families")
		}
		if err := run.Run(ctx, "", tool, "-w", "-t", "nat", "-C", "PREROUTING", "-j", netfilter.ChainDNS); err != nil {
			return scope, 0, fmt.Errorf("live DNS hook: %w", err)
		}
		raw, err := run.Output(ctx, tool, "-w", "-t", "nat", "-S", netfilter.ChainDNS)
		if err != nil {
			return scope, 0, err
		}
		ipv6 := i == 1
		sources, err := maintenanceSources(string(raw), ipv6, &scope.LAN, &port)
		if err != nil {
			return scope, 0, err
		}
		scope.Sources = append(scope.Sources, sources...)
	}
	return scope, uint16(port), nil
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
