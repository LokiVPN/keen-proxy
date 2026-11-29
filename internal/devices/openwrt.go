package devices

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// dnsmasqLeases is where OpenWrt's dnsmasq keeps active DHCPv4 leases.
const dnsmasqLeases = "/tmp/dhcp.leases"

// ParseDnsmasqLeases reads "expiry mac ip hostname clientid" lines; "*" is no name.
func ParseDnsmasqLeases(r io.Reader) []LeaseName {
	var out []LeaseName
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		f := strings.Fields(scanner.Text())
		if len(f) < 4 {
			continue
		}
		out = appendLeaseName(out, map[string]string{"mac": f[1], "ip": f[2], "hostname": f[3]})
	}
	return out
}

// ParseHostHints reads luci-rpc getHostHints, which merges leases, static
// hosts and /etc/ethers by MAC. Each IPv4 address yields one lease name.
func ParseHostHints(data []byte) []LeaseName {
	var hints map[string]struct {
		Name    string   `json:"name"`
		IPAddrs []string `json:"ipaddrs"`
	}
	if json.Unmarshal(data, &hints) != nil {
		return nil
	}
	var out []LeaseName
	for _, mac := range slices.Sorted(maps.Keys(hints)) {
		hint := hints[mac]
		for _, ip := range hint.IPAddrs {
			out = appendLeaseName(out, map[string]string{"mac": mac, "ip": ip, "hostname": hint.Name})
		}
	}
	return out
}

// openwrtLeases combines both OpenWrt sources; on other systems the file and
// ubus are absent and the result is empty.
func openwrtLeases(ctx context.Context) []LeaseName {
	var out []LeaseName
	if f, err := os.Open(dnsmasqLeases); err == nil {
		out = ParseDnsmasqLeases(f)
		f.Close()
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if data, err := exec.CommandContext(ctx, "ubus", "call", "luci-rpc", "getHostHints").Output(); err == nil {
		out = append(out, ParseHostHints(data)...)
	}
	return out
}
