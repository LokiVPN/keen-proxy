package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

// recordingRunner records commands; each entry jump exists once, so a
// second delete of it fails as iptables would.
type recordingRunner struct{ calls []string }

func (r *recordingRunner) Run(_ context.Context, _ string, name string, args ...string) error {
	call := name + " " + strings.Join(args, " ")
	if slices.Contains(args, "-D") && slices.Contains(r.calls, call) {
		return errors.New("Bad rule (does a matching rule exist in that chain?)")
	}
	r.calls = append(r.calls, call)
	return nil
}

func TestCleanupRemovesEveryOwnedChainEvenWithABrokenConfig(t *testing.T) {
	config := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(config, []byte("not: [valid"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &recordingRunner{}
	var log bytes.Buffer
	kernel := filepath.Join(t.TempDir(), "if_inet6")
	if err := os.WriteFile(kernel, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cleanupInterception(config, &netfilter.Firewall{Run: runner, IPTables: "iptables", Restore: "iptables-restore",
		IP6Tables: "ip6tables", Restore6: "ip6tables-restore", KernelIPv6: kernel}, &log)
	for _, want := range []string{
		"ip6tables -w -t nat -X KEENPROXY_TCP",
		"ip6tables -w -t mangle -X KEENPROXY_UDP",
		"iptables -w -t nat -D PREROUTING -j KEENPROXY_DNS",
		"iptables -w -t nat -X KEENPROXY_TCP",
		"iptables -w -t mangle -X KEENPROXY_UDP",
		"iptables -w -t filter -X KEENPROXY_QUIC",
		"iptables -w -t filter -X KEENPROXY_DNS_GUARD",
	} {
		if !slices.Contains(runner.calls, want) {
			t.Errorf("missing %q in %q", want, runner.calls)
		}
	}
}
