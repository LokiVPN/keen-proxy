package netfilter

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// IPv6 block chains in the ip6tables filter table.
const (
	ChainBlock6In     = "KEENPROXY_V6IN"     // INPUT: IPv6 DNS of blocked devices to the router
	ChainBlock6Fwd    = "KEENPROXY_V6FWD"    // FORWARD: IPv6 of blocked devices beyond the LAN
	chainBlock6DNS    = "KEENPROXY_V6DNS"    // rejects DNS and DNS over TLS
	chainBlock6Reject = "KEENPROXY_V6REJECT" // rejects everything but LAN destinations
)

// block6Chains is the declaration and removal order: referencing chains
// are flushed before the chains they reference are deleted.
var block6Chains = []string{ChainBlock6In, ChainBlock6Fwd, chainBlock6Reject, chainBlock6DNS}

// Block6Jumps are the IPv6 block's entry jumps in the ip6tables filter table.
var Block6Jumps = []Jump{{"filter", "INPUT", ChainBlock6In}, {"filter", "FORWARD", ChainBlock6Fwd}}

// Block6 rejects IPv6 beyond the LAN and IPv6 DNS for devices that use the
// VPN while IPv6 is not intercepted, so they fall back to IPv4, which is.
// REJECT (not DROP) lets Happy Eyeballs and resolvers switch at once.
// Devices are matched by MAC because IPv6 privacy addresses change, network
// policies by the LAN interface. The router's own addresses (except DNS),
// LAN prefixes, link-local and multicast, so ND, RA and DHCPv6, stay open.
type Block6 struct {
	LAN string
	// MACs are devices whose own policy uses the VPN.
	MACs []string
	// Exempt are devices that keep IPv6 although Network blocks the LAN:
	// off devices and devices outside every VPN policy.
	Exempt []string
	// Network tells that a network policy uses the VPN: every other device
	// on the LAN interface is blocked.
	Network bool
	// Allowed are LAN destinations: DefaultBypass6 and the LAN prefixes.
	Allowed []netip.Prefix
}

// render builds ip6tables-restore input; reject false falls back to DROP
// for firmware without the REJECT target.
func (b Block6) render(reject bool) string {
	var s strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&s, format+"\n", a...) }
	deny := func(proto string) string {
		switch {
		case !reject:
			return "DROP"
		case proto == "tcp":
			return "REJECT --reject-with tcp-reset"
		}
		return "REJECT --reject-with icmp6-adm-prohibited"
	}
	w("*filter")
	for _, chain := range block6Chains {
		w(":%s - [0:0]", chain)
	}
	for _, proto := range []string{"udp", "tcp"} {
		for _, port := range []int{53, 853} {
			w("-A %s -p %s -m %s --dport %d -j %s", chainBlock6DNS, proto, proto, port, deny(proto))
		}
	}
	w("-A %s -j %s", chainBlock6Reject, chainBlock6DNS)
	for _, dst := range b.Allowed {
		w("-A %s -d %s -j RETURN", chainBlock6Reject, dst)
	}
	w("-A %s -p tcp -j %s", chainBlock6Reject, deny("tcp"))
	w("-A %s -j %s", chainBlock6Reject, deny(""))
	// INPUT only rejects DNS: other traffic to the router stays open.
	for _, hook := range [][2]string{{ChainBlock6In, chainBlock6DNS}, {ChainBlock6Fwd, chainBlock6Reject}} {
		chain, target := hook[0], hook[1]
		for _, mac := range b.Exempt {
			w("-A %s -m mac --mac-source %s -j RETURN", chain, mac)
		}
		for _, mac := range b.MACs {
			w("-A %s -m mac --mac-source %s -j %s", chain, mac, target)
		}
		if b.Network {
			w("-A %s -i %s -j %s", chain, b.LAN, target)
		}
	}
	w("COMMIT")
	return s.String()
}

// Block6Status reports the IPv6 block of the last applied plan: on while
// installed, drop when DROP replaces a missing REJECT target, and why the
// last installation failed.
func (f *Firewall) Block6Status() (on, drop bool, err error) {
	return f.block6On, f.block6Drop, f.block6Err
}

// family6 runs ip6tables regardless of an IPv6 interception failure: the
// block is what remains when interception cannot be installed.
func (f *Firewall) family6() family {
	return family{f.IP6Tables, f.Restore6, Plan{v6: true}}
}

// applyBlock6 installs b, or retires the block when b is nil. A failure
// never fails interception; Block6Status reports it, and RetryBlock6 or the
// next apply retries.
func (f *Firewall) applyBlock6(ctx context.Context, b *Block6) {
	if b == nil {
		if f.block6On {
			_ = f.removeBlock6(ctx)
		}
		f.block6On, f.block6Drop, f.block6Err, f.block6Failures = false, false, nil, 0
		return
	}
	f.block6Err = f.installBlock6(ctx, *b)
	f.block6On = f.block6Err == nil
	if f.block6On {
		f.block6Failures = 0
		return
	}
	f.block6Next = time.Now().Add(block6Backoff(f.block6Failures))
	f.block6Failures++
}

// block6Backoff is the wait before the retry after n earlier consecutive
// failures: none after the first, which is usually xtables lock contention
// during a firmware rebuild, then 5 s doubling up to 10 min.
func block6Backoff(n int) time.Duration {
	switch {
	case n == 0:
		return 0
	case n > 7:
		return 10 * time.Minute
	}
	return min(5*time.Second<<(n-1), 10*time.Minute)
}

// RetryBlock6 reinstalls the IPv6 block of p when its last installation
// failed and the backoff has elapsed. It reports whether it tried, so the
// caller can publish the new status. Callers serialize it with Apply.
func (f *Firewall) RetryBlock6(ctx context.Context, p Plan) bool {
	if p.Block6 == nil || f.block6On || f.block6Err == nil || time.Now().Before(f.block6Next) {
		return false
	}
	f.applyBlock6(ctx, p.Block6)
	return true
}

func (f *Firewall) installBlock6(ctx context.Context, b Block6) error {
	switch {
	case !f.IPv6():
		return ErrNoIP6Tables
	case !f.kernelIPv6():
		return ErrNoKernelIPv6
	}
	fam := f.family6()
	f.block6Drop = false
	err := f.restore(ctx, fam, b.render(true))
	if FailureClass(err) == FailNoReject {
		f.block6Drop = true
		err = f.restore(ctx, fam, b.render(false))
	}
	if err == nil {
		err = f.headJumps(ctx, fam, Block6Jumps)
	}
	if err != nil {
		_ = f.removeBlock6(ctx)
	}
	return err
}

// removeBlock6 detaches the block and deletes its chains when ip6tables
// and kernel IPv6 exist, whatever the plan: a crashed daemon may have left it.
func (f *Firewall) removeBlock6(ctx context.Context) error {
	if !f.IPv6() || !f.kernelIPv6() {
		return nil
	}
	fam := f.family6()
	_ = f.detach(ctx, fam, Block6Jumps) // as in remove: a jump may be absent
	f.block6On = false
	var err error
	for _, op := range []string{"-F", "-X"} {
		for _, chain := range block6Chains {
			if e := f.Run.Run(ctx, "", fam.iptables, "-w", "-t", "filter", op, chain); e != nil && op == "-X" && !chainAbsent(e) {
				err = errors.Join(err, e)
			}
		}
	}
	return err
}

// checkBlock6 verifies that the entry jumps of an installed block are the
// first rules of their hooks. A failed installation is not a missing jump:
// RetryBlock6 retries it with backoff instead of a full repair.
func (f *Firewall) checkBlock6(ctx context.Context, p Plan) *CheckFailure {
	if p.Block6 == nil || !f.block6On {
		return nil
	}
	fam := f.family6()
	if failure := f.checkJumps(ctx, fam, Block6Jumps); failure != nil {
		return failure
	}
	for _, j := range Block6Jumps {
		first, err := f.firstJump(ctx, fam, j)
		if err != nil {
			failure := failedCheck(ctx, j, err)
			failure.Family = "ipv6"
			return failure
		}
		if !first {
			return &CheckFailure{Family: "ipv6", Table: j.Table, Chain: j.From, Target: j.To, Reason: ReasonNotFirst}
		}
	}
	return nil
}

// ReasonNotFirst is the CheckFailure reason for a block jump that another
// rule, such as a firmware ACCEPT inserted at the head, now precedes.
const ReasonNotFirst = "not_first"

// headJumps makes each jump the first rule of its hook, moving it when
// firmware inserted rules above it, so no earlier ACCEPT bypasses the block.
func (f *Firewall) headJumps(ctx context.Context, fam family, jumps []Jump) error {
	for _, j := range jumps {
		if first, err := f.firstJump(ctx, fam, j); err == nil && first {
			continue
		}
		_ = f.detach(ctx, fam, []Jump{j}) // the jump may be absent
		if err := f.Run.Run(ctx, "", fam.iptables, "-w", "-t", j.Table, "-I", j.From, "1", "-j", j.To); err != nil {
			return err
		}
	}
	return nil
}

// firstJump reports whether j is the first rule of its hook. A runner that
// cannot list rules only proves that the jump exists.
func (f *Firewall) firstJump(ctx context.Context, fam family, j Jump) (bool, error) {
	lister, ok := f.Run.(Lister)
	if !ok {
		return f.Run.Run(ctx, "", fam.iptables, "-w", "-t", j.Table, "-C", j.From, "-j", j.To) == nil, nil
	}
	out, err := lister.Output(ctx, fam.iptables, "-w", "-t", j.Table, "-S", j.From)
	if err != nil {
		return false, err
	}
	for line := range strings.Lines(string(out)) {
		if strings.HasPrefix(line, "-A ") {
			return strings.TrimSpace(line) == "-A "+j.From+" -j "+j.To, nil
		}
	}
	return false, nil
}

func chainAbsent(err error) bool {
	return strings.Contains(err.Error(), "No chain/target/match by that name") ||
		strings.Contains(err.Error(), "Address family not supported")
}
