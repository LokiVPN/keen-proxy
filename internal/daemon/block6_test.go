package daemon

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

// blockRunner accepts every command except deleting an absent jump, can fail
// the ip6tables jump checks and can reject the IPv6 interception plan while
// the probe and the IPv6 block still load.
type blockRunner struct {
	ip6Runner
	rejectPlan6 bool
	lockBlock6  int // block installations that meet xtables lock contention
}

func (r *blockRunner) Run(ctx context.Context, input string, name string, args ...string) error {
	if slices.Contains(args, "-D") {
		r.calls = append(r.calls, name+" "+strings.Join(args, " "))
		return errors.New("Bad rule (does a matching rule exist in that chain?)")
	}
	if r.rejectPlan6 && name == "ip6tables-restore" && strings.Contains(input, "KEENPROXY_") && !strings.Contains(input, netfilter.ChainBlock6In) {
		return errors.New("ip6tables-restore: line 9 failed")
	}
	if r.lockBlock6 > 0 && name == "ip6tables-restore" && strings.Contains(input, netfilter.ChainBlock6In) {
		r.lockBlock6--
		return errors.New("Another app is currently holding the xtables lock. Perhaps you want to use the -w option?")
	}
	return r.ip6Runner.Run(ctx, input, name, args...)
}

// installForTest compiles and installs the daemon's plan as Apply does.
func installForTest(t *testing.T, d *Daemon) {
	t.Helper()
	d.setFirewallPlan(compileForTest(t, d).Plan)
	if err := d.installFirewall(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestKeeneticBlocksIPv6ForVPNDevicesByDefault(t *testing.T) {
	runner := &blockRunner{}
	d := ipv6Daemon(t, runner, "ip6tables")
	d.opt.OpenWrt = false // auto leaves IPv6 interception off
	installForTest(t, d)
	b := d.plan.Block6
	if d.plan.IPv6 || b == nil || !b.Network || !slices.Equal(b.MACs, []string{"02:00:00:00:00:10"}) ||
		!slices.Contains(b.Allowed, netip.MustParsePrefix("2001:db8:1::/64")) {
		t.Fatalf("plan IPv6 %v, block %+v", d.plan.IPv6, b)
	}
	if !slices.Contains(runner.calls, "ip6tables -w -t filter -C FORWARD -j KEENPROXY_V6FWD") {
		t.Errorf("block not installed: %q", runner.calls)
	}
	st := d.Status(t.Context())
	if st.IPv6 != IPv6Off || st.IPv6Detail.Block != BlockOn {
		t.Errorf("status %+v", st.IPv6Detail)
	}

	// The watchdog sees a removed block jump.
	runner.failCheck6 = true
	if st := d.Status(t.Context()); st.IPv6Detail.Block != BlockDegraded || !netfilter.KnownFailureClass(st.IPv6Detail.BlockFailure) {
		t.Errorf("degraded status %+v", st.IPv6Detail)
	}
	runner.failCheck6 = false

	// The owner's opt-out retires the block.
	d.cfg.Intercept.IPv6Block = model.IPv6Off
	installForTest(t, d)
	if d.plan.Block6 != nil || !slices.Contains(runner.calls, "ip6tables -w -t filter -X KEENPROXY_V6REJECT") {
		t.Errorf("block kept after ipv6_block: off; calls %q", runner.calls)
	}
	if st := d.Status(t.Context()); st.IPv6Detail.Block != BlockOff {
		t.Errorf("status %+v", st.IPv6Detail)
	}
	var blocks []string
	for _, a := range ipv6Audits(d) {
		blocks = append(blocks, a.Block)
	}
	if !slices.Equal(blocks, []string{BlockOn, BlockDegraded, BlockOff}) {
		t.Errorf("journaled block states %q", blocks)
	}
}

func TestIPv6InterceptionFailureFallsBackToTheBlock(t *testing.T) {
	d := ipv6Daemon(t, &blockRunner{rejectPlan6: true}, "ip6tables")
	installForTest(t, d)
	if d.plan.IPv6 || d.plan.Block6 == nil {
		t.Fatalf("plan IPv6 %v, block %+v", d.plan.IPv6, d.plan.Block6)
	}
	st := d.Status(t.Context())
	if st.IPv6 != IPv6Unavailable || st.IPv6Detail.Block != BlockOn || st.IPv6Detail.Failure == "" {
		t.Errorf("status %+v", st.IPv6Detail)
	}
}

func TestInterceptedIPv6IsNotBlocked(t *testing.T) {
	d := ipv6Daemon(t, &blockRunner{}, "ip6tables") // OpenWrt intercepts IPv6
	installForTest(t, d)
	if !d.plan.IPv6 || d.plan.Block6 != nil {
		t.Fatalf("plan IPv6 %v, block %+v", d.plan.IPv6, d.plan.Block6)
	}
	if st := d.Status(t.Context()); st.IPv6Detail.Block != "" {
		t.Errorf("status %+v", st.IPv6Detail)
	}
}

func TestFirewallHookRetriesAFailedBlock(t *testing.T) {
	runner := &blockRunner{lockBlock6: 1}
	d := ipv6Daemon(t, runner, "ip6tables")
	d.opt.OpenWrt = false
	installForTest(t, d)
	if st := d.Status(t.Context()); st.IPv6Detail.Block != BlockFailed || st.IPv6Detail.BlockFailure != netfilter.FailRestore {
		t.Fatalf("status %+v, want the lock failure", st.IPv6Detail)
	}
	// The firmware hook retries without waiting for the next Apply.
	d.checkFirewall(t.Context(), "netfilter_hook")
	if st := d.Status(t.Context()); st.IPv6Detail.Block != BlockOn {
		t.Errorf("status %+v after the hook", st.IPv6Detail)
	}
	var blocks []string
	for _, a := range ipv6Audits(d) {
		blocks = append(blocks, a.Block)
	}
	if !slices.Equal(blocks, []string{BlockFailed, BlockOn}) {
		t.Errorf("journaled block states %q", blocks)
	}
}

func TestRepairFallsBackToTheBlock(t *testing.T) {
	runner := &blockRunner{}
	d := ipv6Daemon(t, runner, "ip6tables") // OpenWrt intercepts IPv6
	installForTest(t, d)
	if !d.plan.IPv6 || d.plan.Block6 != nil {
		t.Fatalf("plan IPv6 %v, block %+v", d.plan.IPv6, d.plan.Block6)
	}
	// IPv6 interception fails while the watchdog repairs the rules.
	runner.rejectPlan6, d.planPending = true, true
	d.checkFirewall(t.Context(), "watchdog")
	if d.plan.IPv6 || d.plan.Block6 == nil {
		t.Fatalf("plan IPv6 %v, block %+v after the failed repair", d.plan.IPv6, d.plan.Block6)
	}
	if st := d.Status(t.Context()); st.IPv6 != IPv6Unavailable || st.IPv6Detail.Block != BlockOn {
		t.Errorf("status %+v", st.IPv6Detail)
	}
}
