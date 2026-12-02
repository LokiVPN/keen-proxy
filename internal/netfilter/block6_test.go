package netfilter

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func testBlock6() *Block6 {
	return &Block6{
		LAN: "br0", MACs: []string{"02:00:00:00:00:10"}, Exempt: []string{"aa:bb:cc:dd:ee:01"}, Network: true,
		Allowed: []netip.Prefix{netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("2001:db8:7::/64")},
	}
}

func TestRenderBlock6(t *testing.T) {
	want := `*filter
:KEENPROXY_V6IN - [0:0]
:KEENPROXY_V6FWD - [0:0]
:KEENPROXY_V6REJECT - [0:0]
:KEENPROXY_V6DNS - [0:0]
-A KEENPROXY_V6DNS -p udp -m udp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited
-A KEENPROXY_V6DNS -p udp -m udp --dport 853 -j REJECT --reject-with icmp6-adm-prohibited
-A KEENPROXY_V6DNS -p tcp -m tcp --dport 53 -j REJECT --reject-with tcp-reset
-A KEENPROXY_V6DNS -p tcp -m tcp --dport 853 -j REJECT --reject-with tcp-reset
-A KEENPROXY_V6REJECT -j KEENPROXY_V6DNS
-A KEENPROXY_V6REJECT -d fe80::/10 -j RETURN
-A KEENPROXY_V6REJECT -d 2001:db8:7::/64 -j RETURN
-A KEENPROXY_V6REJECT -p tcp -j REJECT --reject-with tcp-reset
-A KEENPROXY_V6REJECT -j REJECT --reject-with icmp6-adm-prohibited
-A KEENPROXY_V6IN -m mac --mac-source aa:bb:cc:dd:ee:01 -j RETURN
-A KEENPROXY_V6IN -m mac --mac-source 02:00:00:00:00:10 -j KEENPROXY_V6DNS
-A KEENPROXY_V6IN -i br0 -j KEENPROXY_V6DNS
-A KEENPROXY_V6FWD -m mac --mac-source aa:bb:cc:dd:ee:01 -j RETURN
-A KEENPROXY_V6FWD -m mac --mac-source 02:00:00:00:00:10 -j KEENPROXY_V6REJECT
-A KEENPROXY_V6FWD -i br0 -j KEENPROXY_V6REJECT
COMMIT
`
	if got := testBlock6().render(true); got != want {
		t.Errorf("render =\n%s\nwant\n%s", got, want)
	}
	if got := testBlock6().render(false); strings.Contains(got, "REJECT --") || !strings.Contains(got, "-A KEENPROXY_V6REJECT -j DROP") {
		t.Errorf("DROP fallback =\n%s", got)
	}
}

// blockPlan blocks IPv6 without intercepting it.
func blockPlan() Plan {
	p := testPlan(model.InterceptRedirect)
	p.Block6 = testBlock6()
	return p
}

func TestApplyInstallsAndRemovesBlock6(t *testing.T) {
	r := &fakeRunner{deleted: map[string]int{}, missing: map[string]bool{"filter/INPUT/KEENPROXY_V6IN": true, "filter/FORWARD/KEENPROXY_V6FWD": true}}
	f := dualFirewall(t, r)
	if err := f.Apply(t.Context(), blockPlan()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ip6tables-restore -w --noflush <stdin>",
		"ip6tables -w -t filter -I INPUT 1 -j KEENPROXY_V6IN",
		"ip6tables -w -t filter -I FORWARD 1 -j KEENPROXY_V6FWD",
	} {
		if !slices.Contains(r.calls, want) {
			t.Errorf("calls %q lack %q", r.calls, want)
		}
	}
	if on, drop, err := f.Block6Status(); !on || drop || err != nil {
		t.Errorf("status = %v %v %v", on, drop, err)
	}
	// The installed block's jumps are part of the health check.
	if failure := f.Check(t.Context(), blockPlan()); failure == nil || failure.Family != "ipv6" || failure.Target != ChainBlock6In {
		t.Errorf("Check = %+v, want the missing IPv6 block jump", failure)
	}
	// A plan without the block retires it.
	r.calls = nil
	if err := f.Apply(t.Context(), testPlan(model.InterceptRedirect)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ip6tables -w -t filter -D FORWARD -j KEENPROXY_V6FWD", "ip6tables -w -t filter -X KEENPROXY_V6DNS"} {
		if !slices.Contains(r.calls, want) {
			t.Errorf("calls %q lack %q", r.calls, want)
		}
	}
	if on, _, _ := f.Block6Status(); on {
		t.Error("block still reported after its removal")
	}
}

// noReject6 has no ip6tables REJECT target.
type noReject6 struct{ *fakeRunner }

func (r noReject6) Run(ctx context.Context, stdin, name string, args ...string) error {
	if name == "ip6tables-restore" && strings.Contains(stdin, "-j REJECT") {
		return errors.New("ip6tables-restore: Couldn't load target `REJECT':No such file or directory")
	}
	return r.fakeRunner.Run(ctx, stdin, name, args...)
}

func TestBlock6FallsBackToDrop(t *testing.T) {
	f := dualFirewall(t, noReject6{&fakeRunner{deleted: map[string]int{}}})
	if err := f.Apply(t.Context(), blockPlan()); err != nil {
		t.Fatal(err)
	}
	if on, drop, err := f.Block6Status(); !on || !drop || err != nil {
		t.Errorf("status = %v %v %v, want DROP in place of REJECT", on, drop, err)
	}
}

// noMAC6 has no ip6tables mac match.
type noMAC6 struct{ *fakeRunner }

func (r noMAC6) Run(ctx context.Context, stdin, name string, args ...string) error {
	if name == "ip6tables-restore" && strings.Contains(stdin, "-m mac") {
		return errors.New("ip6tables-restore: Couldn't load match `mac':No such file or directory")
	}
	return r.fakeRunner.Run(ctx, stdin, name, args...)
}

func TestBlock6FailureKeepsInterception(t *testing.T) {
	r := &fakeRunner{deleted: map[string]int{}}
	f := dualFirewall(t, noMAC6{r})
	if err := f.Apply(t.Context(), blockPlan()); err != nil {
		t.Fatalf("a failed IPv6 block broke IPv4 interception: %v", err)
	}
	on, _, err := f.Block6Status()
	if on || FailureClass(err) != "no_mac_match" {
		t.Errorf("status = %v %v, want class no_mac_match", on, err)
	}
	if f.Check(t.Context(), blockPlan()) != nil {
		t.Error("a block that failed to install must not fail the health check")
	}
	if f := dualFirewall(t, r); func() bool {
		f.IP6Tables = ""
		f.Apply(t.Context(), blockPlan())
		_, _, err := f.Block6Status()
		return FailureClass(err) != FailNoIP6Tables
	}() {
		t.Error("missing ip6tables must be reported as no_ip6tables")
	}
}

func TestRemoveAndDetachCoverBlock6(t *testing.T) {
	r := &fakeRunner{deleted: map[string]int{}}
	f := dualFirewall(t, r)
	if err := f.Remove(t.Context(), Plan{Mode: model.InterceptTProxy, IPv6: true}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ip6tables -w -t filter -D INPUT -j KEENPROXY_V6IN", "ip6tables -w -t filter -F KEENPROXY_V6IN", "ip6tables -w -t filter -X KEENPROXY_V6REJECT"} {
		if !slices.Contains(r.calls, want) {
			t.Errorf("Remove calls %q lack %q", r.calls, want)
		}
	}
	r.calls = nil
	_ = f.Detach(t.Context(), Plan{Mode: model.InterceptTProxy}) // the fake reports the third -D as failed
	if !slices.Contains(r.calls, "ip6tables -w -t filter -D FORWARD -j KEENPROXY_V6FWD") {
		t.Errorf("Detach calls %q lack the block jump", r.calls)
	}
}

func TestBlock6FailureClassesAreKnown(t *testing.T) {
	for _, class := range []string{"no_mac_match", "rule_failed:filter/KEENPROXY_V6FWD", JumpMissing + "filter/KEENPROXY_V6IN"} {
		if !KnownFailureClass(class) {
			t.Errorf("%s is not a known class", class)
		}
	}
}

// The guarded install checks the block's jumps, so it must reinstall a
// removed block before that check rather than fail verification forever.
func TestProtectedApplyRestoresBlock6BeforeItsCheck(t *testing.T) {
	r := &block6Jumps{fakeRunner: &fakeRunner{deleted: map[string]int{}}}
	f := dualFirewall(t, r)
	if err := f.Apply(t.Context(), blockPlan()); err != nil {
		t.Fatal(err)
	}
	r.removed = true // a firmware rebuild deleted the block's jumps
	if failure, err := f.ApplyProtected(t.Context(), blockPlan()); failure != nil || err != nil {
		t.Errorf("ApplyProtected = %+v, %v", failure, err)
	}
}

// block6Jumps fails the block's jump checks while removed is set and
// restores them on insertion.
type block6Jumps struct {
	*fakeRunner
	removed bool
}

func (r *block6Jumps) Run(ctx context.Context, stdin, name string, args ...string) error {
	if name == "ip6tables" && slices.Contains(args, "KEENPROXY_V6IN") {
		switch {
		case slices.Contains(args, "-I"):
			r.removed = false
		case slices.Contains(args, "-C") && r.removed:
			return errors.New("rule missing")
		}
	}
	return r.fakeRunner.Run(ctx, stdin, name, args...)
}

// chainRunner keeps entry jumps in order per command, table and chain, and
// lists them like iptables -S. lockFails ip6tables-restore calls fail with
// xtables lock contention.
type chainRunner struct {
	calls     []string
	rules     map[string][]string
	lockFails int
}

func (r *chainRunner) Run(_ context.Context, _ string, name string, args ...string) error {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	if name == "ip6tables-restore" && r.lockFails > 0 {
		r.lockFails--
		return errors.New("Another app is currently holding the xtables lock. Perhaps you want to use the -w option?")
	}
	if len(args) < 5 || args[1] != "-t" {
		return nil
	}
	key, target := name+"/"+args[2]+"/"+args[4], args[len(args)-1]
	switch i := slices.Index(r.rules[key], target); args[3] {
	case "-C", "-D":
		if i < 0 {
			return errors.New("Bad rule (does a matching rule exist in that chain?)")
		}
		if args[3] == "-D" {
			r.rules[key] = slices.Delete(r.rules[key], i, i+1)
		}
	case "-I":
		r.rules[key] = slices.Insert(r.rules[key], 0, target)
	}
	return nil
}

func (r *chainRunner) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	chain := args[len(args)-1]
	out := "-P " + chain + " ACCEPT\n"
	for _, target := range r.rules[name+"/"+args[2]+"/"+chain] {
		out += "-A " + chain + " -j " + target + "\n"
	}
	return []byte(out), nil
}

func TestBlock6RetriesWithBackoff(t *testing.T) {
	r := &chainRunner{rules: map[string][]string{}, lockFails: 2}
	f := dualFirewall(t, r)
	p := blockPlan()
	if err := f.Apply(t.Context(), p); err != nil {
		t.Fatalf("a block failure must not fail interception: %v", err)
	}
	if on, _, err := f.Block6Status(); on || FailureClass(err) != FailRestore {
		t.Fatalf("status = %v %v, want the lock failure", on, err)
	}
	if f.Check(t.Context(), p) != nil {
		t.Error("a failed block must be retried, not repaired as a missing jump")
	}
	// The first retry runs at once and meets the lock again; the next waits.
	if !f.RetryBlock6(t.Context(), p) || f.RetryBlock6(t.Context(), p) {
		t.Fatal("want one immediate retry, then backoff")
	}
	f.block6Next = time.Now().Add(-time.Second)
	if !f.RetryBlock6(t.Context(), p) {
		t.Fatal("no retry after the backoff")
	}
	if on, _, err := f.Block6Status(); !on || err != nil || f.Check(t.Context(), p) != nil {
		t.Errorf("status = %v %v after the lock was released", on, err)
	}
	if f.RetryBlock6(t.Context(), p) {
		t.Error("retried an installed block")
	}
	for n, want := range map[int]time.Duration{0: 0, 1: 5 * time.Second, 2: 10 * time.Second, 8: 10 * time.Minute, 60: 10 * time.Minute} {
		if got := block6Backoff(n); got != want {
			t.Errorf("block6Backoff(%d) = %v, want %v", n, got, want)
		}
	}
}

func TestBlock6JumpsStayFirst(t *testing.T) {
	r := &chainRunner{rules: map[string][]string{}}
	f := dualFirewall(t, r)
	p := blockPlan()
	if err := f.Apply(t.Context(), p); err != nil || f.Check(t.Context(), p) != nil {
		t.Fatalf("Apply = %v, Check = %+v", err, f.Check(t.Context(), p))
	}
	// Firmware inserts its own rule above the block.
	fwd := "ip6tables/filter/FORWARD"
	r.rules[fwd] = slices.Insert(r.rules[fwd], 0, "_NDM_SL_FORWARD")
	failure := f.Check(t.Context(), p)
	if failure == nil || failure.Reason != ReasonNotFirst || failure.Family != "ipv6" || failure.Target != ChainBlock6Fwd {
		t.Fatalf("Check = %+v, want the block jump that is no longer first", failure)
	}
	if err := f.Apply(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	if got := r.rules[fwd]; !slices.Equal(got, []string{ChainBlock6Fwd, "_NDM_SL_FORWARD"}) {
		t.Errorf("FORWARD = %v, want the block jump first and the firmware rule kept", got)
	}
	if failure := f.Check(t.Context(), p); failure != nil {
		t.Errorf("Check after repair = %+v", failure)
	}
}
