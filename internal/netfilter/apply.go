package netfilter

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// Runner executes external commands and permits recording substitutes in tests.
type Runner interface {
	Run(ctx context.Context, stdin string, name string, args ...string) error
}

// ExecRunner executes host commands and preserves stderr in command errors.
type ExecRunner struct{}

// Run executes one firewall command, forwarding optional input and preserving stderr on failure.
func (ExecRunner) Run(ctx context.Context, stdin, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	// Keep option-parser diagnostics stable across router locales.
	cmd.Env = append(cmd.Environ(), "LC_ALL=C")
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			exit.Stderr = stderr.Bytes()
		}
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// Lister is a Runner that also returns a read-only command's output.
type Lister interface {
	Output(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Output runs a read-only firewall command and returns its stdout.
func (ExecRunner) Output(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(cmd.Environ(), "LC_ALL=C")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			exit.Stderr = stderr.Bytes()
		}
		return nil, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// Firewall installs and removes rules through iptables and, for plans with
// IPv6 enabled, ip6tables. Empty IPv6 commands leave IPv6 untouched.
type Firewall struct {
	Run        Runner
	IPTables   string // iptables executable name or path
	Restore    string // iptables-restore executable name or path
	IP6Tables  string // ip6tables executable name or path; "" disables IPv6
	Restore6   string // ip6tables-restore executable name or path
	NftCleanup string // optional native nft executable for atomic explicit cleanup
	// KeepIPv6OnError retains kernel interception when a native OpenWrt
	// replacement fails, including during a procd restart.
	KeepIPv6OnError bool
	// KernelIPv6 is a file present only with kernel IPv6; empty means
	// /proc/net/if_inet6.
	KernelIPv6 string
	// portForwardErr is the failure that made the last IPv4 operation
	// fall back to rules without the port-forward exemptions, typically a
	// missing conntrack match; nil once they install again.
	portForwardErr error
	// ipv6Err records the first IPv6 rule installation failure. From then
	// on every operation covers IPv4 only, so one missing IPv6 module never
	// takes IPv4 interception down with it. Callers serialize operations.
	ipv6Err error
	// block6On, block6Drop and block6Err are the state of Plan.Block6;
	// block6Failures and block6Next pace RetryBlock6 after failures.
	block6On, block6Drop bool
	block6Err            error
	block6Failures       int
	block6Next           time.Time
}

// NewFirewall resolves iptables commands through PATH and executes them on the host.
func NewFirewall() *Firewall {
	return &Firewall{Run: ExecRunner{}, IPTables: "iptables", Restore: "iptables-restore"}
}

// family is one address family's commands and the plan part it owns.
type family struct {
	iptables, restore string
	plan              Plan
}

// families returns IPv4 first, then IPv6 when the plan asks for it and the
// commands exist. Every operation applies to the families in this order.
func (f *Firewall) families(p Plan) []family {
	return f.planFamilies(p, false)
}

func (f *Firewall) planFamilies(p Plan, includeFailedIPv6 bool) []family {
	v4 := p.only(false)
	v4.noPortForward = f.portForwardErr != nil
	out := []family{{f.IPTables, f.Restore, v4}}
	if p.IPv6 && f.IPv6() && (includeFailedIPv6 || f.ipv6Err == nil) && f.kernelIPv6() {
		out = append(out, family{f.IP6Tables, f.Restore6, p.only(true)})
	}
	return out
}

// PortForwardFailure is the fixed failure class that keeps the IPv4
// port-forward exemptions off, or "" while they are installed.
func (f *Firewall) PortForwardFailure() string {
	if f == nil || f.portForwardErr == nil {
		return ""
	}
	return FailureClass(f.portForwardErr)
}

// IPv6 reports whether IPv6 commands are configured.
func (f *Firewall) IPv6() bool {
	return f != nil && f.IP6Tables != "" && f.Restore6 != ""
}

// IPv6Err returns the IPv6 installation failure that turned IPv6 off, or nil.
func (f *Firewall) IPv6Err() error {
	if f == nil {
		return nil
	}
	return f.ipv6Err
}

func (f *Firewall) kernelIPv6() bool {
	_, err := os.Stat(cmp.Or(f.KernelIPv6, "/proc/net/if_inet6"))
	return err == nil
}

// jumpRetryDelay lets firmware finish replacing tables before a family's
// rules are loaded again after an owned chain vanished during insertion.
var jumpRetryDelay = 250 * time.Millisecond

// each runs op for every family. A jump whose owned target disappeared
// between restore and insert (NDM rebuilt the table) reruns that family's op
// once after jumpRetryDelay. A guarded transition must preserve the IPv6
// policy on failure. Ordinary Apply can degrade to IPv4 and an IPv6 block.
func (f *Firewall) each(ctx context.Context, p Plan, guarded bool, op func(family) error) error {
	for _, fam := range f.planFamilies(p, guarded) {
		err := op(fam)
		if missingTarget(err) && sleep(ctx, jumpRetryDelay) {
			err = op(fam)
		}
		if err == nil {
			continue
		}
		if !fam.plan.v6 || guarded {
			return err
		}
		f.ipv6Err = err
		_ = f.remove(ctx, fam, fam.plan.Jumps())
	}
	return nil
}

// Apply loads owned chains and installs jumps idempotently, restoring rules
// after an NDM firewall rebuild when needed.
//
// IPv4 interception never depends on the conntrack match: when the rules
// fail in a way the match can cause, they load again without the
// port-forward exemptions; the first failure keeps them off for later
// operations and PortForwardFailure reports it. Every Apply tries the
// exemptions again. The rollback guard (ApplyProtected) needs conntrack on
// its own and has no such fallback.
func (f *Firewall) Apply(ctx context.Context, p Plan) error {
	f.portForwardErr = nil
	err := f.each(ctx, p, f.KeepIPv6OnError, func(fam family) error {
		err := f.load(ctx, fam)
		if err != nil && fam.plan.portForwardRules() && ctx.Err() == nil && conntrackSuspect(err) {
			fam.plan.noPortForward = true
			if f.load(ctx, fam) == nil {
				f.portForwardErr, err = err, nil
			}
		}
		return err
	})
	if err == nil {
		f.applyBlock6(ctx, p.Block6)
	}
	return err
}

// conntrackSuspect reports a rule-loading failure that a missing conntrack
// match can cause: the extension itself, a rule in a chain holding an
// exemption, or the commit of a table holding one (legacy restore without
// the kernel module).
func conntrackSuspect(err error) bool {
	switch FailureClass(err) {
	case "no_conntrack_match", "rule_failed:mangle/" + ChainUDP, "rule_failed:filter/" + ChainQUIC:
		return true
	}
	var restore *RestoreFailure
	return errors.As(err, &restore) && restore.Operation == "commit" &&
		(restore.Table == "mangle" || restore.Table == "filter")
}

// load restores one family's rules and installs its jumps.
func (f *Firewall) load(ctx context.Context, fam family) error {
	rules := fam.plan.Render()
	if strings.Contains(rules, " --ctstate DNAT ") {
		// Check the conntrack match before committing any table: legacy
		// restore can commit earlier tables before rejecting a later one.
		if err := f.restore(ctx, fam, rules, "--test"); err != nil {
			return fmt.Errorf("firewall rule preflight: %w", err)
		}
	}
	if err := f.restore(ctx, fam, rules); err != nil {
		return err
	}
	return f.installJumps(ctx, fam, fam.plan.Jumps())
}

// ApplyProtected assumes Protect has installed the rollback guard. It loads
// interception before changing the filter, which still drops traffic that
// would bypass the replacement plan. A failed jump check is a verification
// result so the caller can retry after a firmware rebuild.
func (f *Firewall) ApplyProtected(ctx context.Context, p Plan) (*CheckFailure, error) {
	err := f.each(ctx, p, f.KeepIPv6OnError, func(fam family) error {
		var rules strings.Builder
		fam.plan.renderPrerouting(&rules)
		if err := f.restore(ctx, fam, rules.String()); err != nil {
			return err
		}
		return f.installJumps(ctx, fam, fam.plan.preroutingJumps())
	})
	if err != nil {
		return nil, err
	}
	// The block is independent of the guard; install it before the check
	// that also covers its jumps.
	f.applyBlock6(ctx, p.Block6)
	if failure := f.check(ctx, p, f.KeepIPv6OnError); failure != nil {
		return failure, nil
	}
	return nil, f.each(ctx, p, f.KeepIPv6OnError, func(fam family) error {
		var rules strings.Builder
		fam.plan.renderFilter(&rules, true)
		return f.restore(ctx, fam, rules.String())
	})
}

// ReleaseProtection restores the ordinary filter and immediately verifies
// the entry jumps. Probe DNS first because another local resolver can receive
// queries as soon as the drops are removed if that jump has disappeared.
func (f *Firewall) ReleaseProtection(ctx context.Context, p Plan) (*CheckFailure, error) {
	err := f.each(ctx, p, f.KeepIPv6OnError, func(fam family) error {
		var rules strings.Builder
		fam.plan.renderFilter(&rules, false)
		return f.restore(ctx, fam, rules.String())
	})
	if err != nil {
		return nil, err
	}
	for _, fam := range f.planFamilies(p, f.KeepIPv6OnError) {
		jumps := fam.plan.Jumps()
		for i, j := range jumps {
			if j.To == ChainDNS {
				jumps[0], jumps[i] = j, jumps[0]
				break
			}
		}
		if failure := f.checkJumps(ctx, fam, jumps); failure != nil {
			return failure, nil
		}
	}
	if p.IPv6 && f.KeepIPv6OnError {
		f.ipv6Err = nil
	}
	return nil, nil
}

// Protect installs temporary drops in the normal filter chains. DNSListen
// is unset when the frontend is unavailable and cannot accept local DNS.
func (f *Firewall) Protect(ctx context.Context, p Plan) error {
	return f.each(ctx, p, f.KeepIPv6OnError, func(fam family) error {
		if err := f.restore(ctx, fam, fam.plan.renderProtection()); err != nil {
			return err
		}
		jumps := filterJumps()
		if err := f.installJumps(ctx, fam, jumps); err != nil {
			return err
		}
		if failure := f.checkJumps(ctx, fam, jumps); failure != nil {
			return errors.New(failure.Error)
		}
		return nil
	})
}

func (f *Firewall) restore(ctx context.Context, fam family, rules string, options ...string) error {
	wait := true
	err := f.Run.Run(ctx, rules, fam.restore, append([]string{"-w", "--noflush"}, options...)...)
	if restoreRejectsWait(err) {
		wait = false
		// Legacy restore rejects the option before reading or applying the plan.
		err = f.Run.Run(ctx, rules, fam.restore, append([]string{"--noflush"}, options...)...)
	}
	if err != nil {
		return describeRestoreFailure(err, rules, wait)
	}
	return nil
}

func (f *Firewall) installJumps(ctx context.Context, fam family, jumps []Jump) error {
	for _, j := range jumps {
		if f.Run.Run(ctx, "", fam.iptables, "-w", "-t", j.Table, "-C", j.From, "-j", j.To) == nil {
			continue
		}
		if err := f.Run.Run(ctx, "", fam.iptables, "-w", "-t", j.Table, "-I", j.From, "1", "-j", j.To); err != nil {
			return describeJumpInsertFailure(ctx, fam, j, err)
		}
	}
	return nil
}

// MissingJumpTarget is the reason for an insertion whose owned target chain
// no longer exists, which legacy iptables reports as "Couldn't load target".
const MissingJumpTarget = "missing_target"

// JumpInsertFailure describes the failing insertion, not the preceding probe.
type JumpInsertFailure struct {
	Jump
	Family   string // "ipv6" for ip6tables; empty for IPv4
	ExitCode int
	Reason   string
	Err      error
}

func (f *JumpInsertFailure) Error() string { return f.Err.Error() }
func (f *JumpInsertFailure) Unwrap() error { return f.Err }

func describeJumpInsertFailure(ctx context.Context, fam family, j Jump, err error) *JumpInsertFailure {
	code, reason := jumpCommandStatus(ctx, err)
	var exit *exec.ExitError
	if reason == "command_failed" && errors.As(err, &exit) && missingJumpTarget(exit.Stderr, j.To) {
		reason = MissingJumpTarget
	}
	failure := &JumpInsertFailure{Jump: j, ExitCode: code, Reason: reason, Err: err}
	if fam.plan.v6 {
		failure.Family = "ipv6"
	}
	return failure
}

func missingTarget(err error) bool {
	var insert *JumpInsertFailure
	return errors.As(err, &insert) && insert.Reason == MissingJumpTarget
}

// sleep waits for d and reports whether ctx is still live.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// missingJumpTarget matches the legacy and the nf_tables diagnostic for an
// absent target chain.
func missingJumpTarget(stderr []byte, target string) bool {
	return bytes.Contains(stderr, []byte("Couldn't load target `"+target+"':No such file or directory")) ||
		bytes.Contains(stderr, []byte("Chain '"+target+"' does not exist"))
}

func restoreRejectsWait(err error) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return false
	}
	firstLine, _, _ := bytes.Cut(exit.Stderr, []byte("\n"))
	// Match only the glibc and musl getopt diagnostics for the short -w option.
	return bytes.HasSuffix(firstLine, []byte(": invalid option -- 'w'")) ||
		bytes.HasSuffix(firstLine, []byte(": unrecognized option: w"))
}

// Detach removes only the exact owned entry jumps, leaving their chains and
// unrelated rules untouched. A missing jump is already detached.
// The IPv6 block is detached too, whatever the plan.
func (f *Firewall) Detach(ctx context.Context, p Plan) error {
	var errs []error
	for _, fam := range f.families(p) {
		errs = append(errs, f.detach(ctx, fam, fam.plan.Jumps()))
	}
	// The block has no state worth keeping: remove its chains as well, so
	// a plan without a block leaves none behind.
	errs = append(errs, f.removeBlock6(ctx))
	return errors.Join(errs...)
}

// HasHooks detects both complete and partial interception left by an earlier
// process. An inspection failure is distinct from verified absence.
func (f *Firewall) HasHooks(ctx context.Context) (bool, error) {
	p := Plan{Mode: model.InterceptTProxy, IPv6: true}
	for _, fam := range f.planFamilies(p, true) {
		for _, j := range fam.plan.Jumps() {
			err := f.Run.Run(ctx, "", fam.iptables, "-w", "-t", j.Table, "-C", j.From, "-j", j.To)
			if err == nil {
				return true, nil
			}
			if !jumpAbsent(err, j) {
				return false, err
			}
		}
	}
	return false, nil
}

func (f *Firewall) detach(ctx context.Context, fam family, jumps []Jump) error {
	var errs []error
	for i := len(jumps) - 1; i >= 0; i-- {
		j := jumps[i]
		for {
			err := f.Run.Run(ctx, "", fam.iptables, "-w", "-t", j.Table, "-D", j.From, "-j", j.To)
			if err == nil {
				continue // Remove duplicate jumps as well.
			}
			if !jumpAbsent(err, j) {
				errs = append(errs, err)
			}
			break
		}
	}
	return errors.Join(errs...)
}

func jumpAbsent(err error, j Jump) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return false
	}
	return bytes.Contains(exit.Stderr, []byte("Bad rule (does a matching rule exist in that chain?)")) ||
		bytes.Contains(exit.Stderr, []byte("No chain/target/match by that name.")) ||
		missingJumpTarget(exit.Stderr, j.To) ||
		// iptables and ip6tables name themselves before "table `nat'".
		bytes.Contains(exit.Stderr, []byte("table `"+j.Table+"': Table does not exist")) ||
		// ip6tables on a kernel without IPv6 has nothing to detach.
		bytes.Contains(exit.Stderr, []byte("Address family not supported"))
}

// ReconcileInterception removes obsolete entry jumps left by an interrupted
// mode change. Only unconditional jumps to KeenProxy's private chains are
// detached; the current plan's chains and other firewall rules are untouched.
func (f *Firewall) ReconcileInterception(ctx context.Context, p Plan) error {
	if p.IPv6 {
		if !f.IPv6() || !f.kernelIPv6() {
			return errors.New("cannot verify requested IPv6 interception without ip6tables and kernel IPv6")
		}
		if f.ipv6Err != nil {
			return fmt.Errorf("cannot verify requested IPv6 interception: %w", f.ipv6Err)
		}
	}
	if err := f.DetachObsoleteInterception(ctx, p, true); err != nil {
		return err
	}
	if failure := f.Check(ctx, p); failure != nil {
		return fmt.Errorf("verify reconciled interception: %s", failure.Error)
	}
	return nil
}

// DetachObsoleteInterception removes entry jumps outside the known plan.
// A terminal stop checks the families it owned, including those in receipts.
func (f *Firewall) DetachObsoleteInterception(ctx context.Context, p Plan, ipv6 bool) error {
	all := Plan{Mode: model.InterceptTProxy, IPv6: ipv6}
	for _, fam := range f.planFamilies(all, true) {
		var keep []Jump
		if !fam.plan.v6 || p.IPv6 {
			keep = p.only(fam.plan.v6).Jumps()
		}
		obsolete := slices.DeleteFunc(fam.plan.Jumps(), func(j Jump) bool {
			return slices.Contains(keep, j)
		})
		if err := f.detach(ctx, fam, obsolete); err != nil {
			return err
		}
	}
	return nil
}

// RemoveOwned cleans up after a dead daemon whose installed mode and
// families may differ from the saved configuration.
func (f *Firewall) RemoveOwned(ctx context.Context) error {
	return f.Remove(ctx, Plan{Mode: model.InterceptTProxy, IPv6: true})
}

// Remove stops a known plan. Dormant chains from a different mode do not
// belong to the running plan. The IPv6 block is removed independently.
func (f *Firewall) Remove(ctx context.Context, p Plan) error {
	if f.NftCleanup != "" {
		handled, err := f.removeNft(ctx, p)
		if handled || err != nil {
			return err
		}
	}
	var errs []error
	for _, fam := range f.planFamilies(p, true) {
		errs = append(errs, f.remove(ctx, fam, append(applyFenceJumps(), fam.plan.Jumps()...)))
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	return f.removeBlock6(ctx)
}

// RemovePrerouting retires obsolete interception chains on a mode change
// while keeping any rollback protection attached to the filter hooks.
func (f *Firewall) RemovePrerouting(ctx context.Context, p Plan) error {
	var errs []error
	for _, fam := range f.planFamilies(p, true) {
		errs = append(errs, f.remove(ctx, fam, fam.plan.preroutingJumps()))
	}
	return errors.Join(errs...)
}

// RetireIPv6Filter removes the old IPv6 interception filter after a verified
// handoff to a plan without IPv6 interception. The separate Block6 is retained.
func (f *Firewall) RetireIPv6Filter(ctx context.Context) error {
	if !f.IPv6() || !f.kernelIPv6() {
		return nil
	}
	return f.remove(ctx, family{iptables: f.IP6Tables}, filterJumps())
}

func (f *Firewall) remove(ctx context.Context, fam family, jumps []Jump) error {
	if err := f.detach(ctx, fam, jumps); err != nil {
		return err
	}
	return f.removeChains(ctx, fam, jumps)
}

func (f *Firewall) removeChains(ctx context.Context, fam family, jumps []Jump) error {
	var errs []error
	seen := map[string]bool{}
	for _, j := range jumps {
		key := j.Table + "/" + j.To
		if seen[key] {
			continue
		}
		seen[key] = true
		for _, action := range []string{"-F", "-X"} {
			if err := f.Run.Run(ctx, "", fam.iptables, "-w", "-t", j.Table, action, j.To); err != nil && !jumpAbsent(err, j) {
				errs = append(errs, err)
				break
			}
		}
	}
	return errors.Join(errs...)
}

// Healthy checks that all required jumps exist; owned chains without their
// entry jumps do not count as healthy.
func (f *Firewall) Healthy(ctx context.Context, p Plan) bool {
	return f.Check(ctx, p) == nil
}
