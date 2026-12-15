package netfilter

import (
	"context"
	"errors"
)

// CheckFailure identifies the first entry jump whose command failed.
// ExitCode is -1 when the command did not exit normally. Exit code 1 alone
// does not prove that a rule was removed; Error retains the command's evidence.
type CheckFailure struct {
	Family   string `json:"family,omitempty"` // "ipv6" for ip6tables; empty for IPv4
	Table    string `json:"table"`
	Chain    string `json:"chain"`
	Target   string `json:"target"`
	ExitCode int    `json:"exit_code"`
	Reason   string `json:"reason"`
	Error    string `json:"error,omitempty"`
}

// Check inspects required entry jumps and retains the first command failure.
// A nil result means every required jump passed at the time it was checked.
func (f *Firewall) Check(ctx context.Context, p Plan) *CheckFailure {
	return f.check(ctx, p, false)
}

func (f *Firewall) check(ctx context.Context, p Plan, includeFailedIPv6 bool) *CheckFailure {
	for _, fam := range f.planFamilies(p, includeFailedIPv6) {
		if failure := f.checkJumps(ctx, fam, fam.plan.Jumps()); failure != nil {
			return failure
		}
	}
	return f.checkBlock6(ctx, p)
}

func (f *Firewall) checkJumps(ctx context.Context, fam family, jumps []Jump) *CheckFailure {
	for _, j := range jumps {
		if err := f.Run.Run(ctx, "", fam.iptables, "-w", "-t", j.Table, "-C", j.From, "-j", j.To); err != nil {
			failure := failedCheck(ctx, j, err)
			if fam.plan.v6 {
				failure.Family = "ipv6"
			}
			return failure
		}
	}
	return nil
}

func failedCheck(ctx context.Context, j Jump, err error) *CheckFailure {
	code, reason := jumpCommandStatus(ctx, err)
	if reason == "command_failed" && code == 1 {
		reason = "check_failed"
	}
	return &CheckFailure{Table: j.Table, Chain: j.From, Target: j.To, ExitCode: code, Reason: reason, Error: err.Error()}
}

// jumpCommandStatus classifies a failed iptables jump command. ExitCode is -1
// when the command did not exit normally.
func jumpCommandStatus(ctx context.Context, err error) (exitCode int, reason string) {
	exitCode, reason = -1, "execution_failed"
	var exit interface{ ExitCode() int }
	if errors.As(err, &exit) && exit.ExitCode() >= 0 {
		exitCode, reason = exit.ExitCode(), "command_failed"
	}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		reason = "timeout"
	case errors.Is(ctx.Err(), context.Canceled), errors.Is(err, context.Canceled):
		reason = "canceled"
	}
	return exitCode, reason
}
