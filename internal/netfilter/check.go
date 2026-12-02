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
	for _, fam := range f.families(p) {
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
	failure := &CheckFailure{Table: j.Table, Chain: j.From, Target: j.To, ExitCode: -1, Reason: "execution_failed", Error: err.Error()}
	var exit interface{ ExitCode() int }
	if errors.As(err, &exit) && exit.ExitCode() >= 0 {
		failure.ExitCode = exit.ExitCode()
		failure.Reason = "command_failed"
		if failure.ExitCode == 1 {
			failure.Reason = "check_failed"
		}
	}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		failure.Reason = "timeout"
	case errors.Is(ctx.Err(), context.Canceled), errors.Is(err, context.Canceled):
		failure.Reason = "canceled"
	}
	return failure
}
