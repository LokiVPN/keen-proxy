package netfilter

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// vanishingTarget fails the first left insertions of the QUIC jump for one
// command with the real legacy diagnostic for a chain removed after restore.
type vanishingTarget struct {
	*fakeRunner
	cmd  string
	left int
	nft  bool // iptables-nft reports the absent chain differently
}

func (r *vanishingTarget) Run(ctx context.Context, stdin, name string, args ...string) error {
	err := r.fakeRunner.Run(ctx, stdin, name, args...)
	if name == r.cmd && slices.Contains(args, "-I") && args[len(args)-1] == ChainQUIC && r.left > 0 {
		r.left--
		message := "echo \"iptables v1.8.9 (legacy): Couldn't load target \\`KEENPROXY_QUIC':No such file or directory\" >&2; exit 2"
		if r.nft {
			message = "echo \"iptables v1.8.9 (nf_tables): Chain 'KEENPROXY_QUIC' does not exist\" >&2; exit 2"
		}
		return ExecRunner{}.Run(ctx, "", "sh", "-c", message)
	}
	return err
}

func TestApplyRetriesWhenJumpTargetDisappears(t *testing.T) {
	saved := jumpRetryDelay
	jumpRetryDelay = 0
	t.Cleanup(func() { jumpRetryDelay = saved })
	for _, tc := range []struct {
		name, cmd, family string
		left              int
		nft               bool
	}{
		{"ipv4 transient", "iptables", "", 1, false},
		{"ipv4 persistent", "iptables", "", 2, false},
		{"ipv6 transient", "ip6tables", "ipv6", 1, false},
		{"ipv6 persistent", "ip6tables", "ipv6", 2, false},
		{"ipv4 nft transient", "iptables", "", 1, true},
		{"ipv4 nft persistent", "iptables", "", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &vanishingTarget{cmd: tc.cmd, left: tc.left, nft: tc.nft, fakeRunner: &fakeRunner{
				deleted: map[string]int{},
				missing: map[string]bool{"filter/FORWARD/" + ChainQUIC: true},
			}}
			f := dualFirewall(t, r)
			err := f.Apply(t.Context(), dualPlan(model.InterceptTProxy))
			if r.left != 0 {
				t.Fatalf("insertion was not retried: %d failures left", r.left)
			}
			if tc.left == 1 {
				if err != nil || f.IPv6Err() != nil {
					t.Fatalf("transient removal not recovered: err=%v ipv6=%v", err, f.IPv6Err())
				}
				return
			}
			got := err
			if tc.family == "ipv6" {
				// IPv4 interception stands; IPv6 is turned off as for any IPv6 failure.
				if err != nil {
					t.Fatalf("IPv6 failure broke IPv4: %v", err)
				}
				got = f.IPv6Err()
			}
			var insert *JumpInsertFailure
			if !errors.As(got, &insert) {
				t.Fatalf("want insertion failure, got %v", got)
			}
			want := JumpInsertFailure{Jump: Jump{"filter", "FORWARD", ChainQUIC}, Family: tc.family, ExitCode: 2, Reason: MissingJumpTarget}
			insert.Err = nil
			if *insert != want {
				t.Fatalf("insertion failure = %+v, want %+v", *insert, want)
			}
		})
	}
}
