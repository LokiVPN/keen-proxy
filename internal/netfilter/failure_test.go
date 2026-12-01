package netfilter

import (
	"errors"
	"fmt"
	"testing"
)

func TestFailureClassNamesTheMissingPiece(t *testing.T) {
	restore := func(stderr string, line int) error {
		f := &RestoreFailure{Err: errors.New("ip6tables-restore --noflush: exit status 2: " + stderr), Line: line}
		if line > 0 {
			f.Table, f.Operation, f.Chain, f.Target = "mangle", "append_rule", "KPPROBE6_UDP", "TPROXY"
		}
		return fmt.Errorf("%w without nat: %w", ErrIPv6Targets, f)
	}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{ErrNoIP6Tables, FailNoIP6Tables},
		{fmt.Errorf("probe: %w", ErrNoKernelIPv6), FailNoKernelIPv6},
		{errors.New("ip6tables v1.8.9 (legacy): can't initialize ip6tables table `nat': Table does not exist (do you need to insmod?)"), FailNoNATTable},
		{restore("ip6tables-restore: unable to initialize table 'mangle'\nError occurred at line: 1", 0), FailNoMangle},
		{restore("ip6tables-restore v1.8.9 (legacy): Couldn't load target `TPROXY':No such file or directory\nError occurred at line: 3", 3), FailNoTProxy},
		{restore("Couldn't load match `addrtype':No such file or directory", 0), "no_addrtype_match"},
		// Old legacy restore names only the line: report the owned chain.
		{restore("ip6tables-restore: line 3 failed", 3), "rule_failed:mangle/KEENPROXY_UDP"},
		{restore("exit status 1", 0), FailRestore},
		{errors.New("ip6tables -w -t mangle -I PREROUTING 1 -j KEENPROXY_UDP: exit status 1"), FailCommand},
	} {
		got := FailureClass(tc.err)
		if got != tc.want {
			t.Errorf("%v: class %q, want %q", tc.err, got, tc.want)
		}
		if got != "" && !KnownFailureClass(got) {
			t.Errorf("%q is not a known class", got)
		}
	}
	for _, class := range []string{"no_foo_match", "rule_failed:raw/X", "rule_failed:nat/OTHER", "jump_missing:nat/x", "secret text"} {
		if KnownFailureClass(class) {
			t.Errorf("%q accepted", class)
		}
	}
	if !KnownFailureClass(JumpMissing + "mangle/" + ChainUDP) {
		t.Error("jump_missing class rejected")
	}
}
