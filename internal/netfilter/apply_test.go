package netfilter

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// fakeRunner records calls and fails -C checks for jumps listed in missing.
type fakeRunner struct {
	calls   []string
	missing map[string]bool // "table/from/to"
	deleted map[string]int
}

func (r *fakeRunner) Run(_ context.Context, stdin, name string, args ...string) error {
	call := name + " " + strings.Join(args, " ")
	if stdin != "" {
		call += " <stdin>"
	}
	r.calls = append(r.calls, call)
	if len(args) >= 6 && args[0] == "-w" && args[1] == "-t" {
		key := args[2] + "/" + args[4]
		if len(args) >= 7 {
			key += "/" + args[len(args)-1]
		}
		switch args[3] {
		case "-C":
			if r.missing[key] {
				return errors.New("rule missing")
			}
		case "-D":
			if r.deleted[key] >= 2 { // the chain contained two duplicate jumps
				return &exec.ExitError{Stderr: []byte("Bad rule (does a matching rule exist in that chain?)")}
			}
			r.deleted[key]++
		}
	}
	return nil
}

func TestApplyInsertsOnlyMissingJumps(t *testing.T) {
	r := &fakeRunner{missing: map[string]bool{"nat/PREROUTING/KEENPROXY_DNS": true}}
	f := &Firewall{Run: r, IPTables: "iptables", Restore: "iptables-restore"}
	if err := f.Apply(context.Background(), testPlan(model.InterceptRedirect)); err != nil {
		t.Fatal(err)
	}
	if r.calls[0] != "iptables-restore -w --noflush --test <stdin>" ||
		r.calls[1] != "iptables-restore -w --noflush <stdin>" {
		t.Fatalf("restore must preflight before committing, got %v", r.calls)
	}
	var inserts []string
	for _, c := range r.calls {
		if strings.Contains(c, " -I ") {
			inserts = append(inserts, c)
		}
	}
	if len(inserts) != 1 || inserts[0] != "iptables -w -t nat -I PREROUTING 1 -j KEENPROXY_DNS" {
		t.Errorf("expected insertion of only the DNS jump, got %v", inserts)
	}
}

// A failed preflight must not commit the rejected rules; the fallback
// commits only rules without the DNAT match.
func TestApplyDoesNotCommitWhenConntrackPreflightFails(t *testing.T) {
	dir := t.TempDir()
	restore := filepath.Join(dir, "iptables-restore")
	mutation := filepath.Join(dir, "mutated")
	t.Setenv("FIREWALL_MUTATION", mutation)
	const script = `#!/bin/sh
case "$*" in
  '-w --noflush --test') if grep -q -- '--ctstate DNAT'; then printf "Couldn't load match conntrack\n" >&2; exit 1; fi ;;
  *) if grep -q -- '--ctstate DNAT'; then touch "$FIREWALL_MUTATION"; fi ;;
esac
`
	if err := os.WriteFile(restore, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	f := &Firewall{Run: ExecRunner{}, IPTables: restore, Restore: restore}
	for _, mode := range []model.InterceptMode{model.InterceptRedirect, model.InterceptTProxy} {
		t.Run(string(mode), func(t *testing.T) {
			if err := f.Apply(t.Context(), testPlan(mode)); err != nil {
				t.Fatalf("Apply error = %v, want the fallback without the DNAT match", err)
			}
			if _, err := os.Stat(mutation); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("Apply committed rules rejected by the preflight: %v", err)
			}
		})
	}
}

// Without the conntrack match, interception must install as before, only
// without the port-forward exemptions, and report why; they return once the
// match loads. The match can fail in the preflight (missing extension) or
// only at commit (legacy restore without the kernel module).
func TestApplyWithoutConntrackKeepsInterception(t *testing.T) {
	for _, tc := range []struct{ name, reject, class string }{
		{"preflight", "-w --noflush --test", "no_conntrack_match"},
		{"commit", "-w --noflush", "restore_failed"},
	} {
		for _, mode := range []model.InterceptMode{model.InterceptRedirect, model.InterceptTProxy} {
			t.Run(tc.name+"/"+string(mode), func(t *testing.T) {
				dir := t.TempDir()
				committed := filepath.Join(dir, "committed")
				t.Setenv("COMMITTED", committed)
				t.Setenv("REJECT", tc.reject)
				t.Setenv("CONNTRACK", filepath.Join(dir, "conntrack"))
				restore := filepath.Join(dir, "iptables-restore")
				script := `#!/bin/sh
input=$(cat)
if [ "$*" = "$REJECT" ] && [ ! -e "$CONNTRACK" ] && printf '%s' "$input" | grep -q -- '--ctstate DNAT'; then
  if [ "$*" = '-w --noflush --test' ]; then
    printf "iptables-restore v1.8.9 (legacy): Couldn't load match \140conntrack':No such file or directory\n" >&2
  else
    line=$(printf '%s\n' "$input" | awk '/--ctstate DNAT/ { found = 1 } found && $0 == "COMMIT" { print NR; exit }')
    printf "iptables-restore: line %s failed\n" "$line" >&2
  fi
  exit 1
fi
[ "$*" = '-w --noflush' ] && printf '%s\n' "$input" > "$COMMITTED"
exit 0
`
				if err := os.WriteFile(restore, []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
				iptables := filepath.Join(dir, "iptables")
				if err := os.WriteFile(iptables, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
					t.Fatal(err)
				}
				f := &Firewall{Run: ExecRunner{}, IPTables: iptables, Restore: restore}
				if err := f.Apply(t.Context(), testPlan(mode)); err != nil {
					t.Fatalf("interception failed without conntrack: %v", err)
				}
				rules, _ := os.ReadFile(committed)
				if strings.Contains(string(rules), "--ctstate DNAT") || !strings.Contains(string(rules), "REDIRECT --to-ports 7901") {
					t.Fatalf("committed rules = %s", rules)
				}
				if got := f.PortForwardFailure(); got != tc.class {
					t.Fatalf("PortForwardFailure = %q, want %q", got, tc.class)
				}
				if err := os.WriteFile(filepath.Join(dir, "conntrack"), nil, 0600); err != nil {
					t.Fatal(err)
				}
				if err := f.Apply(t.Context(), testPlan(mode)); err != nil {
					t.Fatal(err)
				}
				rules, _ = os.ReadFile(committed)
				if !strings.Contains(string(rules), "--ctstate DNAT") || f.PortForwardFailure() != "" {
					t.Fatalf("exemptions did not return with conntrack: %q, %s", f.PortForwardFailure(), rules)
				}
			})
		}
	}
}

// A failure unrelated to conntrack is still reported and not hidden by the
// fallback.
func TestApplyFallbackDoesNotHideOtherFailures(t *testing.T) {
	restore := filepath.Join(t.TempDir(), "iptables-restore")
	if err := os.WriteFile(restore, []byte("#!/bin/sh\ncat >/dev/null\nprintf \"iptables-restore: line 4 failed\\n\" >&2\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	f := &Firewall{Run: ExecRunner{}, IPTables: restore, Restore: restore}
	if err := f.Apply(t.Context(), testPlan(model.InterceptTProxy)); err == nil || f.PortForwardFailure() != "" {
		t.Fatalf("Apply error = %v, port-forward failure = %q", err, f.PortForwardFailure())
	}
}

func TestApplyLegacyRestoreCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name, restoreWithWait, restoreWithoutWait, wantError string
	}{
		{
			name:               "legacy option parser",
			restoreWithWait:    `printf "%s: invalid option -- 'w'\nUsage: iptables-restore\n" "$0" >&2; exit 1`,
			restoreWithoutWait: `cat > "$RESTORE_INPUT"`,
		},
		{
			name:               "musl option parser",
			restoreWithWait:    `printf "%s: unrecognized option: w\n" "$0" >&2; exit 1`,
			restoreWithoutWait: `cat > "$RESTORE_INPUT"`,
		},
		{
			name:               "another unrecognized option is not retried",
			restoreWithWait:    `printf "%s: unrecognized option: noflush\n" "$0" >&2; exit 1`,
			restoreWithoutWait: `cat > "$RESTORE_INPUT"`,
			wantError:          "unrecognized option: noflush",
		},
		{
			name:               "rule error is not an option rejection",
			restoreWithWait:    `printf "iptables-restore: line 7 failed\nrule text: invalid option -- 'w'\n" >&2; exit 1`,
			restoreWithoutWait: `cat > "$RESTORE_INPUT"`,
			wantError:          "line 7 failed",
		},
		{
			name:               "legacy restore still reports rule errors",
			restoreWithWait:    `printf "%s: invalid option -- 'w'\n" "$0" >&2; exit 1`,
			restoreWithoutWait: `printf "iptables-restore: line 7 failed\n" >&2; exit 1`,
			wantError:          "line 7 failed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			input := filepath.Join(dir, "rules")
			t.Setenv("RESTORE_INPUT", input)
			restore := filepath.Join(dir, "iptables-restore")
			script := `#!/bin/sh
case "$*" in
  '-w --noflush --test') printf "%s: invalid option -- 'w'\n" "$0" >&2; exit 1 ;;
  '--noflush --test') cat >/dev/null ;;
  '-w --noflush') ` + tc.restoreWithWait + ` ;;
  '--noflush') ` + tc.restoreWithoutWait + ` ;;
  *) exit 99 ;;
esac
`
			if err := os.WriteFile(restore, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			iptables := filepath.Join(dir, "iptables")
			if err := os.WriteFile(iptables, []byte("#!/bin/sh\n[ \"$1\" = -w ] && [ \"$4\" = -C ]\n"), 0700); err != nil {
				t.Fatal(err)
			}
			f := &Firewall{Run: ExecRunner{}, IPTables: iptables, Restore: restore}
			p := testPlan(model.InterceptTProxy)
			err := f.Apply(t.Context(), p)
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("Apply error = %v, want %q", err, tc.wantError)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(input)
			if err != nil || string(got) != p.Render() {
				t.Fatalf("legacy restore did not receive the full firewall plan: %v", err)
			}
		})
	}
}

func TestRemoveDeletesJumpsBeforeChains(t *testing.T) {
	r := &fakeRunner{deleted: map[string]int{}}
	f := &Firewall{Run: r, IPTables: "iptables", Restore: "iptables-restore"}
	if err := f.Remove(context.Background(), testPlan(model.InterceptTProxy)); err != nil {
		t.Fatal(err)
	}
	firstFlush := -1
	lastDelete := -1
	for i, c := range r.calls {
		if strings.Contains(c, " -D ") {
			lastDelete = i
		}
		if strings.Contains(c, " -F ") && firstFlush < 0 {
			firstFlush = i
		}
	}
	if lastDelete < 0 || firstFlush < lastDelete {
		t.Errorf("jumps must be removed before flushing chains: %v", r.calls)
	}
	if r.deleted["nat/PREROUTING/KEENPROXY_DNS"] != 2 {
		t.Errorf("all duplicate jumps must be removed: %v", r.deleted)
	}
}

func TestDetachLegacyMissingChain(t *testing.T) {
	iptables := filepath.Join(t.TempDir(), "iptables")
	script := "#!/bin/sh\nprintf \"iptables v1.8.9 (legacy): Couldn't load target \\140%s':No such file or directory\\n\" \"$7\" >&2\nexit 2\n"
	if err := os.WriteFile(iptables, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	f := &Firewall{Run: ExecRunner{}, IPTables: iptables}
	if err := f.Detach(t.Context(), testPlan(model.InterceptTProxy)); err != nil {
		t.Fatalf("absent owned chains should already be detached: %v", err)
	}
}
