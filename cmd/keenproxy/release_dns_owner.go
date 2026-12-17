package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/daemon"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

type dnsHandoffRunner interface {
	netfilter.Runner
	netfilter.Lister
}

type releaseOwner struct {
	ID     string
	Token  string
	Policy daemon.ReleaseDNSPolicy
}

var releaseID = regexp.MustCompile(`^[a-z2-7]{20,32}$`)

func (owner releaseOwner) chain() string     { return "owner_" + owner.ID }
func (owner releaseOwner) challenge() string { return "kp-" + owner.ID + ".invalid." }

func installerToken(state string) (string, error) {
	path := filepath.Join(state, "action.lock", "owner")
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return "", errors.New("DNS handoff requires an installer owner")
	}
	data, err := os.ReadFile(path)
	token := strings.TrimSpace(string(data))
	if err != nil || token == "" {
		return "", errors.New("cannot read the DNS handoff installer owner")
	}
	return token, nil
}

func readReleaseOwner(state string, checkInstaller bool) (releaseOwner, error) {
	var owner releaseOwner
	path := filepath.Join(state, "release-policy.json")
	info, err := os.Lstat(path)
	if err != nil {
		return owner, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return owner, errors.New("DNS handoff state is not a private regular file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return owner, err
	}
	if err := json.Unmarshal(raw, &owner); err != nil || !releaseID.MatchString(owner.ID) || owner.Token == "" {
		return owner, errors.New("cannot identify the DNS handoff owner")
	}
	if checkInstaller {
		token, err := installerToken(state)
		if err != nil || token != owner.Token {
			return owner, errors.New("DNS handoff belongs to another installer transaction")
		}
	}
	return owner, nil
}

func ensureReleaseOwner(state string, policy daemon.ReleaseDNSPolicy) (releaseOwner, error) {
	owner, err := readReleaseOwner(state, true)
	if err == nil {
		if !reflect.DeepEqual(policy, owner.Policy) {
			return owner, errors.New("interrupted DNS handoff protects a different live policy")
		}
		return owner, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return owner, err
	}
	token, err := installerToken(state)
	if err != nil {
		return owner, err
	}
	owner = releaseOwner{ID: strings.ToLower(rand.Text()), Token: token, Policy: policy}
	tmp, err := os.CreateTemp(state, ".release-policy-*")
	if err != nil {
		return owner, err
	}
	defer os.Remove(tmp.Name())
	if err := errors.Join(json.NewEncoder(tmp).Encode(owner), tmp.Sync(), tmp.Close()); err != nil {
		return owner, err
	}
	return owner, os.Link(tmp.Name(), filepath.Join(state, "release-policy.json"))
}

// handoffPhase checks the kernel's ownership marker and phase chain instead
// of assuming the previous command completed before the installer stopped.
func handoffPhase(ctx context.Context, run netfilter.Lister, owner releaseOwner) (string, error) {
	tables, err := run.Output(ctx, "nft", "list", "tables")
	if err != nil {
		return "", err
	}
	if !slices.Contains(strings.Split(string(tables), "\n"), "table inet "+resolverTable) {
		return "", nil
	}
	raw, err := run.Output(ctx, "nft", "-j", "list", "table", "inet", resolverTable)
	if err != nil {
		return "", err
	}
	var data struct {
		Objects []struct {
			Chain struct {
				Name string `json:"name"`
			} `json:"chain"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return "", err
	}
	var names []string
	for _, object := range data.Objects {
		names = append(names, object.Chain.Name)
	}
	if !slices.Contains(names, owner.chain()) || !slices.Contains(names, "ingress") {
		return "", errors.New("DNS handoff table has a different owner or missing ingress fence")
	}
	armed, returning := slices.Contains(names, "redirect_dns"), slices.Contains(names, "return_dns")
	switch {
	case armed && !returning && slices.Contains(names, "transit_dns"):
		return "redirect_dns", nil
	case returning && !armed && slices.Contains(names, "transit_dns"):
		return "return_dns", nil
	case !armed && !returning && !slices.Contains(names, "transit_dns"):
		return "staged", nil
	default:
		return "", errors.New("DNS handoff table has an inconsistent phase")
	}
}

func standbyInventory(ctx context.Context, run netfilter.Lister) ([]string, bool, error) {
	raw, err := run.Output(ctx, "ubus", "-t", "3", "call", "service", "list",
		`{"name":"`+resolverService+`","verbose":true}`)
	if err != nil {
		return nil, false, err
	}
	var inventory map[string]struct {
		Instances map[string]struct {
			Command []string `json:"command"`
			Running bool     `json:"running"`
		} `json:"instances"`
	}
	if err := json.Unmarshal(raw, &inventory); err != nil || inventory == nil {
		return nil, false, errors.New("cannot read the standby DNS service inventory")
	}
	service, found := inventory[resolverService]
	if !found {
		return nil, false, nil
	}
	resolver, found := service.Instances["resolver"]
	if len(service.Instances) != 1 || !found || len(resolver.Command) == 0 {
		return nil, false, errors.New("cannot establish ownership of the registered standby DNS service")
	}
	return resolver.Command, resolver.Running, nil
}

func ownsStandbyService(ctx context.Context, run netfilter.Lister, owner releaseOwner) (bool, bool, error) {
	command, running, err := standbyInventory(ctx, run)
	if err != nil || len(command) == 0 {
		return false, false, err
	}
	if command[0] != "/usr/sbin/dnsmasq" ||
		!slices.Contains(command, "--host-record="+owner.challenge()+",127.0.0.42") {
		return false, false, errors.New("standby DNS service has a different owner")
	}
	return true, running, nil
}

// resetDNSConntrack deletes only DNS translations from guarded sources
// whose reply tuple points to the retired listener's port.
func resetDNSConntrack(ctx context.Context, run dnsHandoffRunner, policy daemon.ReleaseDNSPolicy, oldPort uint16) error {
	for _, source := range policy.Sources {
		family := "ipv4"
		if source.Addr().Is6() {
			family = "ipv6"
		}
		for _, proto := range []string{"udp", "tcp"} {
			err := run.Run(ctx, "", "conntrack", "-D", "-f", family, "-p", proto,
				"--orig-src", source.String(), "--dport", "53", "--reply-port-src", fmt.Sprint(oldPort))
			if err != nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 1 ||
					!strings.HasSuffix(strings.TrimSpace(string(exit.Stderr)), "0 flow entries have been deleted.") {
					return err
				}
			}
		}
	}
	return nil
}
