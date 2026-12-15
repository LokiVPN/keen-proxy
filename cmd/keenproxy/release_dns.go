package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/daemon"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

const (
	resolverTable   = "keenproxy_release_dns"
	resolverService = "keenproxy-release-dns"
	resolverPort    = 5355
)

func releasePolicySocket(state string) string {
	return filepath.Join(state, "release-control", "policy.sock")
}

// serveReleasePolicy exposes a snapshot only on a root-owned Unix socket.
func serveReleasePolicy(path string, d *daemon.Daemon, log *slog.Logger) *http.Server {
	ln, err := listenLuCIRelay(path)
	if err != nil {
		log.Warn("cannot open release DNS policy socket", "err", err)
		return nil
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /dns-progress", func(w http.ResponseWriter, r *http.Request) {
		serveDNSProgress(d, w, r)
	})
	mux.HandleFunc("GET /policy", func(w http.ResponseWriter, r *http.Request) {
		policy, err := d.DNSReleasePolicy(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		_ = json.NewEncoder(w).Encode(policy)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second}
	go srv.Serve(ln)
	return srv
}

func liveReleasePolicy(ctx context.Context, state string) (daemon.ReleaseDNSPolicy, error) {
	var policy daemon.ReleaseDNSPolicy
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", releasePolicySocket(state))
		},
	}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, "GET", "http://localhost/policy", nil)
	if err != nil {
		return policy, err
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return policy, fmt.Errorf("installed daemon has no live DNS handoff endpoint: %w", err)
	}
	defer resp.Body.Close()
	body := io.LimitReader(resp.Body, 64<<10)
	if resp.StatusCode != http.StatusOK {
		message, _ := io.ReadAll(body)
		return policy, errors.New(strings.TrimSpace(string(message)))
	}
	if err := json.NewDecoder(body).Decode(&policy); err != nil {
		return policy, err
	}
	root, ok := strings.CutSuffix(filepath.Clean(state), "/var/run/keenproxy")
	if !ok || !filepath.IsAbs(state) {
		return policy, errors.New("invalid native DNS state directory")
	}
	cfg, err := model.Load(filepath.Join("/", root, "etc/keenproxy/config.yaml"))
	if err != nil || model.ConfigRevision(cfg.Clone()) != policy.Revision {
		return policy, errors.New("saved configuration differs from the live DNS policy")
	}
	if err := verifyNativeReleasePath(ctx, netfilter.ExecRunner{}, filepath.Join("/", root, "usr/sbin/iptables"), cfg, policy.LAN, policy.Sources, policy.Port); err != nil {
		return policy, err
	}
	if err := probeReleaseDNS(ctx, policy.Port, ""); err != nil {
		return policy, fmt.Errorf("live DNS sockets: %w", err)
	}
	return policy, nil
}

func runReleaseDNS(action, state string) error {
	if action == "resume-protocol" {
		fmt.Println("3")
		return nil
	}
	if action == "protocol" {
		fmt.Println("2")
		return nil
	}
	if !isOpenWrt() || os.Geteuid() != 0 {
		return errors.New("requires native OpenWrt root")
	}
	switch action {
	case "preflight-return":
		return preflightDNSReturn(state)
	case "confirm-return":
		return confirmDNSReturn(state)
	case "finalize-return":
		return finalizeDNSReturn(state)
	case "verify-path":
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, err := liveReleasePolicy(ctx, state)
		return err
	}
	if guards, record := strings.CutPrefix(action, "record-return:"); record {
		return recordDNSReturn(state, guards)
	}
	if action == "verify-return" {
		return verifyDNSReturn(state)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	lock, err := os.OpenFile(filepath.Join(state, "release-dns.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another DNS handoff operation is running")
	}
	switch action {
	case "prepare":
		return prepareReleaseDNS(ctx, state)
	case "release", "resume":
		return finishReleaseDNS(ctx, state, action == "resume")
	case "stop":
		// The operator explicitly relinquished KeenProxy's policy.
		return removeReleaseDNS(ctx, netfilter.ExecRunner{}, state)
	default:
		return errors.New("unknown DNS handoff action")
	}
}

func probeReleaseDNS(ctx context.Context, port uint16, challenge string) error {
	for _, family := range []string{"4", "6"} {
		address := "127.0.0.1"
		if family == "6" {
			address = "::1"
		}
		endpoint := net.JoinHostPort(address, fmt.Sprint(port))
		for _, network := range []string{"udp", "tcp"} {
			q := new(dns.Msg)
			q.Id = dns.Id()
			if challenge != "" {
				q.SetQuestion(challenge, dns.TypeA)
			}
			resp, _, err := (&dns.Client{Net: network + family, Timeout: time.Second}).ExchangeContext(ctx, q, endpoint)
			if err != nil {
				return fmt.Errorf("%s%s: %w", network, family, err)
			}
			if challenge == "" {
				if resp.Rcode == dns.RcodeFormatError {
					continue
				}
			} else if len(resp.Answer) == 1 {
				if a, ok := resp.Answer[0].(*dns.A); ok && a.A.String() == "127.0.0.42" {
					continue
				}
			}
			return fmt.Errorf("%s%s: unexpected DNS probe answer", network, family)
		}
	}
	return nil
}

func prepareReleaseDNS(ctx context.Context, state string) error {
	policy, err := liveReleasePolicy(ctx, state)
	if err != nil {
		return err
	}
	if policy.Port == resolverPort {
		return errors.New("active DNS conflicts with the reserved DNS handoff port")
	}
	if _, err := exec.LookPath("conntrack"); err != nil {
		return errors.New("DNS handoff requires the conntrack utility")
	}
	record, err := ensureReleaseOwner(state, policy)
	if err != nil {
		return err
	}
	run := netfilter.ExecRunner{}
	phase, err := handoffPhase(ctx, run, record)
	if err != nil {
		return err
	}
	if phase == "return_dns" {
		return errors.New("finish the interrupted DNS release before preparing a new one")
	}
	if phase == "" {
		if err := checkStandbyPort(); err != nil {
			return err
		}
		init := fmt.Sprintf("create table inet %s\nadd chain inet %s %s\n"+
			"add chain inet %s ingress { type filter hook input priority -5; policy accept; }\n"+
			"add rule inet %s ingress iifname != \"lo\" meta l4proto { tcp, udp } th dport %d drop\n",
			resolverTable, resolverTable, record.chain(), resolverTable, resolverTable, resolverPort)
		if err := run.Run(ctx, init, "nft", "-f", "-"); err != nil {
			return err
		}
	}
	if err := ensureStandbyDNS(ctx, run, record); err != nil {
		return err
	}
	if phase != "redirect_dns" {
		if err := run.Run(ctx, releaseRules(policy), "nft", "-f", "-"); err != nil {
			return err
		}
	}
	return resetDNSConntrack(ctx, run, policy, policy.Port)
}

func checkStandbyPort() error {
	port := fmt.Sprintf(":%d", resolverPort)
	tcp, err := net.Listen("tcp", port)
	if err != nil {
		return err
	}
	udp, err := net.ListenPacket("udp", port)
	_ = tcp.Close()
	if err != nil {
		return err
	}
	return udp.Close()
}

func ensureStandbyDNS(ctx context.Context, run netfilter.ExecRunner, record releaseOwner) error {
	present, running, err := ownsStandbyService(ctx, run, record)
	if err != nil {
		return err
	}
	if present && !running {
		if err := stopStandbyDNS(ctx, run); err != nil {
			return err
		}
		present = false
	}
	if !present {
		args := []string{"/usr/sbin/dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null",
			"--no-resolv", "--no-hosts", "--cache-size=0", fmt.Sprintf("--port=%d", resolverPort),
			"--local=/#/", "--host-record=" + record.challenge() + ",127.0.0.42",
			"--filter-AAAA", "--filter-rr=HTTPS,SVCB"}
		for _, name := range record.Policy.Allow {
			args = append(args, fmt.Sprintf("--server=/%s/%s#%d", name, record.Policy.Upstream.Addr(), record.Policy.Upstream.Port()))
		}
		service := map[string]any{
			"name": resolverService,
			"instances": map[string]any{
				"resolver": map[string]any{"command": args, "term_timeout": 2},
			},
		}
		body, err := json.Marshal(service)
		if err != nil {
			return err
		}
		if err := run.Run(ctx, "", "ubus", "-t", "3", "call", "service", "set", string(body)); err != nil {
			return err
		}
	}
	for attempt := 0; attempt < 5; attempt++ {
		if err = probeReleaseDNS(ctx, resolverPort, record.challenge()); err == nil {
			return probeStandbyUpstream(ctx, record.Policy.Allow)
		}
		if ctx.Err() != nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("standby DNS did not answer on all sockets: %w", err)
}

func probeStandbyUpstream(ctx context.Context, names []string) error {
	for _, name := range names {
		ok := true
		for _, address := range []string{"127.0.0.1", "::1"} {
			for _, protocol := range []string{"udp", "tcp"} {
				request := new(dns.Msg).SetQuestion(dns.Fqdn(name), dns.TypeA)
				client := dns.Client{Net: protocol, Timeout: time.Second}
				answer, _, err := client.ExchangeContext(ctx, request, net.JoinHostPort(address, fmt.Sprint(resolverPort)))
				if err != nil || !usableStandbyAnswer(answer, request.Question[0].Name, names) {
					ok = false
					break
				}
			}
			if !ok {
				break
			}
		}
		if ok {
			return nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return errors.New("standby upstream did not answer an allowed A question on all sockets")
}

// Follow only aliases whose owners and targets can be queried under the
// temporary policy. Answers for unrelated names cannot establish readiness.
func usableStandbyAnswer(answer *dns.Msg, question string, allowed []string) bool {
	if answer == nil || answer.Rcode != dns.RcodeSuccess || answer.Truncated {
		return false
	}
	addresses := make(map[string]bool)
	aliases := make(map[string]string)
	for _, rr := range answer.Answer {
		if rr.Header().Class != dns.ClassINET {
			continue
		}
		owner := strings.ToLower(dns.Fqdn(rr.Header().Name))
		switch record := rr.(type) {
		case *dns.A:
			addresses[owner] = record.A.To4() != nil
		case *dns.CNAME:
			target := strings.ToLower(dns.Fqdn(record.Target))
			if previous, exists := aliases[owner]; exists && previous != target {
				return false
			}
			aliases[owner] = target
		}
	}
	visited := make(map[string]bool)
	for owner := strings.ToLower(dns.Fqdn(question)); !visited[owner]; owner = aliases[owner] {
		permitted := false
		for _, suffix := range allowed {
			if dns.IsSubDomain(dns.Fqdn(suffix), owner) {
				permitted = true
				break
			}
		}
		if !permitted {
			return false
		}
		if addresses[owner] || aliases[owner] == "" {
			return addresses[owner] && aliases[owner] == ""
		}
		visited[owner] = true
	}
	return false
}

func releaseRules(policy daemon.ReleaseDNSPolicy) string {
	var b strings.Builder
	fmt.Fprintf(&b, "add chain inet %s redirect_dns { type nat hook prerouting priority -110; policy accept; }\n", resolverTable)
	fmt.Fprintf(&b, "add chain inet %s transit_dns { type filter hook forward priority -5; policy accept; }\n", resolverTable)
	for _, source := range policy.Sources {
		family := "ip"
		if source.Addr().Is6() {
			family = "ip6"
		}
		scope := fmt.Sprintf("iifname %q %s saddr %s meta l4proto { tcp, udp }", policy.LAN, family, source)
		fmt.Fprintf(&b, "add rule inet %s redirect_dns %s th dport 53 redirect to :%d\n", resolverTable, scope, resolverPort)
		fmt.Fprintf(&b, "insert rule inet %s ingress %s th dport %d ct status dnat ct original proto-dst 53 accept\n", resolverTable, scope, resolverPort)
		fmt.Fprintf(&b, "add rule inet %s ingress %s th dport 53 drop\n", resolverTable, scope)
		fmt.Fprintf(&b, "add rule inet %s ingress %s ct original proto-dst 53 drop\n", resolverTable, scope)
		fmt.Fprintf(&b, "add rule inet %s transit_dns %s th dport 53 drop\n", resolverTable, scope)
		fmt.Fprintf(&b, "add rule inet %s transit_dns %s ct original proto-dst 53 drop\n", resolverTable, scope)
	}
	return b.String()
}

func finishReleaseDNS(ctx context.Context, state string, resume bool) error {
	run := netfilter.ExecRunner{}
	record, err := readReleaseOwner(state, true)
	if errors.Is(err, os.ErrNotExist) {
		if resume {
			if _, err := installerToken(state); err != nil {
				return err
			}
			if _, err := liveReleasePolicy(ctx, state); err != nil {
				return err
			}
		}
		return verifyNoHandoff(ctx, run)
	}
	if err != nil {
		return err
	}
	current, err := liveReleasePolicy(ctx, state)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(record.Policy, current) {
		return errors.New("replacement DNS policy differs from the guarded policy")
	}
	return removeOwnedReleaseDNS(ctx, run, state, record, current.Port)
}

func removeReleaseDNS(ctx context.Context, run netfilter.ExecRunner, state string) error {
	record, err := readReleaseOwner(state, false)
	if errors.Is(err, os.ErrNotExist) {
		return verifyNoHandoff(ctx, run)
	}
	if err != nil {
		return err
	}
	return removeOwnedReleaseDNS(ctx, run, state, record, 0)
}

func returnReleaseRules(record releaseOwner, port uint16) string {
	// Switch new flows before resetting retired translations or stopping the
	// standby. An explicit stop keeps the existing drops until cleanup ends.
	var rules strings.Builder
	fmt.Fprintf(&rules, "flush chain inet %s redirect_dns\ndelete chain inet %s redirect_dns\nadd chain inet %s return_dns\n",
		resolverTable, resolverTable, resolverTable)
	if port != 0 {
		for _, source := range record.Policy.Sources {
			family := "ip"
			if source.Addr().Is6() {
				family = "ip6"
			}
			fmt.Fprintf(&rules, "insert rule inet %s ingress iifname %q %s saddr %s meta l4proto { tcp, udp } th dport %d ct status dnat ct original proto-dst 53 accept\n",
				resolverTable, record.Policy.LAN, family, source, port)
		}
	}
	return rules.String()
}

func removeOwnedReleaseDNS(ctx context.Context, run dnsHandoffRunner, state string, record releaseOwner, port uint16) error {
	phase, err := handoffPhase(ctx, run, record)
	if err != nil {
		return err
	}
	owned, _, err := ownsStandbyService(ctx, run, record)
	if err != nil {
		return err
	}
	if phase == "redirect_dns" {
		if err := run.Run(ctx, returnReleaseRules(record, port), "nft", "-f", "-"); err != nil {
			return err
		}
	}
	if phase == "redirect_dns" || phase == "return_dns" {
		if err := resetDNSConntrack(ctx, run, record.Policy, resolverPort); err != nil {
			return err
		}
	}
	if owned {
		if err := stopStandbyDNS(ctx, run); err != nil {
			return err
		}
	} else if phase != "" {
		// procd can remove the registration before the sockets close.
		if err := waitStandbyDown(ctx); err != nil {
			return err
		}
	}
	if phase != "" {
		if err := run.Run(ctx, "", "nft", "delete", "table", "inet", resolverTable); err != nil {
			return err
		}
	}
	return os.Remove(filepath.Join(state, "release-policy.json"))
}

func verifyNoHandoff(ctx context.Context, run netfilter.ExecRunner) error {
	if phase, err := handoffPhase(ctx, run, releaseOwner{}); err != nil || phase != "" {
		return errors.New("cannot verify absence of the DNS handoff kernel table")
	}
	command, _, err := standbyInventory(ctx, run)
	if err != nil || len(command) != 0 {
		return errors.New("cannot verify absence of the DNS handoff service")
	}
	return nil
}

func stopStandbyDNS(ctx context.Context, run dnsHandoffRunner) error {
	if err := run.Run(ctx, "", "ubus", "-t", "3", "call", "service", "delete", `{"name":"`+resolverService+`"}`); err != nil {
		return err
	}
	return waitStandbyDown(ctx)
}

// The standby is launched on wildcard sockets. Check both transports and
// families before removing its ingress fence, even after procd forgot it.
func waitStandbyDown(ctx context.Context) error {
	for attempt := 0; ; attempt++ {
		err := checkStandbyDown()
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			return err
		}
		if attempt >= 10 {
			return errors.New("standby DNS is still listening")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func checkStandbyDown() error {
	for _, host := range []string{"127.0.0.1", "::1"} {
		address := net.JoinHostPort(host, fmt.Sprint(resolverPort))
		tcp, err := net.Listen("tcp", address)
		if err != nil {
			return err
		}
		defer tcp.Close()
		udp, err := net.ListenPacket("udp", address)
		if err != nil {
			return err
		}
		defer udp.Close()
	}
	return nil
}
