// Command keenproxy runs the router daemon with an embedded sing-box engine.
package main

import (
	"context"
	"crypto/rand"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/api"
	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/daemon"
	"github.com/ordo-systems/keen-proxy/internal/devices"
	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/ndmhook"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/ui"
	"github.com/ordo-systems/keen-proxy/internal/update"

	// Routers often lack a CA bundle. The Mozilla roots are used only when the
	// system has none, so HTTPS downloads (country databases, filter lists) work.
	_ "golang.org/x/crypto/x509roots/fallback"
)

// main selects read-only disclosure, dry-run, or the live router lifecycle.
func main() {
	configPath := flag.String("config", "/opt/etc/keenproxy/config.yaml", "configuration file path")
	arpPath := flag.String("arp", "/proc/net/arp", "ARP table path")
	ruleSetDir := flag.String("rule-sets", "/opt/var/lib/keenproxy/rule-sets", "derived rule-set directory")
	watch := flag.Duration("watch", 30*time.Second, "watchdog interval for firewall and device discovery")
	dryRun := flag.Bool("dry-run", false, "print derived engine/firewall settings without applying them")
	iptables := flag.String("iptables", "/opt/sbin/iptables", "Entware iptables executable")
	restore := flag.String("iptables-restore", "/opt/sbin/iptables-restore", "Entware iptables-restore executable")
	ip6tables := flag.String("ip6tables", "", "ip6tables executable; empty uses ip6tables next to -iptables when present, off disables IPv6 interception")
	restore6 := flag.String("ip6tables-restore", "", "ip6tables-restore executable; empty uses the one next to -iptables-restore when present")
	showURL := flag.Bool("url", false, "print the configured panel URL and exit")
	keeneticAuth := flag.String("keenetic-auth-origin", os.Getenv("KEENPROXY_KEENETIC_AUTH_ORIGIN"), "local KeeneticOS HTTP origin for browser sign-in; empty derives it on Keenetic, off disables")
	startupProtocol := flag.Bool("startup-state-protocol", false, "print the service readiness protocol version and exit")
	cleanup := flag.Bool("cleanup", false, "remove interception rules left by a stopped daemon and exit")
	releaseDNS := flag.String("release-dns", "", "manage the native OpenWrt DNS handoff (protocol, prepare, release, resume)")
	releaseState := flag.String("release-state", "/var/run/keenproxy", "OpenWrt service state directory")
	watchDNS := flag.String("watch-dns", "", "observe the DNS handler in the OpenWrt service process")
	maintenance := flag.String("dns-maintenance", "", "manage an explicit OpenWrt DNS maintenance barrier")
	maintenancePrevious := flag.String("maintenance-previous", "", "saved configuration of the old maintenance release")
	flag.Parse()
	if *maintenance != "" {
		if err := maintenanceBarrier(*maintenance, *releaseState, *iptables, *maintenancePrevious, *configPath); err != nil {
			fmt.Fprintln(os.Stderr, "KeenProxy maintenance:", err)
			os.Exit(1)
		}
		return
	}
	if *watchDNS != "" {
		if err := watchServiceDNS(*watchDNS, *releaseState); err != nil {
			fmt.Fprintln(os.Stderr, "KeenProxy: DNS progress observer:", err)
			os.Exit(1)
		}
		return
	}
	if *releaseDNS != "" {
		if err := runReleaseDNS(*releaseDNS, *releaseState); err != nil {
			fmt.Fprintln(os.Stderr, "KeenProxy: DNS handoff:", err)
			os.Exit(1)
		}
		return
	}
	if *startupProtocol {
		fmt.Println("1")
		return
	}

	if *showURL && *dryRun {
		fmt.Fprintln(os.Stderr, "cannot combine -url with -dry-run")
		os.Exit(1)
	}
	if *showURL {
		if err := discloseAccess(os.Stdout, *configPath); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	openWrt := isOpenWrt()
	// The Entware controller can also run on OpenWrt with its own xtables.
	nativeOpenWrt := openWrt && filepath.Clean(*iptables) == "/usr/sbin/iptables"
	if *cleanup {
		fw := netfilter.NewFirewall()
		fw.IPTables, fw.Restore = *iptables, *restore
		fw.IP6Tables, fw.Restore6 = siblingTool(*ip6tables, *iptables, "ip6tables"), siblingTool(*restore6, *restore, "ip6tables-restore")
		if nativeOpenWrt {
			fw.NftCleanup = "nft"
		}
		if err := cleanupInterception(*configPath, fw); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if *dryRun {
		if err := printDryRun(*configPath, *arpPath, *ruleSetDir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Keep journals beside derived rule sets.
	journalDir := filepath.Join(filepath.Dir(*ruleSetDir), "journal")
	journals := journal.NewSet(journalDir)
	defer func() {
		for _, j := range journals {
			j.Close()
		}
	}()
	log := slog.New(journal.NewHandler(slog.NewTextHandler(os.Stderr, nil), journals[journal.System]))

	cfg, broken, err := startupOrLastGood(*configPath, log)
	if err != nil {
		// The load error can quote share links with credentials, so it stays
		// out of the journal; -dry-run prints it to the terminal only.
		log.Error("configuration cannot be loaded; fix the file and restart", "path", *configPath,
			"hint", "keenproxy -dry-run -config "+*configPath+" shows the error on the terminal only")
		os.Exit(1)
	}

	fw := netfilter.NewFirewall()
	fw.IPTables, fw.Restore = *iptables, *restore
	fw.IP6Tables, fw.Restore6 = siblingTool(*ip6tables, *iptables, "ip6tables"), siblingTool(*restore6, *restore, "ip6tables-restore")
	fw.KeepIPv6OnError = nativeOpenWrt
	var releaseLock, releaseSocket, progressKey string
	if path := os.Getenv("KEENPROXY_STARTUP_STATE_FILE"); path != "" && fw.KeepIPv6OnError {
		state := filepath.Dir(path)
		releaseLock = filepath.Join(state, "action.lock", "owner")
		releaseSocket = releasePolicySocket(state)
		progressKey = rand.Text()
	}
	var onStartupActive func()
	var onStartupBlocked func()
	var onAPIListening func(context.Context)
	var onCleanupNeeded func()
	// Keep the environment variable compatible with existing service controllers.
	if path := os.Getenv("KEENPROXY_STARTUP_STATE_FILE"); path != "" {
		state := make(chan string, 1)
		listening := make(chan context.Context, 1)
		// One initial outcome comes from Run, whose callbacks execute under its lock.
		onStartupActive = func() { state <- "active" }
		onStartupBlocked = func() { state <- "management-only" }
		onAPIListening = func(ctx context.Context) { listening <- ctx }
		onCleanupNeeded = func() {
			path := filepath.Join(filepath.Dir(path), "cleanup-required")
			if err := writeStartupState(path, "interception"); err != nil {
				log.Warn("could not report retained interception", "err", err)
			}
		}
		go publishStartupState(ctx, state, listening, path, log)
	}
	d := daemon.New(daemon.Options{
		ConfigPath: *configPath, Config: cfg, ARPPath: *arpPath, RuleSetDir: *ruleSetDir, WatchInterval: *watch,
		Firewall: fw, Log: log, Journals: journals, SingBoxLog: singBoxLog(journals[journal.System], log),
		OnStartupActive:  onStartupActive,
		OnStartupBlocked: onStartupBlocked,
		BrokenConfig:     broken,
		OpenWrt:          nativeOpenWrt,
		ReleaseLock:      releaseLock,
		OnCleanupNeeded:  onCleanupNeeded,
		OwnershipPath:    *configPath,
		DNSProgressKey:   progressKey,
	})
	if releaseSocket != "" {
		if server := serveReleasePolicy(releaseSocket, d, log); server != nil {
			defer server.Close()
		}
	}
	hook, err := ndmhook.Start(*configPath, d.NotifyFirewallChange, log)
	if err != nil {
		log.Warn("netfilter event hook unavailable; polling remains active", "err", err)
	} else if hook != nil {
		log.Info("netfilter event hook enabled; polling remains active")
	}
	defer hook.Close()
	updates := update.NewManaged(*configPath, log)
	go updates.Run(ctx)
	// A management API failure must not stop the independent routing daemon.
	origin, originErr := keeneticOrigin(*keeneticAuth, cfg.LAN.Interface, isKeenetic, interfaceAddrs)
	if originErr != nil {
		log.Error("KeeneticOS sign-in unavailable; browsers are refused until restart, loopback keeps working", "err", originErr)
	}
	go func() {
		if err := serveAPI(ctx, cfg, d, updates, log, origin, *keeneticAuth != "", originErr != nil, onAPIListening); err != nil {
			log.Error("web interface failed to start", "err", err)
		}
	}()
	if err := d.Run(ctx); err != nil {
		log.Error("keenProxy stopped with an error", "err", err)
		hook.Close()
		os.Exit(1)
	}
}

// singBoxLog exposes a retained pipe to each engine instance and mirrors its
// output into the system journal and stderr. Linux uses /proc/self/fd.
func singBoxLog(j *journal.Journal, log *slog.Logger) string {
	r, w, err := os.Pipe()
	if err != nil {
		log.Warn("sing-box logs will not be collected", "err", err)
		return ""
	}
	go journal.ReadSingBox(r, j, os.Stderr)
	singBoxPipe = w
	return engine.PipeLogPath(w.Fd())
}

// singBoxPipe retains the writer so garbage collection cannot close the descriptor.
var singBoxPipe *os.File

// publishStartupState waits for a positive startup result from Run. Active
// interception does not depend on the API; a parked daemon needs a bound API.
func publishStartupState(ctx context.Context, state <-chan string, listening <-chan context.Context, path string, log *slog.Logger) {
	var mode string
	select {
	case <-ctx.Done():
		return
	case mode = <-state:
	}
	if mode == "management-only" {
		select {
		case <-ctx.Done():
			return
		case apiCtx := <-listening:
			if apiCtx.Err() != nil {
				return
			}
		}
	}
	if ctx.Err() != nil {
		return
	}
	if err := writeStartupState(path, mode); err != nil {
		log.Warn("could not report startup state", "state", mode, "err", err)
	}
}

func writeStartupState(path, mode string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".startup-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = fmt.Fprintf(f, "%s %d\n", mode, os.Getpid())
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

// serveAPI serves management requests until cancellation, using startup bind
// settings; it does not apply routing changes itself.
func serveAPI(ctx context.Context, cfg *model.Config, d managementDaemon, updates *update.Manager, log *slog.Logger, keeneticOrigin string, operatorOrigin, unavailable bool, onListening func(context.Context)) error {
	keenetic, err := api.NewKeeneticAuth(keeneticOrigin, cfg.API.Listen)
	if err != nil {
		// An origin that cannot work (for example api.listen is loopback-only)
		// must not take the loopback panel down with it, whether it was
		// derived or set by the operator (ruling R16). The reasons are fixed
		// texts; the origin itself is not logged.
		source := "derived from lan.interface"
		if operatorOrigin {
			source = "-keenetic-auth-origin or KEENPROXY_KEENETIC_AUTH_ORIGIN"
		}
		log.Error("KeeneticOS sign-in unavailable; browsers are refused until restart, loopback keeps working",
			"origin", source, "reason", err.Error())
		keenetic, unavailable = nil, true
	}
	opts := ui.Options{
		LuCIBase: func(r *http.Request) string { return api.LuCIBaseFrom(r.Context()) },
		Role:     pageRole,
		User:     func(r *http.Request) string { return api.KeeneticUserFrom(r.Context()) },
		SessionKey: func(r *http.Request) [32]byte {
			return api.KeeneticSessionKeyFrom(r.Context())
		},
	}
	if keenetic != nil {
		opts.KeeneticOrigin, opts.DirectURL = keenetic.Origin(), keenetic.PanelURL()
	} else {
		opts.DirectURL, _ = panelURL(cfg.API.Listen, cfg.LAN.Interface, interfaceAddrs)
	}
	management := &api.Server{
		D: d, Log: log, Updates: updates, Keenetic: keenetic, Unavailable: unavailable,
		PageError: opts.AccessError,
	}
	management.Pages = ui.New(uiDeps{daemon: d, updates: updates, bundle: management.ServeSupportBundle}, opts)
	srv := &http.Server{
		Addr:              cfg.API.Listen,
		Handler:           management.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The OpenWrt service names the luci-app-keenproxy relay socket. LuCI does
	// not depend on api.listen, so the socket starts first and survives a TCP
	// address that cannot be bound.
	relay := serveLuCIRelay(os.Getenv("KEENPROXY_LUCI_SOCKET"), management.RelayHandler(), log)
	shutdown := func(servers ...*http.Server) {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, s := range servers {
			if s != nil {
				s.Shutdown(shutdownCtx)
			}
		}
	}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		if relay == nil {
			return err
		}
		log.Error("web interface address unavailable; LuCI keeps working", "addr", cfg.API.Listen, "err", err)
		if onListening != nil {
			onListening(ctx)
		}
		<-ctx.Done()
		shutdown(relay)
		return nil
	}
	go func() {
		<-ctx.Done()
		shutdown(srv, relay)
	}()
	log.Info("web interface", "addr", "http://"+cfg.API.Listen)
	if onListening != nil {
		onListening(ctx)
	}
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// printDryRun renders derived settings without enabling interception; output may contain secrets.
// A file that the daemon would reset at startup is reported on stderr and
// rendered as reset. Like the daemon start, it changes no file.
func printDryRun(configPath, arpPath, ruleSetDir string) error {
	cfg, reset, err := loadOrReset(configPath)
	if err != nil {
		return err
	}
	if reset {
		logReset(slog.New(slog.NewTextHandler(os.Stderr, nil)), "configuration would be reset after upgrade", cfg)
	}
	neighbors, _ := devices.ReadARP(arpPath, cfg)
	out, err := compile.Compile(compile.Input{Config: cfg, Neighbors: neighbors, RuleSetDir: ruleSetDir})
	if err != nil {
		return err
	}
	fmt.Println("# sing-box")
	fmt.Println(string(out.SingBox))
	names := make([]string, 0, len(out.RuleSets))
	for name := range out.RuleSets {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Printf("\n# %s/%s\n%s\n", ruleSetDir, name, out.RuleSets[name])
	}
	fmt.Println("\n# iptables-restore --noflush")
	fmt.Print(out.Plan.Render())
	fmt.Println("\n# jumps")
	for _, j := range out.Plan.Jumps() {
		fmt.Printf("iptables -t %s -I %s 1 -j %s\n", j.Table, j.From, j.To)
	}
	return nil
}

// siblingTool returns an explicit IPv6 command, or the named command next to
// its IPv4 counterpart when that file exists. "off" and a missing file yield
// "", which leaves IPv6 uninstalled.
func siblingTool(explicit, ipv4, name string) string {
	if explicit != "" {
		if explicit == "off" {
			return ""
		}
		return explicit
	}
	path := filepath.Join(filepath.Dir(ipv4), name)
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	return path
}
