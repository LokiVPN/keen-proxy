// Package daemon coordinates configuration, compilation, sing-box, DNS, and
// firewall lifecycle. Its watchdog restores runtime state, while Apply updates
// configuration and restarts only components whose inputs changed.
package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/devices"
	"github.com/ordo-systems/keen-proxy/internal/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/geoip"
	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/lists"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/stats"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

// Options supplies local paths, runtime dependencies, and watchdog settings.
type Options struct {
	ConfigPath string
	// Config is the configuration Run starts with; nil loads ConfigPath. The
	// caller may have reset an older file in memory: ConfigPath changes only
	// when a configuration is saved, and that first save keeps a file older
	// releases read as config.v1.yaml.
	Config        *model.Config
	ARPPath       string        // /proc/net/arp
	RuleSetDir    string        // local sing-box client address rule-sets
	WatchInterval time.Duration // watchdog interval for firewall and neighbor checks
	Firewall      *netfilter.Firewall
	Log           *slog.Logger
	Journals      journal.Set                                                          // nil creates in-memory journals
	SingBoxLog    string                                                               // sing-box log destination (see engine.LogOutput)
	DeviceNames   func(context.Context, map[string]netip.Addr) map[string]devices.Name // optional local name source
	// OnStartupBlocked runs under the daemon lock once management-only startup
	// is initialized. It must return promptly without calling daemon methods.
	OnStartupBlocked func()
	// OnStartupActive runs under the daemon lock after the initial apply in Run,
	// not after a later Apply or recovery. It must return promptly without calling daemon methods.
	OnStartupActive func()
	// BrokenConfig, when set, tells that ConfigPath did not load and Config is
	// the last working configuration (see LastGoodConfigPath). The first save
	// keeps the broken file as config.broken.<unix seconds>.yaml.
	BrokenConfig *BrokenConfig
	// DHCPConfigPath is the OpenWrt UCI dnsmasq file naming the LAN domain;
	// empty means /etc/config/dhcp. Other systems simply lack the file.
	DHCPConfigPath string
	// Neighbors6 and Interfaces read IPv6 neighbors of the LAN interface and
	// host interface addresses; nil uses the system tables.
	Neighbors6 func(iface string) (map[string][]netip.Addr, error)
	Interfaces func() []devices.InterfaceAddrs
	// OpenWrt marks a native OpenWrt system, where intercept.ipv6: auto
	// turns IPv6 interception on.
	OpenWrt bool
	// ReleaseLock is the OpenWrt installer's owner file. A live DNS snapshot
	// remains valid until that transaction relinquishes the service lock.
	ReleaseLock string
	// OnCleanupNeeded reports rules left behind when the daemon stops.
	OnCleanupNeeded func()
	// OwnershipPath identifies the configuration whose interception state
	// has to survive a daemon crash.
	OwnershipPath string
	// DNSProgressKey identifies the router process in local DNS acknowledgements.
	DNSProgressKey string
}

// BrokenConfig describes a configuration file that did not load at startup.
// Problems quote the file and may hold credentials; show them to managers only.
type BrokenConfig struct {
	Problems []model.ConfigProblem
	LastGood time.Time // when the configuration in use was saved
}

// Daemon owns runtime components and coordinates serialized configuration changes.
type Daemon struct {
	domainGeneration atomic.Pointer[domainGeneration]
	dnsFallback      systemResolverCounters
	dnsRouteMu       sync.Mutex
	dnsRoute         string // latest DNS route, to journal fallback transitions
	domains          *domaincache.Cache
	domainSlots      chan struct{}
	domainError      string
	dnsFiles         dnsFiles // protected by mu
	opt              Options
	log              *slog.Logger
	tproxyProbe      func(context.Context) netfilter.TProxyReadiness

	// startupBlocked is protected by mu and closed on first successful activation.
	startupBlocked chan struct{}
	// undoActivation belongs to a first activation that has not committed.
	undoActivation func(context.Context) error
	// startingInterception is protected by mu; it journals apply phases
	// during the first interception start only.
	startingInterception bool

	mu            sync.Mutex // serializes apply and protects runtime state below, except atomic live
	runCtx        context.Context
	closed        bool
	cfg           *model.Config
	eng           engine.Engine
	dns           *dnsfront.Server
	route         netfilter.TProxyRoute
	routeOn       bool
	routeRelease  func() error // ownership-aware cleanup for a recovered TPROXY route
	plan          netfilter.Plan
	planOn        bool
	planPending   bool            // installation failed after the plan and its dependencies were prepared
	confirmedPlan *netfilter.Plan // last successfully installed firewall policy, even during rollback
	planGuard     *netfilter.Plan // desired protection until a replacement plan is verified
	applyFence    []netfilter.Plan
	fenceReady    bool // the candidate's core, DNS and policy route are ready
	neighbors     map[string]netip.Addr
	local4        []netip.Addr // router-owned IPv4 addresses bypassed by interception
	// portForwardNoted is the last logged port-forward failure class.
	portForwardNoted string
	addrs6           addresses6 // IPv6 neighbors and LAN prefixes while IPv6 is intercepted
	ipv6Probe        map[model.InterceptMode]netfilter.IPv6Probe
	ipv6Noted        *journal.IPv6Status // last journaled IPv6 status
	ipv6Failed       bool                // the IPv6 rule failure was logged
	deviceNames      map[string]cachedDeviceName
	started          time.Time
	appliedAt        time.Time // latest successful application to the running core
	restored         int       // number of watchdog firewall restorations
	stats            *stats.Tracker
	geo              geoState

	subscriptions subscriptionRuntime

	neighborUpdatePending bool // a failed compile may have written only some rule-sets

	// geoStore owns downloaded IP databases; geoWake triggers a check.
	geoStore *geoip.Store
	geoWake  chan struct{}
	// firewallWake coalesces external checks; the watchdog remains the sole consumer.
	firewallWake chan struct{}
	// serverHosts maps connection IDs to server hosts from the latest compilation.
	serverHosts map[string]string
	// targetAliases records the route aliases installed with the running core.
	targetAliases map[string]string
	journals      journal.Set
	// live publishes the current configuration to route logging without d.mu.
	live atomic.Pointer[model.Config]
	// dnsNames publishes the matcher built during compilation to the DNS
	// frontend's goroutines, which read it without d.mu.
	dnsNames atomic.Pointer[dnsNamesState]
	// acceptedDNSNames keeps the accepted own lists through Apply and rollback.
	acceptedDNSNames *compile.DNSNames
	// split publishes which devices follow split policies, from the latest
	// compilation, to the DNS frontend's goroutines. Only compileLocked
	// stores it.
	split atomic.Pointer[compile.SplitAddresses]
	// coreRestarted records whether the latest applyLocked restarted the engine.
	coreRestarted bool
	// broken is the unloadable file the daemon started without, until the
	// first save sets it aside. Protected by mu.
	broken *BrokenConfig
	// memoryBaseline is the process limit captured before configuration is applied.
	memoryBaseline int64
	// memoryDefault honors the startup limit, falling back to 768 MiB when unset.
	memoryDefault int64
	// memoryActive is the limit from the last successful activation.
	memoryActive int64
	// configCurrent records that ConfigPath holds the current schema because
	// this daemon saved it. Until then a save checks whether the file is one
	// older releases read and keeps it first.
	configCurrent bool
	// Fallback chains, selected members, and probe results from the latest
	// compilation (see failover.go).
	chains  []compile.FailoverChain
	active  map[string]string
	health  map[string]*health
	allDown map[string]bool
}

// New creates a daemon with default paths and in-memory journals when omitted.
// It captures the current process memory limit and does not start listeners
// or install interception rules.
func New(opt Options) *Daemon {
	baseline := debug.SetMemoryLimit(-1)
	memoryDefault := baseline
	if baseline == math.MaxInt64 && os.Getenv("GOMEMLIMIT") == "" {
		memoryDefault = 768 * 1024 * 1024
	}
	if opt.DeviceNames == nil {
		opt.DeviceNames = devices.NewNameLookup()
	}
	if opt.Neighbors6 == nil {
		opt.Neighbors6 = devices.ReadNeighbors6
	}
	if opt.Interfaces == nil {
		opt.Interfaces = devices.SystemInterfaces
	}
	if opt.WatchInterval == 0 {
		opt.WatchInterval = 30 * time.Second
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.RuleSetDir == "" {
		opt.RuleSetDir = "/opt/var/lib/keenproxy/rule-sets"
	}
	if opt.Journals == nil {
		opt.Journals = journal.NewSet("")
	}
	d := &Daemon{
		domains: domaincache.New(time.Now), domainSlots: make(chan struct{}, 4), opt: opt, log: opt.Log, stats: stats.NewTracker(), journals: opt.Journals,
		active: map[string]string{}, health: map[string]*health{}, allDown: map[string]bool{},
		broken: opt.BrokenConfig,
	}
	d.tproxyProbe = opt.Firewall.TProxyReadiness
	d.memoryBaseline = baseline
	d.memoryDefault = memoryDefault
	d.memoryActive = baseline
	d.geoStore = geoip.NewStore(filepath.Join(filepath.Dir(opt.RuleSetDir), "geoip"))
	d.geoWake = make(chan struct{}, 1)
	d.subscriptions = newSubscriptionRuntime(opt.RuleSetDir)
	d.subscriptions.geoTunnel = d.subscriptionTunnel
	d.firewallWake = make(chan struct{}, 1)
	d.resetDomainGeneration()
	d.stats.OnRoute = d.onRoute
	d.eng.Tracker = d.stats
	d.eng.LogOutput = opt.SingBoxLog
	return d
}

// Run serves until ctx is canceled. Interception starts last and stops first
// so clients retain access to a DNS resolver during lifecycle transitions.
func (d *Daemon) Run(ctx context.Context) error {
	d.mu.Lock()
	if d.runCtx != nil || d.closed {
		d.mu.Unlock()
		return errors.New("daemon cannot run more than once")
	}
	d.runCtx = ctx
	defer d.shutdown()
	activated, err := func() (<-chan struct{}, error) {
		defer d.mu.Unlock()
		activated, err := d.startLocked(ctx)
		if err != nil {
			d.closed = true
		}
		return activated, err
	}()
	if err != nil {
		d.audit("system", "Start keenProxy", "core", "error", err.Error())
		return err
	}
	go d.stats.Run(ctx)
	if activated != nil {
		// The API can activate interception by applying a configuration while Run waits.
		select {
		case <-activated:
		case <-ctx.Done():
		}
	}
	if ctx.Err() == nil {
		go d.runGeoUpdates(ctx)
		go d.runFailover(ctx)
		go d.runSubscriptions(ctx)
		go d.runSubscriptionHealth(ctx)
		go d.runDomains(ctx)
		go d.runDeviceNames(ctx)
		d.runWatchdog(ctx)
	}
	d.log.Info("stopping keenProxy")
	d.audit("system", "Stop keenProxy", "core", "info", "")
	return nil
}

// startupTiming journals phase boundaries so a slow or interrupted start
// shows which phase it reached, even when readiness is never reported.
// Its zero value leaves routine Apply calls uninstrumented.
type startupTiming struct{ log *slog.Logger }

func (s startupTiming) begin(phase string) time.Time {
	if s.log == nil {
		return time.Time{}
	}
	s.log.Info("startup phase started", "phase", phase)
	return time.Now()
}

func (s startupTiming) end(phase string, started time.Time, ok bool) {
	if s.log != nil {
		s.log.Info("startup phase finished", "phase", phase, "elapsed_ms", time.Since(started).Milliseconds(), "ok", ok)
	}
}

func (d *Daemon) startLocked(ctx context.Context) (<-chan struct{}, error) {
	if ctx.Err() != nil {
		return nil, nil
	}
	started := time.Now()
	timing := startupTiming{log: d.log}
	phase := timing.begin("configuration")
	cfg := d.opt.Config
	if cfg == nil {
		var err error
		if cfg, err = model.Load(d.opt.ConfigPath); err != nil {
			timing.end("configuration", phase, false)
			return nil, err
		}
	}
	timing.end("configuration", phase, true)
	d.started = time.Now()
	if d.opt.OwnershipPath != "" {
		plans, err := netfilter.LoadApplyScope(netfilter.ApplyScopePath(d.opt.OwnershipPath))
		if err != nil {
			return nil, fmt.Errorf("read saved apply scope: %w", err)
		}
		d.applyFence = plans
	}
	phase = timing.begin("interception preflight")
	d.autoloadTProxyLocked()
	blocked := d.tproxyPreflight(ctx, cfg)
	timing.end("interception preflight", phase, blocked == nil)
	if ctx.Err() != nil {
		return nil, nil
	}
	// Apply the saved recommendation before geo databases and the embedded core start.
	if blocked == nil {
		if err := d.stageMemoryLimit(cfg); err != nil {
			return nil, err
		}
	}
	phase = timing.begin("subscription snapshots")
	d.loadSubscriptionSnapshotsLocked(ctx, cfg)
	timing.end("subscription snapshots", phase, true)
	phase = timing.begin("geo databases")
	d.adoptLegacyGeo(cfg)
	d.reloadGeoLocked(cfg)
	timing.end("geo databases", phase, len(d.geo.errs) == 0)
	phase = timing.begin("LAN neighbors")
	d.neighbors = d.readNeighbors(cfg)
	d.addrs6 = d.readAddresses6(cfg)
	timing.end("LAN neighbors", phase, true)
	if blocked != nil {
		if len(d.applyFence) != 0 {
			if err := d.opt.Firewall.FenceApply(ctx, d.applyFence); err != nil {
				return nil, errors.Join(blocked, fmt.Errorf("restore saved apply fence: %w", err))
			}
		} else {
			d.stopInterceptionLocked()
		}
		// A procd restart can encounter missing userspace modules while the
		// kernel still holds the last working interception rules.
		if len(d.applyFence) != 0 {
			// Keep management available while the saved scope stays protected.
		} else if d.opt.OpenWrt {
			checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			hasHooks, err := d.opt.Firewall.HasHooks(checkCtx)
			cancel()
			if err != nil {
				return nil, errors.Join(blocked, fmt.Errorf("inspect residual interception rules: %w", err))
			}
			if hasHooks {
				return nil, blocked
			}
		} else {
			if err := d.detachStartupJumps(); err != nil {
				return nil, fmt.Errorf("detach residual interception rules: %w", err)
			}
		}
		if ctx.Err() != nil {
			return nil, nil
		}
		d.startupBlocked = make(chan struct{})
		d.cfg = cfg
		d.live.Store(cfg)
		d.log.Warn("keenProxy started without interception", "startup_elapsed_ms", time.Since(started).Milliseconds(), "err", blocked)
		d.audit("system", "Start keenProxy without interception", "core", "warn", blocked.Error())
		if d.opt.OnStartupBlocked != nil {
			d.opt.OnStartupBlocked()
		}
		return d.startupBlocked, nil
	}
	before := maps.Clone(d.subscriptions.states)
	d.startingInterception = true
	err := d.applyLocked(ctx, cfg)
	d.startingInterception = false
	if err != nil {
		return nil, err
	}
	d.appliedAt = time.Now()
	d.commitDomainCacheLocked()
	d.stats.RetainSubscriptionNodes(d.subscriptions.members)
	if err := d.saveChangedSubscriptionSnapshotsLocked(cfg, before); err != nil {
		d.audit("system", "Subscription selection not saved", "subscriptions", "warn", err.Error())
	}
	d.auditSubscriptionSelectionsLocked(before)
	d.log.Info("keenProxy started", "mode", cfg.Intercept.Mode, "sources", len(d.plan.Sources), "dns", d.dns.Addr(), "startup_elapsed_ms", time.Since(started).Milliseconds())
	d.audit("system", "Start keenProxy", "core", "ok",
		fmt.Sprintf("interception %s, sources %d, DNS %s", cfg.Intercept.Mode, len(d.plan.Sources), d.dns.Addr()))
	if ctx.Err() == nil && d.opt.OnStartupActive != nil {
		d.opt.OnStartupActive()
	}
	return nil, nil
}

// Apply validates, applies, and persists configuration. Recovery from blocked
// startup commits only after saving; an already-active daemon can report an
// applied-but-unsaved change.
func (d *Daemon) Apply(ctx context.Context, cfg *model.Config) error {
	return d.apply(ctx, cfg, applyConditions{})
}

// ApplyIfCurrent applies a page draft only while the configuration used to
// build it is current. The revision is checked under the commit lock even
// when fetching provider data required dropping that lock.
func (d *Daemon) ApplyIfCurrent(ctx context.Context, cfg *model.Config, revision string) error {
	if revision == "" {
		return model.ErrConfigChanged
	}
	return d.apply(ctx, cfg, applyConditions{revision: revision})
}

// ApplyUnlessRulesWithheld checks the revision and source under the commit
// lock when selecting provider mode or editing its rule switches.
func (d *Daemon) ApplyUnlessRulesWithheld(ctx context.Context, cfg *model.Config, revision, source string) error {
	if revision == "" {
		return model.ErrConfigChanged
	}
	return d.apply(ctx, cfg, applyConditions{revision: revision, requireRulesFrom: source})
}

// ApplySubscriptionPreview applies only the checked attempt for the selected
// source. It cannot substitute another preview or retry the download.
func (d *Daemon) ApplySubscriptionPreview(ctx context.Context, cfg *model.Config, revision string, checked subscription.PreviewRef) error {
	if revision == "" {
		return model.ErrConfigChanged
	}
	checked.Source = subscriptionIdentity(checked.Source)
	if checked.ID == 0 || !slices.ContainsFunc(cfg.Subscriptions, func(source subscription.Source) bool {
		return subscriptionIdentity(source) == checked.Source
	}) {
		return subscription.ErrPreviewChanged
	}
	return d.apply(ctx, cfg, applyConditions{revision: revision, checked: &checked})
}

type applyConditions struct {
	revision         string
	checked          *subscription.PreviewRef
	requireRulesFrom string
}

func (d *Daemon) apply(ctx context.Context, cfg *model.Config, conditions applyConditions) error {
	by, from := applyActor(ctx)
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		d.audit(by, "Configuration rejected", "config", "error", err.Error()+from)
		return err
	}
	// Apply saves the configuration, and saves use the current schema.
	cfg.SchemaVersion = model.SchemaVersion
	// Compile first so protocol errors do not disturb the running configuration.
	if _, err := compile.Compile(compile.Input{Config: cfg, RuleSetDir: d.opt.RuleSetDir}); err != nil {
		d.audit(by, "Configuration rejected", "config", "error", err.Error()+from)
		return err
	}
	return d.applyWithSubscriptions(ctx, cfg, conditions)
}

func applyActor(ctx context.Context) (by, from string) {
	who := actorOf(ctx)
	if who.From != "" {
		from = " (from " + who.From + ")"
	}
	return who.Who, from
}

// A release snapshot uses the confirmed LAN address scope. Defer address
// publication under the same admission fence as Apply.
func (d *Daemon) releaseTransactionActive() bool {
	if d.opt.ReleaseLock == "" {
		return false
	}
	_, err := os.Lstat(d.opt.ReleaseLock)
	return !errors.Is(err, fs.ErrNotExist)
}

func (d *Daemon) applyAdmissionLocked(ctx context.Context) error {
	if d.closed || (d.runCtx != nil && d.runCtx.Err() != nil) {
		return errors.New("daemon is stopping")
	}
	if d.releaseTransactionActive() {
		return errors.New("configuration is locked by a release transaction")
	}
	return ctx.Err()
}

const applyRuntimeTimeout = 30 * time.Second

// applyConfigLocked is shared by draft Apply and saved recovery.
func (d *Daemon) applyConfigLocked(ctx context.Context, cfg *model.Config, save bool, candidates map[subscription.Source]subscriptionAttempt, checked *subscription.PreviewRef) error {
	if err := d.applyAdmissionLocked(ctx); err != nil {
		return err
	}
	by, from := applyActor(ctx)
	if err := d.tproxyPreflight(ctx, cfg); err != nil {
		d.audit(by, "Configuration rejected", "config", "error", err.Error()+from)
		return err
	}
	if err := d.applyAdmissionLocked(ctx); err != nil {
		return err
	}
	var checkedSource subscription.Source
	if checked != nil {
		if _, err := d.checkedPreviewLocked(*checked, time.Now()); err != nil {
			return err
		}
		checkedSource = checked.Source
	}
	// Admission, preflight and provider I/O can be canceled by the requester.
	// Once mutation begins, the daemon owns both apply and rollback.
	applyCtx, cancel := context.WithTimeout(context.Background(), applyRuntimeTimeout)
	defer cancel()
	prev := d.cfg
	previousPlan := d.plan
	if d.confirmedPlan != nil {
		previousPlan = *d.confirmedPlan
	}
	changes := configChanges(prev, cfg)
	activation := d.startupBlocked
	if activation != nil && len(d.applyFence) == 0 && (d.undoActivation != nil || d.routeOn) {
		if err := d.cancelActivationLocked(); err != nil {
			return inPhase(ApplyPhaseFirewall, err)
		}
	}
	neighbors := d.neighbors
	previousSubscriptions := d.subscriptions.states
	previousHealth := d.health
	if len(previousSubscriptions) > 0 || len(cfg.Subscriptions) > 0 || prev != nil && len(prev.Connections) > 0 {
		previousHealth = maps.Clone(d.health)
	}
	removedConnections := d.discardReplacedManualHealthLocked(prev, cfg)
	restoreBalanceSessions := d.eng.SubscriptionBalanceCheckpoint()
	d.subscriptions.states = d.subscriptionDraftLocked(cfg, candidates, checkedSource)
	d.discardReplacedSubscriptionHealthLocked(previousSubscriptions)
	err := d.applyLocked(applyCtx, cfg)
	if err == nil {
		err = inPhase(ApplyPhaseSubscriptions, d.saveChangedSubscriptionSnapshotsLocked(cfg, previousSubscriptions))
	}
	if err != nil {
		restoreBalanceSessions()
		d.subscriptions.states, d.health = previousSubscriptions, previousHealth
		details := err.Error()
		restore := journalRestoreFailure(err)
		var rollbackRestore *journal.RestoreDiagnostic
		if activation != nil {
			d.log.Error("configuration failed to activate", "err", err)
			cleanupErr := d.restoreInactiveLocked(prev)
			d.neighbors = neighbors
			if cleanupErr == nil {
				details += "; interception remains inactive"
			} else {
				err = errors.Join(err, cleanupErr)
				details += "; rollback incomplete: " + cleanupErr.Error()
			}
		} else if prev != nil {
			d.log.Error("new configuration failed to apply, restoring previous configuration", "err", err)
			rollbackCtx, cancelRollback := context.WithTimeout(context.Background(), applyRuntimeTimeout)
			rbErr := d.applyLocked(rollbackCtx, prev)
			cancelRollback()
			if rbErr != nil {
				d.log.Error("rollback also failed", "err", rbErr)
				details += "; rollback also failed: " + rbErr.Error()
				rollbackRestore = journalRestoreFailure(rbErr)
				if guardErr := d.protectPreviousPlan(previousPlan); guardErr != nil {
					d.log.Error("protect previous interception sources", "err", guardErr)
					details += "; previous sources could not be guarded: " + guardErr.Error()
				}
			} else {
				details += "; previous configuration restored"
			}
		} else {
			err = errors.Join(err, d.restoreInactiveLocked(nil))
		}
		entry := journal.Entry{Actor: by, Action: "Configuration apply failed", Target: "config", Result: "error", Details: details + from, ApplyPhase: ApplyPhase(err)}
		if restore != nil || rollbackRestore != nil {
			entry.FirewallApply = &journal.FirewallApplyDiagnostic{Restore: restore, RollbackRestore: rollbackRestore}
		}
		d.auditEntry(entry)
		return err
	}
	if activation != nil {
		// Respect daemon shutdown when publishing the first activation.
		err := d.applyAdmissionLocked(applyCtx)
		if err == nil && save {
			err = d.persistConfig(cfg, true)
		}
		if err != nil {
			restoreBalanceSessions()
			d.subscriptions.states, d.health = previousSubscriptions, previousHealth
			cleanupErr := d.restoreInactiveLocked(prev)
			d.neighbors = neighbors
			details := err.Error() + "; interception remains inactive"
			if cleanupErr != nil {
				details = err.Error() + "; rollback incomplete: " + cleanupErr.Error()
				err = errors.Join(err, cleanupErr)
			}
			d.audit(by, "Configuration apply failed", "config", "error", details+from)
			return err
		}
		d.commitMemoryLimit(cfg)
		d.live.Store(cfg)
		d.undoActivation = nil
		d.startupBlocked = nil
		close(activation)
	}
	d.cancelSupersededSubscriptionWorkLocked(previousSubscriptions)
	d.cancelSubscriptionProbesLocked(prev != nil && prev.Failover != cfg.Failover)
	d.commitDomainCacheLocked()
	d.stats.ForgetConnections(removedConnections)
	d.stats.RetainSubscriptionNodes(d.subscriptions.members)
	d.appliedAt = time.Now()
	if activation == nil && save {
		if err := d.persistConfig(cfg, false); err != nil {
			d.auditSubscriptionSelectionsLocked(previousSubscriptions)
			wakeSubscriptionWorker(d.subscriptions.wake)
			d.audit(by, "Configuration applied but not saved", "config", "warn", err.Error()+from)
			return &model.AppliedUnsavedError{Err: err}
		}
	}
	if save {
		d.retainSavedSubscriptionSnapshotsLocked(cfg)
	}
	d.auditSubscriptionSelectionsLocked(previousSubscriptions)
	for source := range candidates {
		delete(d.subscriptions.previews, source)
	}
	if len(cfg.Subscriptions) > 0 {
		wakeSubscriptionWorker(d.subscriptions.wake)
		if prev != nil && prev.Failover != cfg.Failover {
			wakeSubscriptionWorker(d.subscriptions.probeWake)
		}
	}
	action := "Apply configuration"
	if save {
		d.log.Info("configuration applied and saved")
	} else {
		action = "Activate saved configuration"
		d.log.Info("saved configuration activated")
	}
	core := "core not restarted"
	if d.coreRestarted {
		core = "core restarted"
	}
	d.audit(by, action, "config", "ok", changes+"; "+core+from)
	if prev == nil || !reflect.DeepEqual(prev.GeoIP, cfg.GeoIP) {
		// New or re-enabled databases download without waiting for the next check.
		d.wakeGeo()
	}
	go d.refreshConnCountries(context.Background())
	return nil
}

// persistConfig saves cfg at ConfigPath while d.mu is held. Until the daemon
// has saved the file once, it first keeps a file older releases read (see
// keepOlderConfig); afterwards the file is known to be current and is not parsed
// again. The replaced bytes become config.yaml.previous.
func (d *Daemon) persistConfig(cfg *model.Config, recovery bool) error {
	raw, err := cfg.Marshal()
	if err != nil {
		return err
	}
	previous, err := os.ReadFile(d.opt.ConfigPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// What the save would replace is unknown, so it cannot be backed up.
		return fmt.Errorf("current configuration could not be read: %w", err)
	}
	if err == nil {
		if err := d.setBrokenConfigAside(previous); err != nil {
			return err
		}
		if !d.configCurrent {
			backup, err := keepOlderConfig(d.opt.ConfigPath, previous, d.log)
			if err != nil {
				return err
			}
			if backup != "" {
				d.log.Info("configuration for older releases kept", "backup", backup)
			}
		}
		if recovery {
			if err := d.warnDurability(persistRecoveryConfig(d.opt.ConfigPath, previous, raw, d.log)); err != nil {
				return err
			}
			d.configCurrent = cfg.SchemaVersion >= model.SchemaVersion
			d.keepLastGood(raw)
			return nil
		}
		if err := d.warnDurability(replacePrivateFile(d.opt.ConfigPath+".previous", previous, d.log)); err != nil {
			return fmt.Errorf("previous configuration was not saved: %w", err)
		}
	} else if recovery {
		return fmt.Errorf("previous configuration could not be read: %w", err)
	}
	if err := d.warnDurability(replacePrivateFile(d.opt.ConfigPath, raw, d.log)); err != nil {
		return fmt.Errorf("configuration was not saved: %w", err)
	}
	d.configCurrent = cfg.SchemaVersion >= model.SchemaVersion
	d.keepLastGood(raw)
	return nil
}

// LastGoodConfigPath is the copy of the latest configuration the daemon
// saved, which startup uses when configPath does not load.
func LastGoodConfigPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "config.last-good.yaml")
}

// keepLastGood records raw, which just loaded and applied, as the last
// working configuration. A failure only weakens recovery from a broken file.
func (d *Daemon) keepLastGood(raw []byte) {
	if err := replacePrivateFile(LastGoodConfigPath(d.opt.ConfigPath), raw, d.log); err != nil {
		d.log.Warn("last working configuration was not kept", "err", err)
	}
}

// setBrokenConfigAside keeps the unloadable file the daemon started without
// before the first save replaces it.
func (d *Daemon) setBrokenConfigAside(previous []byte) error {
	if d.broken == nil {
		return nil
	}
	path := filepath.Join(filepath.Dir(d.opt.ConfigPath), fmt.Sprintf("config.broken.%d.yaml", time.Now().Unix()))
	if err := replacePrivateFile(path, previous, d.log); err != nil {
		return fmt.Errorf("the unloadable configuration file was not kept: %w", err)
	}
	d.log.Info("unloadable configuration file kept", "backup", path)
	d.broken = nil
	return nil
}

// BrokenConfig reports the configuration file that did not load at startup,
// until a save replaces it; nil when the file loaded.
func (d *Daemon) BrokenConfig() *BrokenConfig {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.broken == nil {
		return nil
	}
	copied := *d.broken
	return &copied
}

// persistRecoveryConfig stages the main YAML before publishing its backup.
// If the final rename fails, the original rollback snapshot can be restored
// without allocating disk space. Ordinary active applies replace each file in
// turn and report a failure without restoring the other. A directory sync
// failure after the last rename is a durabilityError.
func persistRecoveryConfig(path string, original, next []byte, log *slog.Logger) error {
	mainChanged := !bytes.Equal(original, next)
	var mainTemp string
	if mainChanged {
		var err error
		mainTemp, err = stagePrivateFile(path, next)
		if err != nil {
			return fmt.Errorf("configuration was not saved: %w", err)
		}
		defer os.Remove(mainTemp)
	}

	previousPath := path + ".previous"
	previous, err := os.ReadFile(previousPath)
	missing := errors.Is(err, os.ErrNotExist)
	if err != nil && !missing {
		return fmt.Errorf("rollback snapshot could not be read: %w", err)
	}
	previousChanged := missing || !bytes.Equal(previous, original)
	var rollbackTemp string
	if previousChanged {
		if mainChanged && !missing {
			rollbackTemp, err = stagePrivateFile(previousPath+".recovery", previous)
			if err != nil {
				return fmt.Errorf("rollback snapshot was not saved: %w", err)
			}
			defer func() {
				if rollbackTemp != "" {
					os.Remove(rollbackTemp)
				}
			}()
		}
		previousTemp, err := stagePrivateFile(previousPath, original)
		if err != nil {
			return fmt.Errorf("previous configuration was not saved: %w", err)
		}
		defer os.Remove(previousTemp)
		if err := os.Rename(previousTemp, previousPath); err != nil {
			return fmt.Errorf("previous configuration was not saved: %w", err)
		}
	}

	if !mainChanged {
		if previousChanged {
			if err := syncDir(filepath.Dir(path), log); err != nil {
				return &durabilityError{err}
			}
		}
		return nil
	}
	if err := os.Rename(mainTemp, path); err != nil {
		saveErr := fmt.Errorf("configuration was not saved: %w", err)
		if previousChanged {
			if missing {
				if err := os.Remove(previousPath); err != nil && !errors.Is(err, os.ErrNotExist) {
					return errors.Join(saveErr, fmt.Errorf("rollback snapshot could not be removed: %w", err))
				}
			} else if err := os.Rename(rollbackTemp, previousPath); err != nil {
				preserved := rollbackTemp
				rollbackTemp = "" // Keep the distinct snapshot available for manual recovery.
				return errors.Join(saveErr, fmt.Errorf("could not restore rollback snapshot from %s: %w", preserved, err))
			}
		}
		return saveErr
	}
	if err := syncDir(filepath.Dir(path), log); err != nil {
		return &durabilityError{err}
	}
	return nil
}

// durabilityError reports that a file was replaced but its directory entry
// may not survive a crash. The save counts as done; callers log a warning.
type durabilityError struct{ err error }

func (e *durabilityError) Error() string { return "directory sync failed: " + e.err.Error() }
func (e *durabilityError) Unwrap() error { return e.err }

// warnDurability logs and drops a durabilityError and passes other errors on.
func (d *Daemon) warnDurability(err error) error {
	var de *durabilityError
	if errors.As(err, &de) {
		d.log.Warn("configuration saved, but its directory could not be synced", "err", de.err)
		return nil
	}
	return err
}

// replacePrivateFile atomically replaces path with a mode 0600 file holding
// data and leaves a file that already holds data alone. The data is synced
// before the rename and the directory after it, so after a crash path holds
// the old or the new bytes. The daemon writes its configuration, the
// configuration's rollback copy and subscription snapshots this way.
func replacePrivateFile(path string, data []byte, log *slog.Logger) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return nil
	}
	temp, err := stagePrivateFile(path, data)
	if err != nil {
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		os.Remove(temp)
		return err
	}
	if err := syncDir(filepath.Dir(path), log); err != nil {
		return &durabilityError{err}
	}
	return nil
}

// stagePrivateFile writes data to a new synced mode 0600 file beside path and
// returns its name. The caller renames it into place or removes it.
func stagePrivateFile(path string, data []byte) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return "", err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// fsyncDir flushes an open directory; tests replace it.
var fsyncDir = func(f *os.File) error { return f.Sync() }

// syncDir makes entries created or renamed in dir durable. Filesystems that
// cannot fsync a directory (EINVAL, ENOTSUP) are tolerated with a warning on
// log, the daemon's logger, so it reaches the system journal.
func syncDir(dir string, log *slog.Logger) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = fsyncDir(f)
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) {
		log.Warn("directory sync is not supported here; durability after a crash is not guaranteed", "dir", dir)
		err = nil
	}
	return errors.Join(err, f.Close())
}

// applyLocked reconciles runtime state with cfg while d.mu is held.
func (d *Daemon) applyLocked(ctx context.Context, cfg *model.Config) error {
	prev := d.cfg
	previousPlan := d.plan
	hadPlan := d.planOn || d.planPending || d.confirmedPlan != nil || d.planGuard != nil
	var timing startupTiming
	if d.startingInterception {
		timing.log = d.log
	}
	if d.startupBlocked != nil {
		d.neighbors = d.readNeighbors(cfg)
	}
	d.local4 = d.readLocal4()
	if d.startupBlocked != nil || prev == nil || prev.Intercept != cfg.Intercept || !slices.EqualFunc(prev.Networks, cfg.Networks, func(a, b model.Network) bool { return a.CIDR == b.CIDR }) {
		d.addrs6 = d.readAddresses6(cfg)
	}
	if err := d.stageMemoryLimit(cfg); err != nil {
		return inPhase(ApplyPhaseMemoryLimit, err)
	}
	applied := false
	defer func() {
		if !applied {
			debug.SetMemoryLimit(d.memoryActive)
		}
	}()
	if prev != nil && !reflect.DeepEqual(prev.GeoIP, cfg.GeoIP) {
		d.reloadGeoLocked(cfg)
	}
	d.cfg = cfg
	d.coreRestarted = false
	phase := timing.begin("compile configuration")
	out, err := d.compileRuntimeLocked()
	timing.end("compile configuration", phase, err == nil)
	if err != nil {
		return inPhase(ApplyPhaseCompile, err)
	}
	if err := d.fenceApplyLocked(ctx, out.Plan); err != nil {
		return inPhase(ApplyPhaseFirewall, err)
	}
	d.resetDomainGeneration()
	if d.startupBlocked == nil {
		d.live.Store(cfg)
	}
	retire := hadPlan && (previousPlan.Mode != out.Plan.Mode ||
		previousPlan.IPv6 && (!out.Plan.IPv6 || previousPlan.TProxy6 != out.Plan.TProxy6))
	if retire && d.confirmedPlan != nil && d.requestFirewallGuard(*d.confirmedPlan) {
		if err := d.armFirewallGuard(ctx, netip.AddrPort{}); err != nil {
			return inPhase(ApplyPhaseFirewall, err)
		}
	}
	phase = timing.begin("publish rule sets")
	err = d.publishCompiledLocked(out)
	timing.end("publish rule sets", phase, err == nil)
	if err != nil {
		return inPhase(ApplyPhaseRuleSets, err)
	}
	d.warnDroppedProviderEntries(out)
	phase = timing.begin("sing-box apply")
	restarted, err := d.applyCoreLocked(out)
	timing.end("sing-box apply", phase, err == nil)
	if err != nil {
		return inPhase(ApplyPhaseCore, err)
	}
	if restarted && prev != nil && d.startupBlocked == nil {
		d.coreRestarted = true
		d.log.Info("sing-box core restarted with new configuration")
	}
	if d.dns == nil || prev == nil || dnsFrontendChanged(prev.DNS, cfg.DNS) || dnsGroupsChanged(prev.Groups, cfg.Groups) {
		if d.dns != nil {
			d.dns.Close()
			d.dns = nil
		}
		phase = timing.begin("DNS listener")
		err := d.startDNS()
		timing.end("DNS listener", phase, err == nil)
		if err != nil {
			return inPhase(ApplyPhaseDNS, fmt.Errorf("DNS: %w", err))
		}
	}

	newRoute := netfilter.TProxyRoute{Mark: cfg.Intercept.FWMark, Table: cfg.Intercept.RouteTable, IPv6: out.Plan.IPv6,
		IPv6Only: cfg.Intercept.Mode != model.InterceptTProxy}
	wantRoute := cfg.Intercept.Mode == model.InterceptTProxy || out.Plan.TProxy6
	if d.routeOn && (!wantRoute || newRoute != d.route) {
		if err := d.removeRouteLocked(); err != nil {
			return inPhase(ApplyPhaseRoute, err)
		}
	}
	needRoute := wantRoute && !d.routeOn
	if wantRoute && d.routeOn && d.opt.OwnershipPath != "" {
		present, err := tproxyRoutePresent(newRoute)
		if err != nil {
			return inPhase(ApplyPhaseRoute, err)
		}
		needRoute = !present
	}
	if needRoute {
		var err error
		phase = timing.begin("TPROXY policy route")
		if d.opt.OwnershipPath != "" {
			err = netfilter.InstallTrackedRoute(netfilter.RouteStatePath(d.opt.OwnershipPath), newRoute)
		} else if d.startupBlocked != nil {
			d.routeRelease, err = newRoute.Acquire()
		} else {
			err = applyTProxyRoute(newRoute)
		}
		timing.end("TPROXY policy route", phase, err == nil)
		if err != nil {
			return inPhase(ApplyPhaseRoute, err)
		}
		d.routeOn = true
	}
	d.route = newRoute

	// Mode changes retire the old prerouting chains. Keep recovery drops
	// attached until the replacement can take over.
	if retire {
		if err := d.opt.Firewall.RemovePrerouting(ctx, previousPlan); err != nil {
			return inPhase(ApplyPhaseFirewall, fmt.Errorf("retire previous interception: %w", err))
		}
	}
	d.setFirewallPlan(out.Plan)
	d.fenceReady = true
	phase = timing.begin("firewall")
	if d.startupBlocked != nil && len(d.applyFence) == 0 {
		undo, err := d.opt.Firewall.SnapshotActivation(ctx, d.plan)
		if err != nil {
			return inPhase(ApplyPhaseFirewall, err)
		}
		d.undoActivation = undo
	}
	err = d.installFirewall(ctx)
	timing.end("firewall", phase, err == nil)
	if err != nil {
		// Keep residual jumps while the caller attempts rollback. Detaching
		// them here would return protected traffic straight to the router.
		d.planOn = false
		return inPhase(ApplyPhaseFirewall, fmt.Errorf("interception rules: %w", err))
	}
	if d.startupBlocked == nil {
		d.commitMemoryLimit(cfg)
	}
	applied = true
	return nil
}

// dnsFrontendChanged ignores the firewall-only source exemptions.
func dnsFrontendChanged(prev, next model.DNS) bool {
	prev.BypassSources, next.BypassSources = nil, nil
	// The serialized config can contain an empty list for omitted upstreams.
	if len(prev.Upstreams) == 0 && len(next.Upstreams) == 0 {
		prev.Upstreams, next.Upstreams = nil, nil
	}
	return !reflect.DeepEqual(prev, next)
}

// dnsGroupsChanged treats the empty lists inserted by the panel as omissions.
func dnsGroupsChanged(prev, next []model.Group) bool {
	return !slices.EqualFunc(prev, next, func(a, b model.Group) bool {
		if len(a.Entries) == 0 && len(b.Entries) == 0 {
			a.Entries, b.Entries = nil, nil
		}
		return reflect.DeepEqual(a, b)
	})
}

// shutdown restores the initial memory limit and closes interception services.
// A failed transaction may still own the only rules protecting the LAN.
func (d *Daemon) shutdown() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	if g := d.domainGeneration.Load(); g != nil {
		g.cancel()
	}
	if d.undoActivation != nil {
		if err := d.cancelActivationLocked(); err != nil {
			d.log.Warn("cancel activation during shutdown", "err", err)
		}
		d.closeInterceptionLocked()
	} else if len(d.applyFence) != 0 || d.planGuard != nil || (d.planPending && (d.confirmedPlan != nil || d.opt.OpenWrt)) {
		d.closeInterceptionLocked()
	} else {
		d.stopInterceptionLocked()
	}
	if d.opt.OnCleanupNeeded != nil && (d.planOn || d.planPending || d.planGuard != nil || d.confirmedPlan != nil || d.routeOn || len(d.applyFence) != 0 || d.undoActivation != nil) {
		d.opt.OnCleanupNeeded()
	}
	d.geo.set.Close()
	d.geo.cats.Close()
	d.geo.set, d.geo.cats = nil, nil
	debug.SetMemoryLimit(d.memoryBaseline)
	d.memoryActive = d.memoryBaseline
}

// stopInterceptionLocked detaches firewall and routing state before closing listeners.
func (d *Daemon) stopInterceptionLocked() {
	var err error
	var recordedIPv6 bool
	// An explicit shutdown must preserve receipts if the previous backend
	// disappeared. Apply rollback retains its own generation and scope logic.
	if d.closed && d.opt.OwnershipPath != "" {
		recordedIPv6, err = d.opt.Firewall.CheckRecordedCleanup(d.opt.OwnershipPath)
	}
	if err == nil && (recordedIPv6 || d.planOn || d.planPending || d.planGuard != nil || d.confirmedPlan != nil || len(d.applyFence) != 0) {
		err = d.removeFirewall(recordedIPv6)
	}
	if err == nil {
		err = d.removeRouteLocked()
	}
	if err == nil && d.opt.OwnershipPath != "" {
		err = netfilter.CleanTrackedRoutes(netfilter.RouteStatePath(d.opt.OwnershipPath), nil)
		if err == nil {
			err = netfilter.ClearOwnedState(netfilter.ApplyScopePath(d.opt.OwnershipPath))
		}
	}
	if err != nil {
		d.log.Warn("remove rules", "err", err)
	}
	d.closeInterceptionLocked()
}

func (d *Daemon) closeInterceptionLocked() {
	if d.dns != nil {
		d.dns.Close()
		d.dns = nil
	}
	d.eng.Close()
}

func (d *Daemon) removeRouteLocked() error {
	if !d.routeOn {
		return nil
	}
	release := d.routeRelease
	if release == nil {
		release = d.route.Remove
		if d.opt.OwnershipPath != "" {
			release = func() error {
				return netfilter.RemoveTrackedRoute(netfilter.RouteStatePath(d.opt.OwnershipPath), d.route)
			}
		}
	}
	if err := release(); err != nil {
		return fmt.Errorf("remove TPROXY route: %w", err)
	}
	d.routeOn, d.routeRelease = false, nil
	return nil
}

// cancelActivationLocked undoes only the first activation's changes. Keep
// its receipt available if rollback could not finish.
func (d *Daemon) cancelActivationLocked() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if d.undoActivation != nil {
		if err := d.undoActivation(ctx); err != nil {
			return fmt.Errorf("cancel interception activation: %w", err)
		}
	}
	if err := d.removeRouteLocked(); err != nil {
		return err
	}
	if d.opt.OwnershipPath != "" {
		if err := netfilter.ClearOwnedState(netfilter.ApplyScopePath(d.opt.OwnershipPath)); err != nil {
			return err
		}
	}
	d.undoActivation = nil
	d.planOn, d.planPending, d.fenceReady = false, false, false
	d.closeInterceptionLocked()
	return nil
}

// restoreInactiveLocked tears down a failed first activation without activating
// the saved configuration that was intentionally skipped at startup.
func (d *Daemon) restoreInactiveLocked(cfg *model.Config) error {
	var err error
	if d.opt.OwnershipPath != "" && len(d.applyFence) != 0 {
		d.closeInterceptionLocked()
	} else if d.startupBlocked != nil {
		err = d.cancelActivationLocked()
		// A failed cancellation must not be reinstalled by the watchdog.
		d.planOn, d.planPending, d.fenceReady = false, false, false
	} else {
		d.stopInterceptionLocked()
	}
	debug.SetMemoryLimit(d.memoryActive)
	d.plan = netfilter.Plan{}
	d.confirmedPlan = nil
	if cfg != nil && !reflect.DeepEqual(d.cfg.GeoIP, cfg.GeoIP) {
		d.reloadGeoLocked(cfg)
	}
	d.cfg = cfg
	d.chains, d.serverHosts = nil, nil
	d.subscriptions.selectors, d.subscriptions.balances, d.subscriptions.members = nil, nil, nil
	d.subscriptions.generation++
	d.cancelSubscriptionProbesLocked(true)
	if cfg != nil {
		d.reselectLocked()
	} else {
		d.live.Store(nil)
	}
	d.resetDomainGeneration()
	return err
}

// stageMemoryLimit applies cfg's recommendation, or the selected startup/default budget when unset.
// A rejected value is not forwarded to the runtime. Success is recorded only by commitMemoryLimit.
func (d *Daemon) stageMemoryLimit(cfg *model.Config) error {
	limit, ok := model.MemoryLimitBytes(cfg, d.memoryDefault)
	if !ok {
		return fmt.Errorf("system.memory_limit_mib: value cannot be applied")
	}
	debug.SetMemoryLimit(limit)
	return nil
}

// commitMemoryLimit records the recommendation after activation succeeds.
func (d *Daemon) commitMemoryLimit(cfg *model.Config) {
	if limit, ok := model.MemoryLimitBytes(cfg, d.memoryDefault); ok {
		d.memoryActive = limit
	}
}

// startDNS installs runtime matchers and opens both DNS transports before interception.
func (d *Daemon) startDNS() error {
	var blocks []model.Group
	for _, g := range d.cfg.Groups {
		if !g.Disabled && g.Target == model.TargetBlock {
			blocks = append(blocks, g)
		}
	}
	m := lists.New(blocks)
	cfg := d.dnsConfig(d.cfg.DNS)
	cfg.ProgressKey = d.opt.DNSProgressKey
	cfg.Observe = d.observeDomain
	cfg.StripECH = d.echPolicy(compile.NewDomainMatcher(d.cfg))
	cfg.DropAAAA = true
	cfg.Blocked = func(name string) bool { return m.Domain(name) != lists.NoMatch }
	canary := d.cfg.DNS.FirefoxCanary
	cfg.BlockReason = func(name string, client netip.Addr) string {
		if canary && strings.EqualFold(strings.TrimSuffix(name, "."), "use-application-dns.net") {
			return "firefox-canary"
		}
		if d.providerBlocked(name, client) {
			return "provider"
		}
		return ""
	}
	cfg.OnRoute = d.recordDNSRoute
	cfg.OnBlock = d.recordDNSBlock
	frontend := dnsfront.New(cfg)
	if err := frontend.Start(); err != nil {
		_ = frontend.Close()
		return err
	}
	d.dns = frontend
	return nil
}

// watch refreshes neighbor addresses and restores missing interception rules.
func (d *Daemon) watch(ctx context.Context) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.watchLocked(ctx, "watchdog")
}

// watchLocked refreshes addresses, recompiling and reinstalling the plan
// when they changed, and otherwise checks the firewall for trigger.
func (d *Daemon) watchLocked(ctx context.Context, trigger string) {
	if len(d.applyFence) != 0 && !d.fenceReady {
		d.checkFirewall(ctx, trigger)
		if !d.neighborUpdatePending {
			return
		}
	}
	d.checkRouteLocked()
	if d.planGuard != nil {
		// Repair the guard or the prepared plan before recompiling neighbors.
		d.checkFirewall(ctx, trigger)
		return
	}
	if ctx.Err() != nil || (!d.planOn && !d.planPending) {
		return
	}
	if d.releaseTransactionActive() {
		d.checkFirewall(ctx, trigger)
		return
	}
	n, a6, l4 := d.readNeighbors(d.cfg), d.readAddresses6(d.cfg), d.readLocal4()
	if d.neighborUpdatePending || !maps.Equal(n, d.neighbors) || !a6.equal(d.addrs6) || !slices.Equal(l4, d.local4) {
		previous, previous6, previous4 := d.neighbors, d.addrs6, d.local4
		d.neighbors, d.addrs6, d.local4 = n, a6, l4
		out, err := d.compileRuntimeLocked()
		if err == nil {
			err = d.fenceApplyLocked(ctx, out.Plan)
		}
		if err == nil {
			err = d.publishCompiledLocked(out)
		}
		if err != nil {
			d.neighbors, d.addrs6, d.local4 = previous, previous6, previous4
			d.neighborUpdatePending = true
			d.log.Error("recompile", "err", err)
			return
		}
		d.neighborUpdatePending = false
		if !maps.Equal(previous, n) {
			d.audit("watchdog", "Device addresses updated", "clients", "info", neighborsChange(previous, n))
		}
		if changed := neighbors6Change(previous6.neighbors, a6.neighbors); len(changed) > 0 {
			d.log.Info("IPv6 device addresses updated", "devices", changed)
		}
		if !slices.Equal(previous4, l4) {
			d.log.Info("router IPv4 addresses updated", "addresses", l4)
		}
		// Client addresses live in watched rule-set files, so sing-box can
		// pick up changes without restarting.
		if restarted, err := d.applyCoreLocked(out); err != nil {
			d.log.Error("restart sing-box", "err", err)
			d.neighbors, d.addrs6, d.local4 = previous, previous6, previous4
			d.neighborUpdatePending = true
			return
		} else if restarted {
			d.log.Warn("sing-box configuration changed after address updates, core restarted")
		}
		d.setFirewallPlan(out.Plan)
		d.fenceReady = true
		if !d.planPending {
			if err := d.installFirewall(ctx); err != nil && ctx.Err() == nil {
				d.log.Error("rule update", "err", err)
			}
			return
		}
	}
	d.checkFirewall(ctx, trigger)
}

// applyCoreLocked activates compiled outbounds and restores runtime selections.
func (d *Daemon) applyCoreLocked(out compile.Output) (bool, error) {
	restarted, err := d.eng.Apply(out.SingBox)
	if err != nil {
		return false, err
	}
	if err := d.restoreSubscriptionSelectorsLocked(out, restarted, time.Now()); err != nil {
		return restarted, err
	}
	d.targetAliases = out.TargetAliases
	d.reselectLocked()
	return restarted, nil
}

func (d *Daemon) compileRuntimeLocked() (compile.Output, error) {
	return compile.Compile(d.runtimeCompileInputLocked(d.cfg))
}

func (d *Daemon) runtimeCompileInputLocked(cfg *model.Config) compile.Input {
	state, _ := d.ipv6State(cfg)
	return compile.Input{
		Config: cfg, Neighbors: d.neighbors, RuleSetDir: d.opt.RuleSetDir,
		IPv6: state == IPv6On, IPv6TProxy: d.ipv6TProxy(cfg), BlockIPv6: d.blockIPv6(cfg),
		Neighbors6: d.addrs6.neighbors, Prefixes6: d.addrs6.prefixes, Local4: d.local4,
		Subscriptions: d.subscriptionCompileInputLocked(),
		ProviderRules: d.providerRulesLocked(),
	}
}

// CompileConnectionDraft uses the current runtime snapshots to compile an
// edited config without activation or writes. Snapshot payloads are immutable.
func (d *Daemon) CompileConnectionDraft(cfg *model.Config) (compile.Output, error) {
	d.mu.Lock()
	input := d.runtimeCompileInputLocked(cfg)
	input.Neighbors = maps.Clone(input.Neighbors)
	d.mu.Unlock()
	return compile.Compile(input)
}

// compileLocked compiles configuration and writes local rule-sets while d.mu
// is held. sing-box loads the files at startup and watches subsequent changes.
func (d *Daemon) compileLocked() (compile.Output, error) {
	out, err := d.compileRuntimeLocked()
	if err != nil {
		return out, err
	}
	return out, d.publishCompiledLocked(out)
}

// publishCompiledLocked writes the rule-set files the engine and DNS
// frontend read, then stores the compiled runtime lookups.
func (d *Daemon) publishCompiledLocked(out compile.Output) error {
	d.noteIPv6Locked(d.ipv6StatusLocked(d.cfg))
	if err := os.MkdirAll(d.opt.RuleSetDir, 0o755); err != nil {
		return err
	}
	for name, raw := range out.RuleSets {
		if strings.HasPrefix(name, "dns-") {
			continue
		}
		if err := writeFile(filepath.Join(d.opt.RuleSetDir, name), raw, 0o644); err != nil {
			return err
		}
	}
	if err := d.writeCountrySetsLocked(out.Countries); err != nil {
		return err
	}
	if err := d.writeCategorySetsLocked(out.Categories); err != nil {
		return err
	}
	d.writeDNSLocked(d.dnsNamesLocked())
	if d.domainError != "" {
		return fmt.Errorf("DNS rule-sets: %s", d.domainError)
	}
	d.serverHosts = out.ServerHosts
	d.chains = out.Failover
	d.split.Store(&out.Split)
	return nil
}

// writeFile atomically replaces a file through a temporary file and rename.
// Identical contents are left untouched to avoid unnecessary watcher reloads.
func writeFile(path string, data []byte, perm os.FileMode) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return nil
	}
	return replaceFile(path, data, perm)
}

// replaceFile atomically replaces a file through a temporary file and rename.
func replaceFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readLocal4 lists the router's IPv4 addresses outside the default bypass
// ranges, such as a public WAN address, in a stable order. The watchdog
// recompiles the plan when they change; LAN addresses never matter. A
// failed address dump (no interfaces at all) keeps the previous list.
func (d *Daemon) readLocal4() []netip.Addr {
	interfaces := d.opt.Interfaces()
	if len(interfaces) == 0 {
		return d.local4
	}
	var out []netip.Addr
	bypass := netfilter.DefaultBypass()
	for _, addrs := range interfaces {
		for _, p := range addrs {
			a := p.Addr()
			if a.Is4() && !slices.ContainsFunc(bypass, func(b netip.Prefix) bool { return b.Contains(a) }) && !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

// readNeighbors builds the MAC-to-IP snapshot for the configured LAN interface.
func (d *Daemon) readNeighbors(cfg *model.Config) map[string]netip.Addr {
	n, err := devices.ReadARP(d.opt.ARPPath, cfg)
	if err != nil {
		d.log.Warn("ARP unavailable, clients without static IP are excluded", "err", err)
		return map[string]netip.Addr{}
	}
	return n
}

// removeFirewall removes active interception rules using a fresh bounded context.
func (d *Daemon) removeFirewall(recordedIPv6 bool) error {
	// Use a fresh context because cleanup must run after the serving context is canceled.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	plan := d.plan
	ipv6 := recordedIPv6 || plan.IPv6 || slices.ContainsFunc(d.applyFence, func(p netfilter.Plan) bool { return p.IPv6 })
	if d.closed && d.opt.OwnershipPath != "" {
		if err := d.opt.Firewall.DetachObsoleteInterception(ctx, plan, ipv6); err != nil {
			return fmt.Errorf("detach obsolete interception before stopping: %w", err)
		}
	}
	plan.IPv6 = ipv6
	if err := d.opt.Firewall.Remove(ctx, plan); err != nil {
		return err
	}
	d.planOn, d.planPending, d.planGuard, d.confirmedPlan = false, false, nil, nil
	d.applyFence, d.fenceReady = nil, false
	return nil
}

// Config returns a deep copy of the current configuration.
func (d *Daemon) Config() *model.Config {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg == nil {
		return nil
	}
	return d.cfg.Clone()
}

// matchesConfigRevisionLocked uses the same copied representation as Config.
func (d *Daemon) matchesConfigRevisionLocked(revision string) bool {
	return revision != "" && d.cfg != nil && model.ConfigRevision(d.cfg.Clone()) == revision
}

// Status summarizes daemon, engine, interception, and connection health for the API.
type Status struct {
	Started       time.Time `json:"started"`
	CoreRunning   bool      `json:"-"`
	AppliedAt     time.Time `json:"-"`
	Paused        bool      `json:"-"`
	Mode          string    `json:"mode"`
	Sources       int       `json:"sources"`
	Connections   int       `json:"connections"`
	Groups        int       `json:"groups"`
	Entries       int       `json:"entries"`
	Clients       int       `json:"clients"`
	OnlineDevices int       `json:"online_devices"`
	DNS           string    `json:"dns"`
	Firewall      bool      `json:"firewall"`
	Restored      int       `json:"restored"`
	GeoIP         GeoInfo   `json:"geoip"`
	// ConnCountries maps connection IDs to server country codes for flags.
	ConnCountries map[string]string `json:"conn_countries"`
	// Failover maps fallback-enabled connection IDs to their selected members.
	Failover map[string]FailoverInfo `json:"failover"`
	// Health maps connection IDs to their latest probe results.
	Health map[string]ConnHealth `json:"health"`
	// IPv6 is on, off, unavailable or degraded; IPv6Reason explains
	// unavailable and IPv6Detail adds the setting, path and failure class.
	IPv6       string             `json:"ipv6"`
	IPv6Reason string             `json:"ipv6_reason,omitempty"`
	IPv6Detail journal.IPv6Status `json:"ipv6_detail"`
	// IPv6LAN tells that the LAN has routable IPv6 prefixes, so IPv6 that
	// is not intercepted actually bypasses KeenProxy.
	IPv6LAN bool `json:"ipv6_lan"`
	// TProxyModule reports the KeeneticOS firmware TPROXY module and
	// TProxyAutoload the opt-in that loads it at startup.
	TProxyModule   netfilter.TProxyModule `json:"tproxy_module"`
	TProxyAutoload bool                   `json:"tproxy_autoload"`
	// Conflicts lists enabled OpenWrt services that also intercept or route traffic.
	Conflicts []string `json:"conflicts,omitempty"`
	// PortForwardFailure is the fixed failure class, usually a missing
	// conntrack match, that keeps the IPv4 port-forward and hairpin NAT
	// exemptions off while interception runs without them.
	PortForwardFailure string `json:"port_forward_failure,omitempty"`
	// CorruptRecords counts unreadable records in the retained journal
	// files; any means records were damaged on storage after being written.
	CorruptRecords int `json:"corrupt_records"`
	// SystemResolver counts exchanges with the system resolver since start.
	SystemResolver SystemResolverStats `json:"system_resolver"`
}

// Status snapshots runtime health under d.mu and checks active firewall entry jumps.
func (d *Daemon) Status(ctx context.Context) Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := Status{Started: d.started, Restored: d.restored, OnlineDevices: len(d.neighbors), SystemResolver: d.dnsFallback.stats()}
	for _, j := range d.journals {
		st.CorruptRecords += j.CorruptRecords()
	}
	if d.cfg == nil {
		return st
	}
	st.CoreRunning, st.AppliedAt, st.Paused = d.eng.Running(), d.appliedAt, d.cfg.Paused
	st.Mode = string(d.cfg.Intercept.Mode)
	st.Sources = len(d.plan.Sources)
	st.Connections = len(d.cfg.Connections)
	st.Groups = len(d.cfg.Groups)
	st.Clients = len(d.cfg.Clients)
	for _, g := range d.cfg.Groups {
		st.Entries += len(g.Entries)
	}
	if d.dns != nil {
		st.DNS = d.dns.Addr()
	}
	var failure *netfilter.CheckFailure
	if d.planOn {
		failure = d.opt.Firewall.Check(ctx, d.plan)
	}
	st.Firewall = d.planOn && failure == nil
	_, st.IPv6Reason = d.ipv6State(d.cfg)
	st.IPv6Detail = d.ipv6StatusLocked(d.cfg)
	switch {
	case failure != nil && failure.Family == "ipv6" && st.IPv6Detail.Block != "":
		st.IPv6Detail.Block, st.IPv6Detail.BlockFailure = BlockDegraded, netfilter.JumpMissing+failure.Table+"/"+failure.Target
	case st.IPv6Detail.State != IPv6On:
	case failure != nil && failure.Family == "ipv6":
		st.IPv6Detail.State, st.IPv6Detail.Failure = IPv6Degraded, netfilter.JumpMissing+failure.Table+"/"+failure.Target
	case st.IPv6Detail.Path == "tproxy" && d.routeMissingLocked():
		st.IPv6Detail.State, st.IPv6Detail.Failure = IPv6Degraded, netfilter.FailRouteMissing
	}
	st.IPv6 = st.IPv6Detail.State
	d.noteIPv6Locked(st.IPv6Detail)
	st.IPv6LAN = len(d.lanPrefixes6(d.cfg)) > 0
	st.TProxyModule, st.TProxyAutoload = tproxyModuleState(), d.tproxyAutoload()
	st.Conflicts = enabledConflicts("/etc/rc.d")
	st.PortForwardFailure = d.opt.Firewall.PortForwardFailure()
	st.GeoIP = d.geoInfoLocked()
	st.ConnCountries = d.geo.conns
	st.Failover, st.Health = d.failoverInfoLocked()
	return st
}

// Stats returns connection traffic history and summaries.
func (d *Daemon) Stats(withSeries bool) stats.Snapshot { return d.stats.Snapshot(withSeries) }

// SystemStats returns the latest CPU and RAM sample without ranking hosts.
func (d *Daemon) SystemStats() stats.System { return d.stats.SystemUsage() }

// Hosts returns per-host traffic for one connection.
func (d *Daemon) Hosts(tag, query string, limit int) ([]stats.Host, int) {
	return d.stats.Hosts(tag, query, limit)
}

// Device combines an ARP neighbor, configured client identity, and observed hostname.
type Device struct {
	MAC            string     `json:"mac"`
	IP             string     `json:"ip"`
	Client         string     `json:"client,omitempty"` // configured client name
	Mode           model.Mode `json:"mode,omitempty"`
	Hostname       string     `json:"hostname,omitempty"`
	HostnameSource string     `json:"hostname_source,omitempty"`
}

// Devices merges current LAN neighbors with configured client names and identities.
func (d *Daemon) Devices() []Device {
	d.mu.Lock()
	defer d.mu.Unlock()
	known := map[string]model.Client{}
	if d.cfg != nil {
		for _, c := range d.cfg.Clients {
			if mac, err := net.ParseMAC(c.MAC); err == nil {
				known[mac.String()] = c
			}
		}
	}
	var out []Device
	for mac, ip := range d.neighbors {
		dev := Device{MAC: mac, IP: ip.String()}
		if cached, ok := d.deviceNames[mac]; ok && cached.ip == ip && time.Now().Before(cached.expires) {
			dev.Hostname, dev.HostnameSource = cached.name.Hostname, cached.name.Source
		}
		if c, ok := known[mac]; ok {
			dev.Client, dev.Mode = c.Name, c.Mode
		}
		out = append(out, dev)
	}
	sort.Slice(out, func(i, j int) bool {
		a, _ := netip.ParseAddr(out[i].IP)
		b, _ := netip.ParseAddr(out[j].IP)
		return a.Less(b)
	})
	return out
}
