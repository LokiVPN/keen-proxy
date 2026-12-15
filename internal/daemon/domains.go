package daemon

import (
	"bytes"
	"context"
	"fmt"
	"iter"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

// observeDomain keeps device DNS answers for names that fill a DNS fallback
// set of the applied configuration: own lists and enabled provider domain
// rules. Provider names are learned only this way, never resolved by the
// daemon (see refreshDomainNames), so their records are spare: they give way
// to own-list records in a full cache and leave once their answers expire.
// It runs on DNS goroutines without d.mu. The cache uses its installed
// matcher even when the decision to observe used an older publication.
func (d *Daemon) observeDomain(name string, m *dns.Msg) {
	name = domaincache.Normalize(name)
	if names := d.publishedDNSNames(); names != nil && names.Observed(name) {
		d.domains.Observe(name, m, "observed")
	}
}

// holdsAddress selects the cache records with ip among their addresses.
func holdsAddress(ip string) func(domaincache.Record) bool {
	return func(r domaincache.Record) bool {
		return slices.ContainsFunc(r.Addresses, func(a domaincache.Address) bool { return a.IP == ip })
	}
}

// dnsNamesState is the DNS names published during compilation, with the
// configuration and provider rules they were built from.
type dnsNamesState struct {
	cfg     *model.Config
	rules   *compile.ProviderRules
	names   *compile.DNSNames
	refresh *domainRefreshIndex
}

// dnsNamesLocked returns the DNS names of the configuration being compiled and
// provider rules, building and publishing them only when either changed.
// Both are replaced on change and never modified, so pointers identify them.
func (d *Daemon) dnsNamesLocked() *compile.DNSNames {
	var rules *compile.ProviderRules
	if applied := d.subscriptions.states[providerRulesSource(d.cfg)].snapshot.Rules; applied != nil {
		rules = applied.Built
	}
	var refresh *domainRefreshIndex
	if s := d.dnsNames.Load(); s != nil && s.cfg == d.cfg {
		if s.rules == rules {
			return s.names
		}
		refresh = s.refresh
	} else {
		refresh = newDomainRefreshIndex(d.cfg)
	}
	names := compile.NewDNSNames(d.cfg, d.providerRulesLocked())
	state := &dnsNamesState{cfg: d.cfg, rules: rules, names: names, refresh: refresh}
	accepted := d.acceptedDNSNames
	// Keep accepted own names until Apply succeeds, including during rollback.
	d.domains.SetRetentionPolicy(func(name string) bool {
		return names.InGroups(name) || (accepted != nil && accepted.InGroups(name))
	}, func() { d.dnsNames.Store(state) })
	return names
}

// commitDomainCacheLocked keeps only the accepted own lists in the policy
// after activation, releasing any addressless records demoted by Apply.
func (d *Daemon) commitDomainCacheLocked() {
	names := d.publishedDNSNames()
	if names == nil || d.acceptedDNSNames == names {
		return
	}
	d.domains.SetRetentionPolicy(names.InGroups, nil)
	d.acceptedDNSNames = names
}

// publishedDNSNames returns the DNS names for readers without d.mu, or nil
// before the first compilation.
func (d *Daemon) publishedDNSNames() *compile.DNSNames {
	if s := d.dnsNames.Load(); s != nil {
		return s.names
	}
	return nil
}

// echPolicy reports the names whose ECH the DNS listener strips so that
// routing sees their TLS SNI: names of enabled groups, fixed when the listener
// starts (group changes restart it), and the names of enabled provider domain
// rules, read from the published state because subscription refreshes change
// them without a DNS restart. Provider names apply to every device, like group
// names: hiding ECH from devices outside split networks only exposes the SNI.
func (d *Daemon) echPolicy(groups *compile.DomainMatcher) func(string) bool {
	return func(name string) bool {
		if groups.Match(name) {
			return true
		}
		// The provider index splits labels at every dot; an escaped dot is
		// label text, so such a name is not a subdomain of a rule.
		if strings.Contains(name, `\`) {
			return false
		}
		names := d.publishedDNSNames()
		return names != nil && names.Observed(name)
	}
}

// providerBlocked reports whether a provider block rule answers name locally
// for the device at client. Provider rules route only split policies, so
// other devices get the real answer. It runs on DNS goroutines and reads
// only published state, which changes without a DNS restart.
func (d *Daemon) providerBlocked(name string, client netip.Addr) bool {
	split, names := d.split.Load(), d.publishedDNSNames()
	return split != nil && names != nil && split.Contains(client) && names.ProviderBlocked(name)
}

// dnsFiles records the dns-* rule-set files as the daemon last wrote them,
// so it writes them only when an answer or the DNS names changed and
// rewrites only the files whose contents changed, without reading them back.
type dnsFiles struct {
	names    *compile.DNSNames // the names of the last complete write
	answers  uint64            // the cache generation of the last complete write
	contents map[string][]byte // by file name, as written
	cleaned  *compile.DNSNames // the names whose stale files were removed
}

// flushDomains brings the DNS fallback sets up to date once a second. It
// serializes with Apply, preventing stale writes after group edits.
func (d *Daemon) flushDomains() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg == nil {
		return
	}
	names := d.dnsNamesLocked()
	d.commitDomainCacheLocked()
	d.writeDNSLocked(names)
	if d.domainError == "" && d.dnsFiles.cleaned != d.dnsFiles.names {
		d.cleanDNSFilesLocked()
	}
}

// writeDNSLocked writes the DNS fallback sets of the published names from
// the cache's answers while d.mu is held. Nothing is built while neither
// changed since the last complete write, and only changed files are written.
func (d *Daemon) writeDNSLocked(names *compile.DNSNames) {
	f := &d.dnsFiles
	if d.domainError == "" && f.names == names && f.answers == d.domains.Generation() {
		return
	}
	answers, generation := d.domains.Addresses()
	sets := names.RuleSets(answers)
	if f.contents == nil {
		f.contents = make(map[string][]byte, len(sets))
	}
	for name, raw := range sets {
		if bytes.Equal(f.contents[name], raw) {
			continue
		}
		if err := replaceFile(filepath.Join(d.opt.RuleSetDir, name), raw, 0o644); err != nil {
			d.domainError = err.Error()
			return
		}
		f.contents[name] = raw
	}
	maps.DeleteFunc(f.contents, func(name string, _ []byte) bool { return sets[name] == nil })
	f.names, f.answers = names, generation
	d.domainError = ""
}

// domainGeneration cancels in-flight refreshes when the applied configuration changes.
type domainGeneration struct {
	ctx    context.Context
	cancel context.CancelFunc
}

// resetDomainGeneration publishes a fresh refresh lifetime and cancels the previous one.
func (d *Daemon) resetDomainGeneration() {
	ctx, cancel := context.WithCancel(context.Background())
	old := d.domainGeneration.Swap(&domainGeneration{ctx, cancel})
	if old != nil {
		old.cancel()
	}
}

// RefreshDomains resolves up to 100 names with bounded concurrency and writes
// the changed DNS rule sets. Names must belong to the live configuration.
func (d *Daemon) RefreshDomains(ctx context.Context, names []string) error {
	if g := d.domainGeneration.Load(); g != nil {
		cctx, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(g.ctx, cancel)
		defer stop()
		ctx = cctx
	}

	if len(names) == 0 || len(names) > 100 {
		return fmt.Errorf("between 1 and 100 domains required")
	}
	cfg := d.live.Load()
	if cfg == nil {
		return fmt.Errorf("daemon is not running")
	}
	var matcher *compile.DomainMatcher
	if state := d.dnsNames.Load(); state != nil && state.cfg == cfg {
		matcher = state.refresh.matcher
	} else {
		matcher = compile.NewDomainMatcher(cfg)
	}
	clean := make([]string, 0, len(names))
	seen := map[string]bool{}
	for _, name := range names {
		e, err := model.ParseEntry(name)
		if err != nil || e.Kind != model.EntryDomain {
			return fmt.Errorf("invalid domain: %s", name)
		}
		if !matcher.Match(e.Domain) {
			return fmt.Errorf("domain is not in the applied list: %s", e.Domain)
		}
		if !seen[e.Domain] {
			clean = append(clean, e.Domain)
			seen[e.Domain] = true
		}
	}
	cache := d.domains
	dnsCfg := d.dnsConfig(cfg.DNS)
	dnsCfg.Timeout = 3 * time.Second
	resolver := dnsfront.New(dnsCfg)
	defer resolver.CloseIdle()
	var wg sync.WaitGroup
	for _, name := range clean {
		if d.live.Load() != cfg {
			wg.Wait()
			return fmt.Errorf("configuration changed")
		}
		select {
		case d.domainSlots <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return ctx.Err()
		}
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			defer func() { <-d.domainSlots }()
			q := new(dns.Msg)
			q.SetQuestion(dns.Fqdn(name), dns.TypeA)
			qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			resp := resolver.ResolveRaw(qctx, q)
			if resp.Rcode != dns.RcodeSuccess || resp.Truncated {
				cache.SetError(name, "DNS: "+dns.RcodeToString[resp.Rcode])
				return
			}
			cache.Observe(name, resp, "resolved")
		}(name)
	}
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	d.flushDomains()
	return nil
}

// runDomains flushes cache expiry each second and schedules nonoverlapping refresh
// batches with a minimum retry interval.
func (d *Daemon) runDomains(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	busy := make(chan struct{}, 1)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		d.flushDomains()
		select {
		case busy <- struct{}{}:
		default:
			continue
		}
		go func() {
			defer func() { <-busy }()
			if due := d.domainRefreshes(time.Now()); len(due) > 0 {
				_ = d.RefreshDomains(ctx, due)
			}
		}()
	}
}

// domainRefreshIndex describes the own lists of an immutable configuration.
// Provider rule updates do not change the names scheduled for active resolution.
type domainRefreshIndex struct {
	roots   []string
	matcher *compile.DomainMatcher
}

func newDomainRefreshIndex(cfg *model.Config) *domainRefreshIndex {
	return &domainRefreshIndex{roots: compile.DomainNames(cfg), matcher: compile.NewDomainMatcher(cfg)}
}

// recentSubdomain excludes exact roots, which are scheduled independently of
// device activity. Only device observations keep subdomains in rotation.
func (i *domainRefreshIndex) recentSubdomain(r domaincache.Record, now time.Time) bool {
	if r.ObservedAt.IsZero() || now.Sub(r.ObservedAt) >= 10*time.Minute || !i.matcher.Match(r.Name) {
		return false
	}
	_, root := slices.BinarySearch(i.roots, r.Name)
	return !root
}

// candidates yields roots first, followed by recently observed subdomains.
// The roots and cache snapshot are sorted by name, so one pass finds cached
// roots without building a map. An absent root always needs a first lookup.
func (i *domainRefreshIndex) candidates(records []domaincache.Record, now time.Time, ready func(domaincache.Record) bool) iter.Seq[string] {
	return func(yield func(string) bool) {
		next := 0
		for _, root := range i.roots {
			for next < len(records) && records[next].Name < root {
				next++
			}
			if ready != nil && next < len(records) && records[next].Name == root && !ready(records[next]) {
				continue
			}
			if !yield(root) {
				return
			}
		}
		for _, r := range records {
			if (ready == nil || ready(r)) && i.recentSubdomain(r, now) && !yield(r.Name) {
				return
			}
		}
	}
}

// domainRefreshes selects the next batch from the published live configuration.
// Provider-only names never refresh.
func (d *Daemon) domainRefreshes(now time.Time) []string {
	state := d.dnsNames.Load()
	if state == nil || state.cfg != d.live.Load() || len(state.refresh.roots) == 0 {
		return nil
	}
	// Without provider rules, Snapshot can preallocate the complete snapshot.
	// With provider rules, leave observation-only records out before sorting.
	var keep func(domaincache.Record) bool
	if state.rules != nil {
		keep = func(r domaincache.Record) bool { return state.names.InGroups(r.Name) }
	}
	records := d.domains.Snapshot(keep)
	ready := func(r domaincache.Record) bool { return domainRefreshDue(r, now) }
	const maxBatch = 100
	var due []string
	for name := range state.refresh.candidates(records, now, ready) {
		if !state.names.InGroups(name) {
			continue
		}
		due = append(due, name)
		if len(due) == maxBatch {
			break
		}
	}
	return due
}

// domainRefreshDue enforces the retry interval and leaves time for an exchange
// before the current answer expires.
func domainRefreshDue(r domaincache.Record, now time.Time) bool {
	if now.Sub(r.AttemptedAt) < 30*time.Second {
		return false
	}
	return !slices.ContainsFunc(r.Addresses, func(a domaincache.Address) bool {
		return a.ExpiresAt.After(now.Add(5 * time.Second))
	})
}

// domainConflicts identifies cached IPs shared by distinct group rule-sets.
func domainConflicts(cfg *model.Config, records []domaincache.Record) map[string][]string {
	out := map[string][]string{}
	if cfg == nil {
		return out
	}
	groups := map[string]map[string]bool{}
	for _, g := range cfg.Groups {
		if g.Disabled {
			continue
		}
		if g.IsGeo() {
			continue
		}
		m := compile.NewDomainMatcher(&model.Config{Groups: []model.Group{g}})
		for _, r := range records {
			if !m.Match(r.Name) {
				continue
			}
			for _, a := range r.Addresses {
				if groups[a.IP] == nil {
					groups[a.IP] = map[string]bool{}
				}
				groups[a.IP][compile.DomainTag(g)] = true
				out[a.IP] = appendUnique(out[a.IP], g.Name+" · "+r.Name)
			}
		}
	}
	for ip := range out {
		if len(groups[ip]) < 2 {
			delete(out, ip)
		}
	}
	return out
}
func appendUnique(ss []string, s string) []string {
	for _, x := range ss {
		if x == s {
			return ss
		}
	}
	return append(ss, s)
}

// dnsRouteNote names, for a connection journal entry, the observed names
// behind a DNS fallback route of an own list: the names of the groups raw
// matched whose answers held ip. holding returns the cache records that hold
// ip; it is called only for such routes, so provider DNS sets, whose names
// the journal does not explain, never read the cache. Without names there
// is no note.
func dnsRouteNote(cfg *model.Config, raw, ip string, holding func() []domaincache.Record) string {
	if cfg == nil || !strings.Contains(raw, "dns-") {
		return ""
	}
	var groups []model.Group
	for _, g := range cfg.Groups {
		if !g.Disabled && strings.Contains(raw, compile.DomainTag(g)) {
			groups = append(groups, g)
		}
	}
	if len(groups) == 0 {
		return ""
	}
	records, holds := holding(), holdsAddress(ip)
	names := []string{}
	for _, g := range groups {
		m := compile.NewDomainMatcher(&model.Config{Groups: []model.Group{g}})
		for _, r := range records {
			if m.Match(r.Name) && holds(r) {
				names = appendUnique(names, r.Name)
			}
		}
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	if len(names) > 4 {
		names = append(names[:4], "…")
	}
	note := " · DNS: " + strings.Join(names, ", ")
	if len(domainConflicts(cfg, records)[ip]) > 1 {
		note += " · ambiguous IP, using group order"
	}
	return note
}

// cleanDNSFilesLocked removes the dns-* files the last complete write did not
// produce. It runs after Apply or rollback is finished and leaves cleanup
// pending if removal fails, so a later flush can retry.
func (d *Daemon) cleanDNSFilesLocked() {
	entries, err := os.ReadDir(d.opt.RuleSetDir)
	if err != nil {
		return
	}
	var failed bool
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() && strings.HasPrefix(name, "dns-") && strings.HasSuffix(name, ".json") {
			if _, ok := d.dnsFiles.contents[name]; !ok {
				if err := os.Remove(filepath.Join(d.opt.RuleSetDir, name)); err != nil && !os.IsNotExist(err) {
					d.log.Warn("failed to remove stale DNS rule set", "err", err)
					failed = true
				}
			}
		}
	}
	if !failed {
		d.dnsFiles.cleaned = d.dnsFiles.names
	}
}
