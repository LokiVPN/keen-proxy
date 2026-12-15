package daemon

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// ReleaseDNSPolicy is the subset of the live policy a separate cache-free
// dnsmasq can enforce without loading the engine or contacting the system DNS.
type ReleaseDNSPolicy struct {
	Revision string
	LAN      string
	Sources  []netip.Prefix
	Upstream netip.AddrPort
	Allow    []string
	Port     uint16
}

var releaseInterface = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
var releaseSuffix = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*[a-z0-9]$`)

// DNSReleasePolicy reads an active snapshot under the same lock as Apply.
// The installer owner file fences further Apply calls after the snapshot.
func (d *Daemon) DNSReleasePolicy(ctx context.Context) (ReleaseDNSPolicy, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	var policy ReleaseDNSPolicy
	if d.opt.ReleaseLock == "" {
		return policy, errors.New("release DNS is disabled")
	}
	if info, err := os.Lstat(d.opt.ReleaseLock); err != nil || !info.Mode().IsRegular() {
		return policy, errors.New("release DNS requires the installer lock")
	}
	if !d.planOn || d.planPending || d.planGuard != nil || d.dns == nil ||
		d.confirmedPlan == nil || d.cfg == nil || d.closed || d.runCtx == nil || d.runCtx.Err() != nil {
		return policy, errors.New("interception has no confirmed running DNS policy")
	}
	p := *d.confirmedPlan
	if !p.IPv6 || p.TProxy6 || !releaseInterface.MatchString(p.LAN) ||
		!p.DNSListen.Addr().IsUnspecified() || p.DNSListen.Port() == 53 ||
		len(p.Sources) == 0 || len(p.Sources) > 128 || len(p.Excluded) != 0 || len(p.DNSBypassSources) != 0 {
		return policy, errors.New("release DNS requires dual-stack REDIRECT DNS without source exceptions")
	}
	cfg := d.cfg
	revision := model.ConfigRevision(cfg.Clone())
	saved, err := model.Load(d.opt.ConfigPath)
	if err != nil || revision == "" || model.ConfigRevision(saved.Clone()) != revision {
		return policy, errors.New("saved configuration differs from the live DNS policy")
	}
	if cfg.DNS.Route != "direct" || len(cfg.DNS.Upstreams) != 1 ||
		len(cfg.Clients) != 0 || len(cfg.Subscriptions) != 0 {
		return policy, errors.New("release DNS requires explicit direct DNS and static network policies")
	}
	for _, network := range cfg.Networks {
		if network.Mode != model.ModeSplit || network.Default != "" && network.Default != model.TargetDirect {
			return policy, errors.New("release DNS requires split networks with a direct default")
		}
	}
	up, err := model.ParseUpstream(cfg.DNS.Upstreams[0])
	if err != nil || up.Kind != model.UpstreamUDP {
		return policy, errors.New("release DNS requires a literal UDP upstream")
	}
	upstream, err := netip.ParseAddrPort(up.Addr())
	if err != nil || !upstream.Addr().IsGlobalUnicast() || upstream.Addr().Zone() != "" ||
		upstream.Addr().Is4In6() || upstream.Port() == 0 {
		return policy, errors.New("release DNS requires a non-local literal UDP upstream")
	}
	ifaces := d.opt.Interfaces()
	if len(ifaces) == 0 {
		return policy, errors.New("cannot verify that the DNS upstream is outside the router")
	}
	for _, addresses := range ifaces {
		for _, prefix := range addresses {
			if prefix.Addr().Unmap() == upstream.Addr() {
				return policy, errors.New("release DNS cannot forward to a router-local upstream")
			}
		}
	}
	deny := d.dns.LocalResolverZones()
	if cfg.DNS.FirefoxCanary {
		deny = append(deny, "use-application-dns.net.")
	}
	allowed, err := releaseSuffixes(cfg.Groups, deny)
	if err != nil {
		return policy, err
	}
	if failure := d.opt.Firewall.Check(ctx, p); failure != nil {
		return policy, errors.New("cannot verify the active firewall and DNS hooks")
	}
	sources := slices.Clone(p.Sources)
	slices.SortFunc(sources, func(a, b netip.Prefix) int {
		if cmp := a.Addr().Compare(b.Addr()); cmp != 0 {
			return cmp
		}
		return a.Bits() - b.Bits()
	})
	return ReleaseDNSPolicy{
		Revision: revision, LAN: p.LAN,
		Sources: slices.Compact(sources), Upstream: upstream,
		Allow: allowed, Port: p.DNSListen.Port(),
	}, nil
}

func releaseSuffixes(groups []model.Group, deny []string) ([]string, error) {
	var allow []string
	for _, group := range groups {
		if group.Disabled {
			continue
		}
		if group.Preset != "" || group.IsGeo() || group.Except {
			return nil, errors.New("release DNS does not support presets or geo groups")
		}
		for raw := range group.ActiveEntries() {
			entry, err := model.ParseEntry(raw)
			if err != nil {
				return nil, errors.New("release DNS cannot parse a group entry")
			}
			if entry.Kind != model.EntryDomain {
				continue
			}
			if group.Target != model.TargetDirect {
				deny = append(deny, entry.Domain)
				continue
			}
			name := dns.Fqdn(entry.Domain)
			if _, ok := dns.IsDomainName(name); !ok || !releaseSuffix.MatchString(entry.Domain) ||
				!strings.Contains(entry.Domain, ".") {
				return nil, errors.New("release DNS requires explicit public allowlisted suffixes")
			}
			allow = append(allow, entry.Domain)
		}
	}
	if len(allow) == 0 || len(allow) > 128 {
		return nil, errors.New("release DNS requires between 1 and 128 direct DNS suffixes")
	}
	for _, allowed := range allow {
		allowed = dns.Fqdn(allowed)
		for _, blocked := range deny {
			blocked = dns.Fqdn(blocked)
			if dns.IsSubDomain(allowed, blocked) || dns.IsSubDomain(blocked, allowed) {
				return nil, errors.New("direct DNS suffix overlaps a protected or local suffix")
			}
		}
	}
	slices.Sort(allow)
	return slices.Compact(allow), nil
}
