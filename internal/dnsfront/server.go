// Package dnsfront handles redirected LAN DNS requests with local blocking
// and ordered upstream failover. Its routing policy controls whether requests
// may fall back to the router's system resolver.
package dnsfront

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

const (
	blockTTL     = 60
	downDuration = 30 * time.Second // Cooldown before retrying a failed upstream.
)

// Config fixes resolver routing, bootstrap data, and observation callbacks for one server.
type Config struct {
	// ProgressKey enables a loopback-only challenge in the live DNS handler.
	ProgressKey      string
	TLSRoots         *x509.CertPool
	DialContext      func(context.Context, string, string) (net.Conn, error)
	Bootstrap        map[string]string
	RequireBootstrap bool
	DirectFallback   bool
	Route            string
	OnRoute          func(string)
	// OnSystemResolver reports each exchange with the system resolver
	// (Fallback or Local): err is nil when it answered.
	OnSystemResolver func(err error)
	OnBlock          func(name, client, source string)
	Observe          func(name string, response *dns.Msg)
	Listen           string
	Upstreams        []model.Upstream
	Fallback         string // System resolver host:port over UDP.
	// Local is the system resolver (host:port over UDP) that alone answers
	// LAN names and private reverse zones; "" sends them upstream.
	Local string
	// LocalDomains adds router-specific LAN suffixes to localZones.
	LocalDomains []string
	Timeout      time.Duration
	// BlockReason names why a domain gets a local block response for the
	// device at client, or returns "". client is invalid for queries without
	// a device (see WithClient). It runs once per query; "firefox-canary"
	// answers NXDOMAIN, and a Blocked domain is reported as "manual".
	BlockReason func(name string, client netip.Addr) string
	// Blocked reports whether a domain should receive a local block response.
	Blocked func(name string) bool
	// DropAAAA returns empty AAAA answers when IPv6 tunneling is unsupported
	// and removes ipv6hint from HTTPS records, which clients may connect to
	// in place of AAAA. This DNS policy alone is not a complete IPv6 traffic guard.
	DropAAAA bool
	// StripECH identifies names whose ordinary TLS name is needed for routing.
	// Listener replies for them lose ECH, and complete CNAME chains crossing
	// the policy boundary are replaced by records owned by the question.
	StripECH func(name string) bool
	Log      *slog.Logger
}

// Server owns UDP/TCP listeners, upstream cooldowns, and reusable resolver transports.
type Server struct {
	clientsMu sync.Mutex
	clients   map[string]*http.Client
	lifetime  context.Context
	cancel    context.CancelFunc
	cfg       Config
	ups       []*upstream
	udp       *dns.Server
	tcp       *dns.Server
}

// upstream adds a synchronized retry cooldown to one configured resolver.
type upstream struct {
	model.Upstream
	mu        sync.Mutex
	downUntil time.Time
}

func (u *upstream) available(now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return now.After(u.downUntil)
}

func (u *upstream) markDown(now time.Time) {
	u.mu.Lock()
	u.downUntil = now.Add(downDuration)
	u.mu.Unlock()
}

// New prepares resolver state without opening listener sockets.
func New(cfg Config) *Server {
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Blocked == nil {
		cfg.Blocked = func(string) bool { return false }
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{cfg: cfg, lifetime: ctx, cancel: cancel, clients: map[string]*http.Client{}}
	for _, u := range cfg.Upstreams {
		s.ups = append(s.ups, &upstream{Upstream: u})
	}
	return s
}

// Start returns after both UDP and TCP listeners are open, so firewall DNS
// redirection can be installed safely afterward.
func (s *Server) Start() error {
	h := dns.HandlerFunc(s.serve)
	udpConn, tcpLn, err := listenPair(s.cfg.Listen)
	if err != nil {
		return err
	}
	s.udp = &dns.Server{PacketConn: tproxyPacketConn(udpConn, s.cfg.Log), Handler: h}
	s.tcp = &dns.Server{Listener: tcpLn, Handler: h}
	go s.udp.ActivateAndServe()
	go s.tcp.ActivateAndServe()
	return nil
}

// listenPair opens UDP and TCP listeners on one port. UDP picks an automatic
// port (":0"), which another TCP socket may already hold, so that case retries
// with a new port; a fixed port fails at once.
func listenPair(addr string) (net.PacketConn, net.Listener, error) {
	lc := net.ListenConfig{Control: transparent}
	for attempt := 1; ; attempt++ {
		udpConn, err := lc.ListenPacket(context.Background(), "udp", addr)
		if err != nil {
			return nil, nil, err
		}
		tcpLn, err := lc.Listen(context.Background(), "tcp", udpConn.LocalAddr().String())
		if err == nil {
			return udpConn, tcpLn, nil
		}
		udpConn.Close()
		if _, port, _ := net.SplitHostPort(addr); port != "0" || attempt == 10 || !errors.Is(err, syscall.EADDRINUSE) {
			return nil, nil, err
		}
	}
}

// Addr returns the bound address, including an automatically assigned port.
func (s *Server) Addr() string {
	return s.udp.PacketConn.LocalAddr().String()
}

// Close cancels resolver requests and shuts down both listener transports.
func (s *Server) Close() error {
	s.CloseIdle()
	if s.udp == nil {
		return nil
	}
	return errors.Join(s.udp.Shutdown(), s.tcp.Shutdown())
}

// WithClient attaches the address of the device that sent a query, as
// host:port, for Resolve: blocking decisions and the block journal use it.
// The server attaches it to every query it receives.
func WithClient(ctx context.Context, client string) context.Context {
	return context.WithValue(ctx, clientKey{}, client)
}

func (s *Server) serve(w dns.ResponseWriter, req *dns.Msg) {
	if s.cfg.ProgressKey != "" && len(req.Question) == 1 &&
		strings.HasSuffix(strings.ToLower(req.Question[0].Name), progressSuffix) {
		writeProgress(w, req, s.cfg.ProgressKey)
		return
	}
	ctx := WithClient(context.Background(), w.RemoteAddr().String())
	resp := s.Resolve(ctx, req)
	// Only device replies follow the routing policy; internal lookups through
	// Resolve and ResolveRaw keep the upstream answer. Observe has already seen
	// the original chain. A decoded request can lack its question.
	if match := s.cfg.StripECH; match != nil && len(req.Question) == 1 {
		resp = scopeRoutingReply(req, resp, match)
	}
	resp.Id = req.Id
	if _, isUDP := w.LocalAddr().(*net.UDPAddr); isUDP {
		size := int(dns.MinMsgSize)
		if opt := req.IsEdns0(); opt != nil {
			size = int(opt.UDPSize())
		}
		if limit, ok := w.RemoteAddr().(interface{ maxUDPSize() int }); ok && limit.maxUDPSize() > 0 {
			size = min(size, limit.maxUDPSize())
		}
		resp.Truncate(size)
	} else if resp.Len() > dns.MaxMsgSize {
		// A rewritten binding can be larger than the upstream response.
		// Try compression before deciding it cannot fit a TCP length prefix.
		resp.Compress = true
		if resp.Len() > dns.MaxMsgSize {
			resp = reply(req, dns.RcodeServerFailure)
		}
	}
	_ = w.WriteMsg(resp)
}

// Resolve applies local blocking and ordered upstream failover under the configured policy.
func (s *Server) Resolve(ctx context.Context, req *dns.Msg) *dns.Msg {
	if len(req.Question) != 1 {
		return reply(req, dns.RcodeFormatError)
	}
	q := req.Question[0]
	client, _ := ctx.Value(clientKey{}).(string)
	reason := ""
	if s.cfg.BlockReason != nil {
		reason = s.cfg.BlockReason(q.Name, clientAddr(client))
	}
	if reason == "firefox-canary" {
		return reply(req, dns.RcodeNameError)
	}
	if s.cfg.Blocked(q.Name) {
		reason = "manual"
	}
	if reason != "" {
		if s.cfg.OnBlock != nil {
			s.cfg.OnBlock(q.Name, client, reason)
		}
		return blocked(req, q)
	}
	if s.cfg.Local != "" && s.isLocal(q.Name) {
		return s.resolveLocal(ctx, req)
	}
	if s.cfg.DropAAAA && q.Qtype == dns.TypeAAAA {
		return reply(req, dns.RcodeSuccess)
	}

	resp := s.ResolveRaw(ctx, req)
	if s.cfg.DropAAAA && q.Qtype == dns.TypeHTTPS {
		dropIPv6Hints(req, resp)
	}
	if s.cfg.Observe != nil && q.Qtype == dns.TypeA && resp.Rcode == dns.RcodeSuccess && !resp.Truncated {
		s.cfg.Observe(q.Name, resp)
	}
	return resp
}

// ResolveRaw uses configured upstreams without local synthetic block responses.
func (s *Server) ResolveRaw(ctx context.Context, req *dns.Msg) *dns.Msg {
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.lifetime, cancel)
	defer stop()
	ctx = cctx
	if len(req.Question) != 1 {
		return reply(req, dns.RcodeFormatError)
	}
	now := time.Now()
	for _, u := range s.ups {
		if !u.available(now) {
			continue
		}
		resp, err := s.exchange(ctx, u.Upstream, req)
		if err == nil {
			if s.cfg.OnRoute != nil {
				route := s.cfg.Route
				if route == "" {
					route = "direct"
				}
				s.cfg.OnRoute(route)
			}
			return resp
		}
		if ctx.Err() != nil {
			return reply(req, dns.RcodeServerFailure)
		}
		u.markDown(now)
		s.cfg.Log.Warn("upstream DNS did not respond, temporarily disabled", "upstream", u.Addr(), "kind", u.Kind, "err", err)
	}
	if s.cfg.DirectFallback {
		for _, u := range s.ups {
			resp, err := s.exchangeTransport(ctx, u.Upstream, req, true)
			if err == nil {
				if s.cfg.OnRoute != nil {
					s.cfg.OnRoute("direct-fallback")
				}
				return resp
			}
		}
	}
	if s.cfg.Fallback != "" {
		resp, err := s.exchange(ctx, model.Upstream{Kind: model.UpstreamUDP, Host: hostOf(s.cfg.Fallback), Port: portOf(s.cfg.Fallback)}, req)
		s.reportSystemResolver(ctx, err)
		if err == nil {
			if s.cfg.OnRoute != nil {
				s.cfg.OnRoute("system-fallback")
			}
			return resp
		}
		s.cfg.Log.Warn("system resolver did not respond", "addr", s.cfg.Fallback, "err", err)
	}
	// All upstreams are in cooldown; let the next request retry them.
	for _, u := range s.ups {
		u.mu.Lock()
		u.downUntil = time.Time{}
		u.mu.Unlock()
	}
	return reply(req, dns.RcodeServerFailure)
}

// localZones are LAN suffixes and private reverse zones that public resolvers
// cannot answer. Sending them upstream breaks router hostnames and leaks them.
var localZones = func() []string {
	zones := []string{"lan.", "home.arpa.", "internal.", "localdomain.",
		"10.in-addr.arpa.", "168.192.in-addr.arpa.", "254.169.in-addr.arpa.",
		"c.f.ip6.arpa.", "d.f.ip6.arpa.", "8.e.f.ip6.arpa.", "9.e.f.ip6.arpa.", "a.e.f.ip6.arpa.", "b.e.f.ip6.arpa."}
	for octet := 16; octet <= 31; octet++ {
		zones = append(zones, fmt.Sprintf("%d.172.in-addr.arpa.", octet))
	}
	return zones
}()

// isLocal reports single-label names and names inside a local zone.
func (s *Server) isLocal(name string) bool {
	if dns.CountLabel(name) == 1 {
		return true
	}
	for _, zone := range localZones {
		if dns.IsSubDomain(zone, name) {
			return true
		}
	}
	for _, zone := range s.cfg.LocalDomains {
		if zone = dns.Fqdn(strings.ToLower(zone)); zone != "." && dns.IsSubDomain(zone, name) {
			return true
		}
	}
	return false
}

// LocalResolverZones lists the multi-label suffixes reserved for the router
// resolver. A DNS handoff must also exclude parents of each reserved suffix.
func (s *Server) LocalResolverZones() []string {
	zones := slices.Clone(localZones)
	for _, zone := range s.cfg.LocalDomains {
		zone = dns.Fqdn(strings.ToLower(zone))
		if zone != "." {
			zones = append(zones, zone)
		}
	}
	return zones
}

// resolveLocal asks only the system resolver, directly even when DNS uses a
// connection: through a tunnel the address would be the VPN server's own
// loopback. A failure never reaches upstreams.
func (s *Server) resolveLocal(ctx context.Context, req *dns.Msg) *dns.Msg {
	local := model.Upstream{Kind: model.UpstreamUDP, Host: hostOf(s.cfg.Local), Port: portOf(s.cfg.Local)}
	resp, err := s.exchangeTransport(ctx, local, req, true)
	s.reportSystemResolver(ctx, err)
	if err != nil {
		s.cfg.Log.Warn("system resolver did not answer a local name", "addr", s.cfg.Local, "err", err)
		return reply(req, dns.RcodeServerFailure)
	}
	return resp
}

// reportSystemResolver counts an exchange with the system resolver. A
// request canceled by its client or by server shutdown is not a resolver
// failure and is not reported.
func (s *Server) reportSystemResolver(ctx context.Context, err error) {
	if s.cfg.OnSystemResolver != nil && ctx.Err() == nil {
		s.cfg.OnSystemResolver(err)
	}
}

func (s *Server) exchange(ctx context.Context, u model.Upstream, req *dns.Msg) (*dns.Msg, error) {
	return s.exchangeTransport(ctx, u, req, false)
}

// ExchangeContext applies the initial deadline but does not interrupt an
// established UDP/TCP read on early cancellation. Close that socket explicitly.
func exchangeDNS(ctx context.Context, c *dns.Client, req *dns.Msg, addr string) (*dns.Msg, error) {
	conn, err := c.DialContext(ctx, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	resp, _, err := c.ExchangeWithConnContext(ctx, req, conn)
	return resp, err
}

// CloseIdle releases resolver connections and cancels outstanding requests.
func (s *Server) CloseIdle() {
	s.cancel()
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	for _, c := range s.clients {
		c.CloseIdleConnections()
	}
}

// clientAddr returns the device address of a host:port client, or the
// invalid address when there is none.
func clientAddr(client string) netip.Addr {
	addr, _ := netip.ParseAddrPort(client)
	return addr.Addr()
}

// dropIPv6Hints removes ipv6hint from the HTTPS records of an unsigned reply,
// so a client that suppressed AAAA does not connect over IPv6 from a hint.
// DNSSEC requests keep the signed data unchanged, as in scopeRoutingReply.
func dropIPv6Hints(req, resp *dns.Msg) {
	if opt := req.IsEdns0(); opt != nil && opt.Do() {
		return
	}
	for _, section := range [2][]dns.RR{resp.Answer, resp.Extra} {
		for _, rr := range section {
			record, ok := rr.(*dns.HTTPS)
			if !ok {
				continue
			}
			before := len(record.Value)
			record.Value = slices.DeleteFunc(record.Value, func(value dns.SVCBKeyValue) bool {
				return value.Key() == dns.SVCB_IPV6HINT
			})
			if len(record.Value) != before {
				resp.AuthenticatedData = false
			}
		}
	}
}

func reply(req *dns.Msg, rcode int) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(req, rcode)
	m.RecursionAvailable = true
	return m
}

func blocked(req *dns.Msg, q dns.Question) *dns.Msg {
	m := reply(req, dns.RcodeSuccess)
	hdr := dns.RR_Header{Name: q.Name, Class: dns.ClassINET, Ttl: blockTTL}
	switch q.Qtype {
	case dns.TypeA:
		hdr.Rrtype = dns.TypeA
		m.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4zero}}
	case dns.TypeAAAA:
		hdr.Rrtype = dns.TypeAAAA
		m.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.IPv6zero}}
	}
	return m
}

func hostOf(addr string) string {
	h, _, _ := net.SplitHostPort(addr)
	return h
}

func portOf(addr string) uint16 {
	_, p, _ := net.SplitHostPort(addr)
	var n uint16
	fmt.Sscan(p, &n)
	return n
}
