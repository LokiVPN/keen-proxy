package dnsfront

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// fakeUpstream serves the specified A record over UDP and TCP.
func fakeUpstream(t *testing.T, ip string) model.Upstream {
	t.Helper()
	return upstreamWithResponse(t, func(r *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP(ip)}}
		return m
	})
}

// deadUpstream returns an address with no listener.
func deadUpstream(t *testing.T) model.Upstream {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	return model.Upstream{Kind: model.UpstreamUDP, Host: "127.0.0.1", Port: uint16(port)}
}

func startServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	cfg.Listen = "127.0.0.1:0"
	if cfg.Timeout == 0 {
		cfg.Timeout = 300 * time.Millisecond
	}
	s := New(cfg)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func query(t *testing.T, addr, network, name string, qtype uint16) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	c := &dns.Client{Net: network, Timeout: 3 * time.Second}
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("%s %s: %v", network, name, err)
	}
	return resp
}

func firstA(m *dns.Msg) string {
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok {
			return a.A.String()
		}
	}
	return ""
}

func TestFailoverUDPAndTCP(t *testing.T) {
	s := startServer(t, Config{Upstreams: []model.Upstream{deadUpstream(t), fakeUpstream(t, "1.2.3.4")}})
	for _, network := range []string{"udp", "tcp"} {
		if got := firstA(query(t, s.Addr(), network, "example.com", dns.TypeA)); got != "1.2.3.4" {
			t.Errorf("%s: response %q, want 1.2.3.4 from the second upstream", network, got)
		}
	}
	if s.ups[0].available(time.Now()) {
		t.Error("failed upstream must be quarantined")
	}
}

func TestFallbackWhenAllUpstreamsDown(t *testing.T) {
	fb := fakeUpstream(t, "5.6.7.8")
	s := startServer(t, Config{Upstreams: []model.Upstream{deadUpstream(t)}, Fallback: fb.Addr()})
	if got := firstA(query(t, s.Addr(), "udp", "example.com", dns.TypeA)); got != "5.6.7.8" {
		t.Errorf("response %q, want system resolver 5.6.7.8", got)
	}
}

func TestServfailWhenNothingAnswers(t *testing.T) {
	s := startServer(t, Config{Upstreams: []model.Upstream{deadUpstream(t)}})
	if rc := query(t, s.Addr(), "udp", "example.com", dns.TypeA).Rcode; rc != dns.RcodeServerFailure {
		t.Errorf("rcode = %s, want SERVFAIL", dns.RcodeToString[rc])
	}
	if !s.ups[0].available(time.Now()) {
		t.Error("quarantine resets after total failure to allow retries")
	}
}

func TestBlockedAndAAAA(t *testing.T) {
	s := startServer(t, Config{
		Upstreams: []model.Upstream{fakeUpstream(t, "1.2.3.4")},
		Blocked:   func(n string) bool { return strings.HasSuffix(n, "ads.example.com.") },
		DropAAAA:  true,
	})
	if got := firstA(query(t, s.Addr(), "udp", "x.ads.example.com", dns.TypeA)); got != "0.0.0.0" {
		t.Errorf("blocked domain: %q, want 0.0.0.0", got)
	}
	if m := query(t, s.Addr(), "udp", "example.com", dns.TypeAAAA); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
		t.Errorf("AAAA must be an empty NOERROR, got %v", m)
	}
}

// BlockReason learns which device asked: the source of a network query, or
// the address WithClient attaches for Resolve. KeenProxy's own queries have
// none. A block is journaled for that device.
func TestBlockReasonSeesTheClient(t *testing.T) {
	var mu sync.Mutex
	var asked []netip.Addr
	var journaled []string
	s := startServer(t, Config{
		Upstreams: []model.Upstream{fakeUpstream(t, "1.2.3.4")},
		BlockReason: func(name string, client netip.Addr) string {
			mu.Lock()
			defer mu.Unlock()
			asked = append(asked, client)
			if client == netip.MustParseAddr("127.0.0.1") {
				return "provider"
			}
			return ""
		},
		OnBlock: func(name, client, source string) {
			mu.Lock()
			defer mu.Unlock()
			journaled = append(journaled, source+" "+strings.Split(client, ":")[0])
		},
	})
	if got := firstA(query(t, s.Addr(), "udp", "ads.example", dns.TypeA)); got != "0.0.0.0" {
		t.Errorf("query from 127.0.0.1: %q, want a local block", got)
	}
	req := new(dns.Msg)
	req.SetQuestion("ads.example.", dns.TypeA)
	if got := firstA(s.Resolve(WithClient(context.Background(), "192.0.2.7:5353"), req)); got != "1.2.3.4" {
		t.Errorf("query from 192.0.2.7: %q, want the upstream answer", got)
	}
	s.Resolve(context.Background(), req)
	mu.Lock()
	defer mu.Unlock()
	want := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.7"), {}}
	if !slices.Equal(asked, want) || !slices.Equal(journaled, []string{"provider 127.0.0.1"}) {
		t.Errorf("BlockReason saw %v, journal %v", asked, journaled)
	}
}

func TestDoH(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req := new(dns.Msg)
		if r.Method != http.MethodPost || req.Unpack(body) != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		m := new(dns.Msg)
		m.SetReply(req)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("9.9.9.9")}}
		out, _ := m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(out)
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	var p uint16
	for _, c := range port {
		p = p*10 + uint16(c-'0')
	}
	s := New(Config{Upstreams: []model.Upstream{{Kind: model.UpstreamHTTPS, Host: host, Port: p, Path: "/dns-query"}}, TLSRoots: roots, Timeout: time.Second})
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	if got := firstA(s.Resolve(context.Background(), req)); got != "9.9.9.9" {
		t.Errorf("DoH: %q, want 9.9.9.9", got)
	}
}

func TestLocalNamesUseTheSystemResolver(t *testing.T) {
	upstream, local := fakeUpstream(t, "1.2.3.4"), fakeUpstream(t, "192.168.1.77")
	s := startServer(t, Config{Upstreams: []model.Upstream{upstream}, Local: local.Addr(), LocalDomains: []string{"Home"}})
	for name, want := range map[string]string{
		"nas":                       "192.168.1.77",
		"nas.lan":                   "192.168.1.77",
		"printer.home.arpa":         "192.168.1.77",
		"router.home":               "192.168.1.77",
		"77.1.168.192.in-addr.arpa": "192.168.1.77",
		"5.0.16.172.in-addr.arpa":   "192.168.1.77",
		"1.0.0.10.in-addr.arpa":     "192.168.1.77",
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa": "192.168.1.77",
		"example.com":             "1.2.3.4",
		"lan.example.com":         "1.2.3.4",
		"8.8.8.8.in-addr.arpa":    "1.2.3.4",
		"5.0.32.172.in-addr.arpa": "1.2.3.4",
	} {
		if got := firstA(query(t, s.Addr(), "udp", name, dns.TypeA)); got != want {
			t.Errorf("%s: answer %q, want %s", name, got, want)
		}
	}
}

func TestLocalNamesNeverLeakToUpstreams(t *testing.T) {
	s := startServer(t, Config{Upstreams: []model.Upstream{fakeUpstream(t, "1.2.3.4")}, Local: deadUpstream(t).Addr()})
	if rc := query(t, s.Addr(), "udp", "nas.lan", dns.TypeA).Rcode; rc != dns.RcodeServerFailure {
		t.Errorf("rcode = %s, want SERVFAIL while the system resolver is down", dns.RcodeToString[rc])
	}
}

// A DNS route through a connection must not carry LAN names into the tunnel:
// the VPN server would ask its own loopback resolver.
func TestLocalNamesBypassTheDNSTunnel(t *testing.T) {
	local := fakeUpstream(t, "192.168.1.77")
	// The server dials from its own goroutines; UDP replies are no happens-before edge.
	var mu sync.Mutex
	var tunneled []string
	tunnel := func(_ context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		tunneled = append(tunneled, network+" "+address)
		mu.Unlock()
		return nil, errors.New("tunnel down")
	}
	dials := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(tunneled)
	}
	s := startServer(t, Config{Upstreams: []model.Upstream{fakeUpstream(t, "1.2.3.4")}, DialContext: tunnel, Local: local.Addr()})
	if got := firstA(query(t, s.Addr(), "udp", "nas.lan", dns.TypeA)); got != "192.168.1.77" {
		t.Errorf("nas.lan: answer %q, want the system resolver's 192.168.1.77", got)
	}
	if got := dials(); len(got) != 0 {
		t.Errorf("local name went through the tunnel: %v", got)
	}
	if rc := query(t, s.Addr(), "udp", "example.com", dns.TypeA).Rcode; rc != dns.RcodeServerFailure || len(dials()) == 0 {
		t.Errorf("public names must still use the tunnel: rcode %s, dials %v", dns.RcodeToString[rc], dials())
	}
}

// Every exchange with the system resolver is reported, so the daemon can
// count the share of timeouts rather than only the warnings.
func TestSystemResolverExchangesAreReported(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	var reports []error
	var mu sync.Mutex
	report := func(err error) { mu.Lock(); reports = append(reports, err); mu.Unlock() }

	s := startServer(t, Config{Fallback: silent.LocalAddr().String(), OnSystemResolver: report})
	if rc := query(t, s.Addr(), "udp", "example.com", dns.TypeA).Rcode; rc != dns.RcodeServerFailure {
		t.Fatalf("rcode = %s, want SERVFAIL", dns.RcodeToString[rc])
	}
	answering := startServer(t, Config{Fallback: fakeUpstream(t, "5.6.7.8").Addr(), OnSystemResolver: report})
	if got := firstA(query(t, answering.Addr(), "udp", "example.com", dns.TypeA)); got != "5.6.7.8" {
		t.Fatalf("response %q, want 5.6.7.8", got)
	}
	mu.Lock()
	defer mu.Unlock()
	var netErr net.Error
	if len(reports) != 2 || !errors.As(reports[0], &netErr) || !netErr.Timeout() || reports[1] != nil {
		t.Fatalf("reports = %v, want a timeout and then success", reports)
	}
}
