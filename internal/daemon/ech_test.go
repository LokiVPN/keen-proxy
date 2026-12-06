package daemon

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

// echUpstream answers every HTTPS query with a ServiceMode binding that
// carries ECH and returns its address as a DNS upstream setting.
func echUpstream(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg).SetReply(r)
			if q := r.Question[0]; q.Qtype == dns.TypeHTTPS {
				rr, err := dns.NewRR(q.Name + " 60 IN HTTPS 1 . alpn=h2 ech=AAE=")
				if err != nil {
					panic(err)
				}
				m.Answer = []dns.RR{rr}
			}
			_ = w.WriteMsg(m)
		})}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return "udp://" + pc.LocalAddr().String()
}

// hasECH asks the DNS listener at addr for the HTTPS record of name, as a
// device does, and reports whether the binding still carries ECH.
func hasECH(t *testing.T, addr, name string) bool {
	t.Helper()
	q := new(dns.Msg).SetQuestion(dns.Fqdn(name), dns.TypeHTTPS)
	r, _, err := (&dns.Client{Net: "udp", Timeout: 3 * time.Second}).Exchange(q, addr)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Answer) != 1 {
		t.Fatalf("%s HTTPS: %v", name, r)
	}
	for _, kv := range r.Answer[0].(*dns.HTTPS).Value {
		if kv.Key() == dns.SVCB_ECHCONFIG {
			return true
		}
	}
	return false
}

// Domains of provider rules lose ECH at the listener like group domains, and
// follow subscription refreshes and Apply without a DNS restart.
func TestECHPolicyCoversProviderRules(t *testing.T) {
	d, cfg, p := newRulesTestDaemon(t)
	cfg.DNS.Listen = "127.0.0.1:0"
	cfg.DNS.Upstreams = []string{echUpstream(t)}
	withLAN(cfg)
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	srv := dnsServer(d)
	addr := srv.Addr()
	for name, want := range map[string]bool{
		"www.video.example":  false, // group and provider rule
		"www.direct.example": false, // provider rule only
		`a\.direct.example`:  true,  // an escaped dot is label text
		"www.unused.example": true,  // not listed yet
		"other.example":      true,
	} {
		if got := hasECH(t, addr, name); got != want {
			t.Errorf("%s keeps ECH = %t, want %t", name, got, want)
		}
	}

	runSubscriptionTestWorker(t, d)
	p.useProfile("/geosite.dat", "/geoip.dat", "geosite:unused")
	refreshProviderRules(t, d, func(got SubscriptionStatus) bool { return got.State == subscription.StateReady })
	if dnsServer(d) != srv {
		t.Fatal("the refresh restarted the DNS listener")
	}
	if hasECH(t, addr, "www.unused.example") {
		t.Error("a refreshed provider rule kept ECH")
	}

	off := cfg.Clone()
	off.ProviderRules.Off = true
	if err := d.Apply(t.Context(), off); err != nil {
		t.Fatal(err)
	}
	addr = dnsServer(d).Addr()
	if !hasECH(t, addr, "www.direct.example") {
		t.Error("turning provider rules off did not restore ECH")
	}
	if hasECH(t, addr, "www.video.example") {
		t.Error("a group domain regained ECH with provider rules off")
	}
}
