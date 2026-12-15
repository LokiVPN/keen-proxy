package main

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/daemon"
	"github.com/ordo-systems/keen-proxy/internal/dnsfront"
)

var errNonLocalProbe = errors.New("DNS progress requires a locally reachable listener")

// serveDNSProgress drives the real UDP and TCP handler with a fresh query
// that is answered locally. The independent OpenWrt observer owns deadlines
// and restart decisions, even if this process stops answering entirely.
func serveDNSProgress(d *daemon.Daemon, w http.ResponseWriter, r *http.Request) {
	before := d.DNSProgress()
	challenge := r.URL.Query().Get("challenge")
	if len(challenge) > 64 || challenge == "" || strings.Trim(challenge, "0123456789-") != "" ||
		r.URL.Query().Get("pid") != strconv.Itoa(before.PID) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.Header().Set("X-Keenproxy-Challenge", challenge)
	switch {
	case before.Inactive:
		w.WriteHeader(http.StatusNoContent)
	case before.Address == "":
		w.WriteHeader(http.StatusTooEarly)
	default:
		err := probeDNSProgress(before)
		after := d.DNSProgress()
		switch {
		case before != after:
			w.WriteHeader(http.StatusTooEarly)
		case errors.Is(err, errNonLocalProbe):
			w.WriteHeader(http.StatusUnprocessableEntity)
		case err != nil:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

func probeDNSProgress(progress daemon.DNSProgress) error {
	addr, err := netip.ParseAddrPort(progress.Address)
	if err != nil || progress.Key == "" {
		return errors.New("invalid DNS progress target")
	}
	host := addr.Addr().Unmap()
	loop := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	family := "4"
	if host.Is6() {
		loop, family = netip.IPv6Loopback(), "6"
	}
	if host.IsUnspecified() {
		host = loop
	}
	if host.IsLinkLocalUnicast() || !localProbeAddress(host) {
		return errNonLocalProbe
	}
	endpoint := netip.AddrPortFrom(host, addr.Port()).String()
	for _, proto := range []string{"udp", "tcp"} {
		var source net.Addr = &net.UDPAddr{IP: loop.AsSlice()}
		if proto == "tcp" {
			source = &net.TCPAddr{IP: loop.AsSlice()}
		}
		name := dnsfront.ProgressName(strings.ToLower(rand.Text()))
		q := new(dns.Msg).SetQuestion(name, dns.TypeTXT)
		client := dns.Client{Net: proto + family, Timeout: time.Second, Dialer: &net.Dialer{LocalAddr: source}}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		resp, _, err := client.ExchangeContext(ctx, q, endpoint)
		cancel()
		if err != nil {
			return err
		}
		if resp.Rcode == dns.RcodeSuccess && len(resp.Question) == 1 && resp.Question[0] == q.Question[0] &&
			len(resp.Answer) == 1 {
			if answer, ok := resp.Answer[0].(*dns.TXT); ok &&
				answer.Hdr.Name == name && len(answer.Txt) == 1 && answer.Txt[0] == progress.Key {
				continue
			}
		}
		return errors.New("DNS handler did not acknowledge the fresh probe")
	}
	return nil
}

func localProbeAddress(host netip.Addr) bool {
	if host.IsLoopback() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		if p, err := netip.ParsePrefix(addr.String()); err == nil && p.Addr().Unmap() == host {
			return true
		}
	}
	return false
}
