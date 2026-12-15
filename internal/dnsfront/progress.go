package dnsfront

import (
	"strings"

	"github.com/miekg/dns"
)

const progressSuffix = ".keenproxy-progress.invalid."

// ProgressName keeps a fresh nonce in the question so a delayed answer from
// an earlier probe cannot acknowledge a new one.
func ProgressName(nonce string) string {
	return nonce + progressSuffix
}

func writeProgress(w dns.ResponseWriter, q *dns.Msg, key string) {
	resp := reply(q, dns.RcodeRefused)
	question := q.Question[0]
	if clientAddr(w.RemoteAddr().String()).IsLoopback() &&
		question.Qclass == dns.ClassINET && question.Qtype == dns.TypeTXT &&
		!strings.Contains(strings.TrimSuffix(strings.ToLower(question.Name), progressSuffix), ".") {
		resp.Rcode = dns.RcodeSuccess
		resp.Answer = []dns.RR{&dns.TXT{
			Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET},
			Txt: []string{key},
		}}
	}
	_ = w.WriteMsg(resp)
}
