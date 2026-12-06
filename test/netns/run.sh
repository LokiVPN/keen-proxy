#!/bin/sh
# Run real interception tests inside isolated network namespaces.
# make integration supplies /work/keenproxy in a privileged disposable container.
#
#   client (192.168.77.10) --br0-- router (this namespace) --veth-- wan (198.51.100.2)
#
# There is no router NAT. WAN has a return route only for the DNS bypass source;
# successful client HTTP still requires the embedded engine to carry the connection.
set -eu

KEENPROXY=/work/keenproxy
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "ok   $*"; }

update-alternatives --set iptables /usr/sbin/iptables-legacy >/dev/null 2>&1 || true
# IPv6 keeps Debian's nftables backend: CI kernels may lack the legacy ip6table_nat module.
echo 1 >/proc/sys/net/ipv4/ip_forward

# --- Isolated LAN/router/WAN topology
ip netns add client
ip netns add wan
# A fixed MAC: a bridge otherwise takes its lowest port MAC, so removing a
# port can change it and leave clients' ARP entries pointing nowhere.
ip link add br0 address 02:00:00:00:77:01 type bridge && ip addr add 192.168.77.1/24 dev br0 && ip link set br0 up
ip link add veth-c type veth peer name eth0 netns client
ip link set veth-c master br0 up
ip -n client addr add 192.168.77.10/24 dev eth0
ip -n client addr add 192.168.77.11/24 dev eth0 # DNS forwarder source
ip -n client link set eth0 up && ip -n client link set lo up
ip -n client route add default via 192.168.77.1
ip link add veth-w type veth peer name eth0 netns wan
ip addr add 198.51.100.1/24 dev veth-w && ip link set veth-w up
ip -n wan addr add 198.51.100.2/24 dev eth0
ip -n wan addr add 198.51.100.3/24 dev eth0 # ordinary site; .2 hosts DNS and tunnel servers
ip -n wan addr add 198.51.100.4/24 dev eth0 # Steam: reachable directly, but mapped to Finland by GeoIP
ip -n wan addr add 198.51.100.5/24 dev eth0 # DNS fallback: RU, direct without a rule
ip -n wan link set eth0 up && ip -n wan link set lo up
ip -n wan route add 192.168.77.11/32 via 198.51.100.1
# IPv6: the router has no route to the hidden 2001:db8:113::/48 site and does
# not forward IPv6 from the LAN, so only the engine can reach it.
ip addr add fd77::1/64 dev br0 nodad
ip -n client addr add fd77::10/64 dev eth0 nodad
ip -n client -6 route add default via fd77::1
ip -n wan addr add 2001:db8:113::80/128 dev lo

# --- Synthetic internet: controlled DNS and HTTP targets
ECH_RDATA=$(python3 /work/test/netns/ech-client.py rr)
ip netns exec wan dnsmasq -k --no-resolv --no-hosts --listen-address=198.51.100.2,198.51.100.3 --bind-interfaces \
	--local-ttl=5 --address=/fallback.test/198.51.100.5 --address=/unrelated.test/198.51.100.5 \
	--dns-rr="fallback.test,65,$ECH_RDATA" --dns-rr="unrelated.test,65,$ECH_RDATA" --address=/example.test/198.51.100.2 --address=/ads.test/198.51.100.2 \
	--address=/provads.test/198.51.100.3 --address=/provdirect.test/198.51.100.4 --log-queries --log-facility=/tmp/dnsmasq.log &
ip netns exec wan python3 -u -m http.server 80 --bind 198.51.100.3 >/tmp/http.log 2>&1 &
ip netns exec wan python3 -u -m http.server 80 --bind 198.51.100.4 >/tmp/steam.log 2>&1 &
ip netns exec wan python3 -u -m http.server 80 --bind 198.51.100.5 >/tmp/fallback-http.log 2>&1 &
# Hidden targets exist only inside the WAN namespace and have no router route.
# Reaching them proves use of the configured tunnel server.
ip -n wan addr add 203.0.113.80/32 dev lo
ip -n wan addr add 203.0.113.81/32 dev lo
ip netns exec wan python3 -u -m http.server 80 --bind 203.0.113.80 >/tmp/hidden.log 2>&1 &
ip netns exec wan python3 -u -m http.server 80 --bind 203.0.113.81 >/tmp/hidden2.log 2>&1 &
ip netns exec wan python3 -u -m http.server 80 --bind 2001:db8:113::80 >/tmp/hidden6.log 2>&1 &
cat >/tmp/server.json <<'JSON'
{
  "log": {"level": "info"},
  "inbounds": [
    {"type": "shadowsocks", "listen": "198.51.100.2", "listen_port": 8388, "method": "aes-128-gcm", "password": "test-pass"},
    {"type": "vless", "listen": "198.51.100.2", "listen_port": 8443, "users": [{"uuid": "11111111-2222-3333-4444-555555555555"}]},
    {"type": "vless", "tag": "node-a", "listen": "198.51.100.2", "listen_port": 8445, "users": [{"uuid": "11111111-2222-3333-4444-555555555555"}]},
    {"type": "vless", "tag": "node-b", "listen": "198.51.100.2", "listen_port": 8446, "users": [{"uuid": "11111111-2222-3333-4444-555555555555"}]}
  ],
  "outbounds": [{"type": "direct"}]
}
JSON
ip netns exec wan /work/sbserver /tmp/server.json >/tmp/sbserver.log 2>&1 &
# The primary server starts offline to exercise failover before recovery.
cat >/tmp/server-main.json <<'JSON'
{
  "log": {"level": "info"},
  "inbounds": [{"type": "shadowsocks", "listen": "198.51.100.2", "listen_port": 8389, "method": "aes-128-gcm", "password": "test-pass"}],
  "outbounds": [{"type": "direct"}]
}
JSON
sleep 1

# --- Establish the negative control before enabling interception
if ip netns exec client curl -s -m 3 -o /dev/null http://198.51.100.3/; then
	fail "HTTP must fail without keenProxy (no NAT)"
fi
ok "client HTTP fails without keenProxy"
if ip netns exec client curl -6 -s -m 3 -o /dev/null 'http://[2001:db8:113::80]/'; then
	fail "IPv6 HTTP must fail without keenProxy (no route)"
fi
ok "client IPv6 HTTP fails without keenProxy"

/work/mkgeo /tmp/geo.mmdb 198.51.100.0/24=RU 198.51.100.4/32=FI 203.0.113.0/24=FI
SS="ss://$(printf 'aes-128-gcm:test-pass' | base64 | tr -d '=\n')@198.51.100.2:8388"
SS_MAIN="ss://$(printf 'aes-128-gcm:test-pass' | base64 | tr -d '=\n')@198.51.100.2:8389"
# An HTTPS subscription provider with a Happ routing profile. KeenProxy trusts
# its self-signed certificate through SSL_CERT_FILE.
echo 'vless://11111111-2222-3333-4444-555555555555@198.51.100.2:8443?type=tcp&encryption=none#Provider' >/tmp/provider-nodes.txt
cat >/tmp/provider-profile.json <<'JSON'
{"Name": "Netns", "GlobalProxy": "false", "DirectSites": ["domain:provdirect.test"], "BlockSites": ["domain:provads.test"], "Geositeurl": "https://198.51.100.2:8444/unused-geosite.dat", "Geoipurl": "https://198.51.100.2:8444/unused-geoip.dat"}
JSON
cat >/tmp/provider-failed-profile.json <<'JSON'
{"Name": "Unavailable data", "GlobalProxy": true, "DirectSites": ["geosite:synthetic"], "Geositeurl": "https://198.51.100.2:8444/missing-geosite.dat"}
JSON
cat >/tmp/provider-reserve-nodes.txt <<'NODES'
vless://11111111-2222-3333-4444-555555555555@198.51.100.2:8445?type=tcp&encryption=none#Node-A
vless://11111111-2222-3333-4444-555555555555@198.51.100.2:8446?type=tcp&encryption=none#Node-B
NODES
ip netns exec wan /work/provider 198.51.100.2:8444 /tmp/provider-ca.pem /tmp/provider-nodes.txt /tmp/provider-profile.json \
	/sub-failed /tmp/provider-nodes.txt /tmp/provider-failed-profile.json \
	/sub-reserve /tmp/provider-reserve-nodes.txt /tmp/provider-profile.json >/tmp/provider.log 2>&1 &
for i in $(seq 1 50); do [ -s /tmp/provider-ca.pem ] && break; sleep 0.1; done
[ -s /tmp/provider-ca.pem ] || { cat /tmp/provider.log; fail "subscription provider did not start"; }
# This Debian router is not OpenWrt, so IPv6 interception needs ipv6: on.
cat >/tmp/config.yaml <<YAML
lan: {interface: br0}
dns: {listen: "0.0.0.0:5354", upstreams: ["udp://198.51.100.2:53"], fallback: "127.0.0.1:53", bypass_sources: ["192.168.77.11"]}
intercept: {mode: redirect, ipv6: "on"}
geoip: {file: /tmp/geo.mmdb}
connections:
  - {id: ss, type: link, link: "$SS"}
  - {id: vless, type: link, link: "vless://11111111-2222-3333-4444-555555555555@198.51.100.2:8443?type=tcp"}
  - {id: main, name: Main, type: link, link: "$SS_MAIN", fallback: vless}
failover: {url: "http://203.0.113.80/", interval: 1, down_after: 2, up_after: 3}
groups:
  - {name: Advertising, target: block, entries: ["ads.test"]}
  - {name: All except Russia, target: ss, countries: [RU], except: true}
  - {name: Via VLESS, target: vless, entries: ["hidden.test"]}
  - {name: Steam direct, target: direct, entries: ["steam.test"]}
  - {name: With fallback, target: main, entries: ["backup.test"]}
networks:
  - {name: LAN, cidr: 192.168.77.0/24, mode: split}
YAML

SSL_CERT_FILE=/tmp/provider-ca.pem $KEENPROXY -config /tmp/config.yaml -rule-sets /tmp/rule-sets -watch 1s \
	-iptables /usr/sbin/iptables -iptables-restore /usr/sbin/iptables-restore >/tmp/keenproxy.log 2>&1 &
KPID=$!
for i in $(seq 1 50); do
	iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null && break
	kill -0 $KPID 2>/dev/null || { cat /tmp/keenproxy.log; fail "keenProxy exited"; }
	sleep 0.2
done
iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null || { cat /tmp/keenproxy.log; fail "interception rules were not installed"; }
ok "keenProxy started with interception rules installed"
# IPv6 rules follow the IPv4 family within the same Apply.
for table in nat:KEENPROXY_TCP nat:KEENPROXY_DNS; do
	for i in $(seq 1 25); do
		ip6tables -t "${table%%:*}" -C PREROUTING -j "${table#*:}" 2>/dev/null && break
		sleep 0.2
	done
	ip6tables -t "${table%%:*}" -C PREROUTING -j "${table#*:}" 2>/dev/null || { cat /tmp/keenproxy.log; fail "IPv6 jump $table missing"; }
done
ok "IPv6 interception rules installed next to IPv4"

# --- Intercept UDP/TCP DNS to any destination and block a selected domain
a=$(ip netns exec client dig +short +time=2 +tries=1 @8.8.8.8 example.test A)
[ "$a" = "198.51.100.2" ] || fail "DNS UDP: '$a'"
ok "UDP DNS intercepted (our frontend answered a query to 8.8.8.8)"
a=$(ip netns exec client dig +tcp +short +time=2 +tries=1 @8.8.8.8 example.test A)
[ "$a" = "198.51.100.2" ] || fail "DNS TCP: '$a'"
ok "TCP DNS intercepted"
a=$(ip netns exec client dig -b 192.168.77.10 +short +time=2 +tries=1 @192.168.77.1 x.ads.test A)
[ "$a" = "0.0.0.0" ] || fail "blocking: '$a'"
ok "blocked domain → 0.0.0.0"
for transport in +notcp +tcp; do
	# .3 is not a tunnel endpoint: the generic TCP redirect would capture this without the source exception.
	name="bypass-${transport#+}.ads.test"
	a=$(ip netns exec client dig "$transport" -b 192.168.77.11 +short +time=2 +tries=1 @198.51.100.3 "$name" A)
	[ "$a" = "198.51.100.2" ] || fail "DNS bypass ($transport): '$a'"
	grep -Fq "query[A] $name from 192.168.77.11" /tmp/dnsmasq.log || fail "DNS bypass ($transport) did not reach WAN directly"
	a=$(ip netns exec client dig "$transport" -b 192.168.77.10 +short +time=2 +tries=1 @198.51.100.3 "$name" A)
	[ "$a" = "0.0.0.0" ] || fail "DNS interception for other clients ($transport): '$a'"
done
ok "DNS bypass permits UDP/TCP port 53 only for the configured source"
r=$(ip netns exec client curl --interface 192.168.77.11 -s -m 5 -o /dev/null -w '%{http_code}' http://198.51.100.3/)
[ "$r" = "200" ] && grep -q '^198.51.100.1 ' /tmp/http.log || fail "DNS bypass must not exempt HTTP"
ok "DNS bypass source still uses TCP application interception"

# --- IPv6: DNS to any resolver and TCP reach the engine
a=$(ip netns exec client dig -6 +short +time=2 +tries=1 @2001:4860:4860::8888 example.test A)
[ "$a" = "198.51.100.2" ] || fail "IPv6 DNS hijack: '$a'"
a=$(ip netns exec client dig -6 +short +time=2 +tries=1 @fd77::1 x.ads.test AAAA)
[ "$a" = "::" ] || fail "IPv6 DNS blocking: '$a'"
ok "IPv6 DNS intercepted: a query to a public resolver and a blocked name were answered by KeenProxy"
ip netns exec client curl -6 -s -m 5 -o /dev/null 'http://[2001:db8:113::80]/' || { cat /tmp/keenproxy.log /tmp/sbserver.log; fail "IPv6 HTTP through the tunnel"; }
grep -q 'inbound/shadowsocks.*2001:db8:113::80' /tmp/sbserver.log || { cat /tmp/sbserver.log; fail "IPv6 connection did not arrive through Shadowsocks"; }
ok "IPv6 client HTTP reached an unrouted site through the Shadowsocks tunnel"

# --- Prove TCP forwarding through sing-box
ip netns exec client curl -s -m 5 -o /dev/null http://198.51.100.3/ || { cat /tmp/keenproxy.log; fail "HTTP through keenProxy"; }
grep -q '^198.51.100.1 ' /tmp/http.log || fail "server must see the router address: $(cat /tmp/http.log)"
ok "client HTTP passed through sing-box (server sees 198.51.100.1)"

# --- Hidden targets require the tunnel server in the WAN namespace
ip netns exec client curl -s -m 5 -o /dev/null http://203.0.113.80/ || { cat /tmp/keenproxy.log /tmp/sbserver.log; fail "Shadowsocks: restricted site is unavailable"; }
grep -q 'inbound/shadowsocks.*203.0.113.80' /tmp/sbserver.log || { cat /tmp/sbserver.log; fail "connection did not arrive through Shadowsocks"; }
ok "all-except-Russia group routed the restricted site through Shadowsocks"
# Sniffed HTTP Host selects VLESS; address .81 is absent from explicit groups.
ip netns exec client curl -s -m 5 -o /dev/null -H 'Host: hidden.test' http://203.0.113.81/ || { cat /tmp/keenproxy.log /tmp/sbserver.log; fail "domain-based VLESS route"; }
grep -q 'inbound/vless.*203.0.113.81' /tmp/sbserver.log || { cat /tmp/sbserver.log; fail "connection did not arrive through VLESS"; }
ok "explicit domain wins over country: hidden.test used VLESS instead of Shadowsocks"
# Explicit domain routing precedes country rules within a routed policy.
# The same address without a hostname takes the country-selected tunnel.
ip netns exec client curl -s -m 5 -o /dev/null -H 'Host: steam.test' http://198.51.100.4/ || { cat /tmp/keenproxy.log; fail "Steam direct"; }
grep -q '^198.51.100.1 ' /tmp/steam.log || { cat /tmp/steam.log; fail "Steam must connect directly (server sees the router)"; }
ip netns exec client curl -s -m 5 -o /dev/null http://198.51.100.4/ || { cat /tmp/keenproxy.log; fail "Finnish address without a domain"; }
grep -q 'inbound/shadowsocks.*198.51.100.4' /tmp/sbserver.log || { cat /tmp/sbserver.log; fail "Finnish address without a domain must use Shadowsocks"; }
# Router-originated traffic, such as subscription downloads and probe reports,
# stays outside interception: the same address that a client reaches through
# Shadowsocks is fetched directly from the router namespace.
tunneled=$(grep -c 'inbound/shadowsocks.*198.51.100.4' /tmp/sbserver.log)
curl -s -m 5 -o /dev/null http://198.51.100.4/ || fail "router HTTP to a WAN site"
sleep 0.5
[ "$(grep -c 'inbound/shadowsocks.*198.51.100.4' /tmp/sbserver.log)" = "$tunneled" ] || { cat /tmp/sbserver.log; fail "router-originated HTTP entered the tunnel"; }
ok "router-originated HTTP bypasses interception (probe reports leave directly)"
ok "outside-Russia tunnel with Steam direct: steam.test used direct, the same IP without a domain used Shadowsocks"

# --- The live tracker must account for bytes on each selected outbound
TOKEN=$(cat /opt/etc/keenproxy/token 2>/dev/null || true)
STATS=$(curl -s -m 5 -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8086/api/stats)
echo "$STATS" | python3 -c '
import json, sys
s = json.load(sys.stdin)
o = {x["tag"]: x for x in s["outbounds"] or []}
assert o.get("ss", {}).get("down_total", 0) > 0, o.get("ss")
assert o.get("vless", {}).get("down_total", 0) > 0, o.get("vless")
assert o.get("direct", {}).get("down_total", 0) > 0, o.get("direct")
' || { echo "$STATS"; fail "statistics did not count tunnel traffic"; }
HOSTS=$(curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/stats/hosts?tag=vless")
echo "$HOSTS" | grep -q '203.0.113.81\|hidden.test' || { echo "$HOSTS"; fail "host is missing from the VLESS traffic table"; }
ok "statistics API counted ss/vless/direct bytes and listed the VLESS host"

# --- Read process counters after two procfs samples.
for attempt in $(seq 1 12); do
    STATS=$(curl -fsS -m 5 -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8086/api/stats)
    if echo "$STATS" | python3 -c '
import json, sys
process = json.load(sys.stdin)["system"].get("process", {})
sys.exit(not (process.get("rss_bytes", 0) > 0 and 0 <= process.get("cpu", -1) <= 100))
'; then
        break
    fi
    [ "$attempt" -lt 12 ] || fail "KeenProxy CPU or RSS is missing from live statistics"
    sleep 1
done
ok "statistics API reported live KeenProxy CPU and RSS"

# --- Verify route explanations, audit events and on-disk journal export
ROUTES=$(curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/journal/routes?limit=200")
echo "$ROUTES" | python3 -c '
import json, sys
e = json.load(sys.stdin)["entries"]
def find(host, out):
    for x in e:
        if x["host"] == host and x["outbound"] == out:
            return x
    raise SystemExit("missing record %s → %s: %s" % (host, out, [(x["host"], x["outbound"], x["rule"]) for x in e]))
assert find("steam.test", "direct")["rule"] == "network «LAN»: group «Steam direct»", find("steam.test", "direct")
assert find("hidden.test", "vless")["rule"] == "network «LAN»: group «Via VLESS»", find("hidden.test", "vless")
ss = find("198.51.100.4", "ss")
assert ss["rule"] == "network «LAN»: group «All except Russia» (all except RU)", ss
assert ss["client"].startswith("192.168.77.10:"), ss
' || { echo "$ROUTES" | head -c 3000; fail "routing journal"; }
AUDIT=$(curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/journal/audit")
echo "$AUDIT" | grep -q 'Start keenProxy' || { echo "$AUDIT"; fail "startup audit record is missing"; }
[ -s /tmp/journal/routes.jsonl ] && [ -s /tmp/journal/audit.jsonl ] || { ls -la /tmp/journal; fail "journals are not written to disk"; }
ok "journal: Steam direct and country routes, startup audit and files"

# --- DNS fallback: a live rule-set reload changes routing.
api_get() { curl -fsS -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/$1"; }
api_post() { curl -fsS -m 10 -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d "$2" "http://127.0.0.1:8086/api/$1"; }

# Remove the exception through the configuration endpoint.
api_get config | python3 -c 'import json,sys; c=json.load(sys.stdin); del c["dns"]["bypass_sources"]; print(json.dumps(c))' >/tmp/dns-no-bypass.json
curl -fsS -m 10 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
	--data-binary @/tmp/dns-no-bypass.json http://127.0.0.1:8086/api/config >/dev/null || fail "clear DNS bypass"
for transport in +notcp +tcp; do
	a=$(ip netns exec client dig "$transport" -b 192.168.77.11 +short +time=2 +tries=1 @198.51.100.3 x.ads.test A)
	[ "$a" = "0.0.0.0" ] || fail "DNS interception not restored on Apply ($transport): '$a'"
done
ok "clearing DNS bypass through Apply restores UDP/TCP interception"

ech_dns() { ip netns exec client dig "$3" +short +time=2 +tries=1 @192.168.77.1 "$1" "$2"; }
before=$(ech_dns fallback.test HTTPS +notcp)
case "$before" in *' ech='*) ;; *) fail "ECH missing before adding the domain rule: $before";; esac
api_get config | python3 -c 'import json,sys; c=json.load(sys.stdin);c["groups"].append({"name":"DNS reserve","target":"vless","entries":["fallback.test"]});print(json.dumps(c))' >/tmp/dns-config.json
curl -fsS -m 10 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data-binary @/tmp/dns-config.json http://127.0.0.1:8086/api/config >/dev/null || fail "DNS group apply"
# The daemon resolves configured names itself within about a second of Apply.
dns_routed() {
 api_get 'journal/routes?limit=200' | python3 -c 'import json,sys; assert any(x.get("ip")=="198.51.100.5" and x["outbound"]=="vless" and "DNS" in x["rule"] for x in json.load(sys.stdin)["entries"])' 2>/dev/null
}
for i in $(seq 1 100); do
 ip netns exec client curl -s -m 2 --http1.0 -H 'Host:' http://198.51.100.5/ >/dev/null || true
 dns_routed && break
 sleep 0.1
done
dns_routed || { cat /tmp/keenproxy.log; fail "no-SNI DNS fallback"; }
ip netns exec client curl -fsS -m 3 -H 'Host: unrelated.test' http://198.51.100.5/ >/dev/null
api_get 'journal/routes?limit=200' | python3 -c 'import json,sys; assert any(x["host"]=="unrelated.test" and x["outbound"]=="direct" for x in json.load(sys.stdin)["entries"])' || fail "shared IP overrode Host"
for transport in +notcp +tcp; do
	target=$(ech_dns fallback.test HTTPS "$transport")
	other=$(ech_dns unrelated.test HTTPS "$transport")
	[ "$target" = '1 .' ] || fail "routed domain did not keep its HTTPS record without ECH ($transport): $target"
	[ "$other" = "$before" ] || fail "unrelated domain lost ECH ($transport): $other"
	target=$(ip netns exec client dig -6 "$transport" +short +time=2 +tries=1 @fd77::1 fallback.test HTTPS)
	[ "$target" = '1 .' ] || fail "routed domain kept ECH over IPv6 DNS ($transport): $target"
done
for name in fallback.test unrelated.test; do
	address=$(ech_dns "$name" A +notcp)
	[ "$address" = "198.51.100.5" ] || fail "$name no longer resolves to the shared address"
	answer=$(ech_dns "$name" HTTPS +notcp)
	ip netns exec client python3 /work/test/netns/ech-client.py "$name" "$address" "$answer"
done
api_get 'journal/routes?limit=200' | python3 -c '
import json,sys
entries=json.load(sys.stdin)["entries"]
assert any(x["host"]=="fallback.test" and x["outbound"]=="vless" and "DNS IP fallback" not in x["rule"] for x in entries), entries[:6]
assert any(x["host"]=="public.ech.test" and x["outbound"]=="direct" for x in entries), entries[:6]
' || fail "HTTPS DNS policy did not separate TLS routes at a shared address"
ok "DNS HTTPS: configured domain SNI routes through VLESS, unrelated ECH stays direct"
# Wait past the resolved entry's TTL: dnsmasq runs with local-ttl=5, so 7 seconds expire it.
sleep 7
expired_direct() {
 ip netns exec client curl -fsS -m 3 --http1.0 -H 'Host:' http://198.51.100.5/ >/dev/null
 api_get 'journal/routes?limit=200' | python3 -c 'import json,sys; r=[x for x in json.load(sys.stdin)["entries"] if x.get("ip")=="198.51.100.5" and x.get("host")=="198.51.100.5"]; assert r and r[0]["outbound"]=="direct"' 2>/dev/null
}
for i in $(seq 1 15); do expired_direct && break; sleep 0.2; done
expired_direct || fail "expired DNS still routes"
ok "DNS reserve: no-SNI via VLESS, readable Host direct, TTL expiry removed route"
dns_reserve() {
	api_get config | python3 -c 'import json,sys; c=json.load(sys.stdin); [g.update(disabled=sys.argv[1]=="off") for g in c["groups"] if g["name"]=="DNS reserve"]; print(json.dumps(c))' "$1" >/tmp/dns-config-toggle.json
	curl -fsS -m 10 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data-binary @/tmp/dns-config-toggle.json http://127.0.0.1:8086/api/config >/dev/null || fail "DNS group $1"
}
dns_reserve off
for transport in +notcp +tcp; do
	target=$(ech_dns fallback.test HTTPS "$transport")
	[ "$target" = "$before" ] || fail "disabling the rule through Apply did not restore ECH ($transport): $target"
done
dns_reserve on
ok "DNS HTTPS: disabling the domain rule through Apply restores ECH"

# --- Simulate firmware removing an interception jump; the watchdog repairs it
iptables -t nat -D PREROUTING -j KEENPROXY_TCP
for i in $(seq 1 25); do
	iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null && break
	sleep 0.2
done
iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null || fail "watchdog did not restore the removed jump"
ip netns exec client curl -s -m 5 -o /dev/null http://198.51.100.3/ || fail "HTTP after recovery"
ok "watchdog restored the removed jump and HTTP works again"
# The watchdog records the repair after verifying both families, which can
# finish after the restored IPv4 jump already carries traffic.
watchdog_audited() {
	curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/journal/audit?actor=watchdog" | grep -q 'Interception rules restored'
}
for i in $(seq 1 25); do watchdog_audited && break; sleep 0.2; done
watchdog_audited || fail "watchdog audit record is missing"
# A direct connection to a closed port must produce an engine error record.
ip netns exec client curl -s -m 3 -o /dev/null http://198.51.100.3:81/ || true
SYS=""
for i in $(seq 1 25); do
	SYS=$(curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/journal/system?source=sing-box")
	echo "$SYS" | grep -q '"source":"sing-box"' && break
	sleep 0.2
done
echo "$SYS" | grep -q '"source":"sing-box"' || { echo "$SYS"; tail -20 /tmp/keenproxy.log; fail "sing-box journal is not collected"; }
ok "audit records watchdog repairs and sing-box errors reach the system journal"
api_get 'journal/audit?actor=watchdog' | python3 -c 'import json,sys; events=[e for e in json.load(sys.stdin)["entries"] if e.get("action")=="Interception rules restored"]; assert any(e.get("firewall",{}).get("outcome")=="restored" and e["firewall"].get("trigger")=="watchdog" and e["firewall"].get("duration_ms",-1)>=0 and e["firewall"]["before"]["table"]=="nat" and e["firewall"]["before"]["chain"]=="PREROUTING" and e["firewall"]["before"]["target"]=="KEENPROXY_TCP" and e["firewall"]["before"]["exit_code"]==1 and "after" not in e["firewall"] for e in events)' || fail "verified watchdog repair evidence is missing"
ok "watchdog records the missing jump and verifies recovery"


# --- Fail over from the offline primary, then recover after the up hysteresis
api() { curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086$1"; }
waitfor() { # API path, pattern, seconds
	for i in $(seq 1 $(($3 * 5))); do
		api "$1" | grep -q "$2" && return 0
		sleep 0.2
	done
	api "$1"; tail -20 /tmp/keenproxy.log; return 1
}
# Schedule a request and verify its host, actual outbound and route explanation.
route_is() {
	ip netns exec client curl -s -m 5 -o /dev/null -H 'Host: backup.test' http://203.0.113.80/ || fail "backup.test is unavailable"
	api "/api/journal/routes?limit=20" | python3 -c '
import json, sys
out, note = sys.argv[1], sys.argv[2]
e = [x for x in json.load(sys.stdin)["entries"] if x["host"] == "backup.test"][0]
assert e["outbound"] == out and note in e["rule"], e
' "$1" "$2" || fail "backup.test must use $1"
}
waitfor "/api/journal/audit?target=main" 'Switch to fallback' 10 || fail "did not switch to fallback"
waitfor "/api/status" '"main":{"active":"vless"' 2 || fail "status does not show fallback"
route_is vless "fallback: «Main» is unavailable"
ok "primary unavailable: traffic uses fallback VLESS, confirmed by audit and routing journal"
ip netns exec wan /work/sbserver /tmp/server-main.json >/tmp/sbserver-main.log 2>&1 &
waitfor "/api/journal/audit?target=main" 'Return to primary' 15 || fail "did not return to primary"
route_is main "group «With fallback»"
grep -q 'inbound/shadowsocks.*203.0.113.80' /tmp/sbserver-main.log || fail "primary server did not receive the connection"
ok "primary recovered and traffic returned after up_after"

# --- DNS guard must also catch TCP already redirected into a local inbound.
ip netns exec wan python3 -u -m http.server 853 --bind 198.51.100.3 >/tmp/dot-guard.log 2>&1 &
sleep 1
ip netns exec client curl -fsS -m 3 http://198.51.100.3:853/ >/dev/null || fail "853 baseline"
api_get config | python3 -c 'import json,sys;c=json.load(sys.stdin);c["dns"]["block_encrypted"]=True;print(json.dumps(c))' >/tmp/guard-config.json
curl -fsS -m 10 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data-binary @/tmp/guard-config.json http://127.0.0.1:8086/api/config >/dev/null || fail "guard apply"
if ip netns exec client curl -fsS -m 3 http://198.51.100.3:853/ >/dev/null 2>&1; then fail "DoT guard bypassed by TCP redirect"; fi
dig +short +time=2 +tries=1 @127.0.0.1 -p 5354 example.test A | grep -q '198.51.100.2' || fail "guard blocked own DNS"
ok "DNS guard rejects redirected port 853, own resolver works"

# --- Pause and off devices are untouched: no DNS interception, no TCP redirect.
# .11 has a WAN return route, so direct traffic from it can complete.
put_config() { # python expression body mutating c
	api_get config | python3 -c "import json,sys; c=json.load(sys.stdin); $1; print(json.dumps(c))" >/tmp/untouched-config.json
	curl -fsS -m 10 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data-binary @/tmp/untouched-config.json http://127.0.0.1:8086/api/config >/dev/null || fail "apply: $1"
}
untouched_probe() { # label; expect direct DNS and direct TCP from .11
	name="$1.ads.test"
	a=$(ip netns exec client dig -b 192.168.77.11 +short +time=2 +tries=1 @198.51.100.3 "$name" A)
	[ "$a" = "198.51.100.2" ] || fail "$1: DNS was intercepted: '$a'"
	grep -Fq "query[A] $name from 192.168.77.11" /tmp/dnsmasq.log || fail "$1: DNS did not reach the resolver directly"
	ip netns exec client curl --interface 192.168.77.11 -s -m 5 -o /dev/null http://198.51.100.3/ || fail "$1: direct HTTP failed"
	tail -1 /tmp/http.log | grep -q '^192.168.77.11 ' || fail "$1: TCP was redirected"
}
intercepted_probe() { # label
	name="$1.ads.test"
	a=$(ip netns exec client dig -b 192.168.77.11 +short +time=2 +tries=1 @198.51.100.3 "$name" A)
	[ "$a" = "0.0.0.0" ] || fail "$1: DNS not intercepted: '$a'"
	ip netns exec client curl --interface 192.168.77.11 -s -m 5 -o /dev/null http://198.51.100.3/ || fail "$1: HTTP through keenProxy failed"
	tail -1 /tmp/http.log | grep -q '^198.51.100.1 ' || fail "$1: TCP was not intercepted"
}
intercepted_probe before-pause
put_config 'c["paused"]=True'
untouched_probe paused
put_config 'c.pop("paused",None)'
intercepted_probe unpaused
put_config 'c["clients"]=c.get("clients",[])+[{"name":"Off","mac":"02:00:00:00:00:99","ip":"192.168.77.11","mode":"off"}]'
untouched_probe off-device
put_config 'c["clients"]=[x for x in c["clients"] if x["name"]!="Off"]'
intercepted_probe off-removed
ok "pause and off devices: DNS and TCP untouched; interception returns after unpause"

# --- Activation is applied through the real API without deleting profiles or references.
# Register cleanup before creating this phase's uniquely owned temporary directory.
ACTIVATION_TMP=""
activation_cleanup() {
	if [ -n "$ACTIVATION_TMP" ]; then
		rm -rf "$ACTIVATION_TMP"
		[ ! -e "$ACTIVATION_TMP" ] || fail "activation temporary files remain"
	fi
}
trap activation_cleanup 0
trap 'exit 1' 1 2 15
ACTIVATION_TMP=$(mktemp -d /tmp/keenproxy-activation.XXXXXX)
api_get config >"$ACTIVATION_TMP/baseline.json"

activation_apply() {
	python3 - "$ACTIVATION_TMP/baseline.json" "$1" >"$ACTIVATION_TMP/draft.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]))
mode=sys.argv[2]
for cn in c["connections"]:
    cn["disabled"] = cn["id"] == "main" or mode in ("blocked", "client-blocked", "direct")
    if mode == "intermediate" and cn["id"] == "vless":
        cn["disabled"], cn["fallback"] = True, "ss"
    if mode == "direct" and cn["id"] == "main":
        cn["fallback"] = "direct"
if mode in ("blocked", "direct"):
    c["networks"][0]["mode"], c["networks"][0]["target"] = "full", "main"
if mode == "client-blocked":
    c["clients"] = [{"name":"Activation client","mac":"02:00:00:00:00:77","ip":"192.168.77.10","mode":"full","target":"main"}]
print(json.dumps(c))
PY
	curl -fsS -m 15 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
		--data-binary @"$ACTIVATION_TMP/draft.json" http://127.0.0.1:8086/api/config >/dev/null || fail "activation $1 apply"
}
activation_rule_apply() {
	python3 - "$ACTIVATION_TMP/baseline.json" "$1" >"$ACTIVATION_TMP/draft.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]))
mode=sys.argv[2]
g={"name":"Activation rules","target":"block","entries":["ads.test","198.51.100.3/32"]}
if mode == "entries-off":
    g["disabled_entries"]=["ADS.TEST","198.51.100.3/32"]
elif mode in ("parent-off","parent-on"):
    g["disabled"]=mode == "parent-off"
    g["disabled_entries"]=["ADS.TEST"]
elif mode == "geo-off":
    g={"name":"Empty inverted geo","target":"block","countries":[" ru "],
       "disabled_countries":["rU"],"except":True}
c["groups"]=[g]
c["clients"]=[]
c["networks"][0]["mode"]="split"
c["networks"][0].pop("target",None)
print(json.dumps(c))
PY
	curl -fsS -m 15 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
		--data-binary @"$ACTIVATION_TMP/draft.json" http://127.0.0.1:8086/api/config >/dev/null || fail "rule activation $1 apply"
}
activation_ads_allowed() {
	answer=$(ip netns exec client dig +short +time=2 +tries=1 @8.8.8.8 x.ads.test A)
	[ "$answer" = "198.51.100.2" ] || fail "disabled block domain still affects DNS: $answer"
}
activation_apply reserve
route_is vless "group «With fallback»"
activation_apply intermediate
route_is ss "group «With fallback»"
for activation_mode in blocked client-blocked; do
	activation_apply "$activation_mode"
	if ip netns exec client curl -fsS -m 3 -H 'Host: backup.test' http://198.51.100.3/ >/dev/null 2>&1; then
		fail "all-disabled $activation_mode selection escaped directly"
	fi
	api_get status | python3 -c 'import json,sys;s=json.load(sys.stdin);assert s["failover"]["main"]["active"]=="block";assert all(not h["ok"] and h.get("error")=="connection is disabled" for h in s["health"].values())' || fail "disabled status or stale selection"
done
activation_apply direct
ip netns exec client curl -fsS -m 3 -H 'Host: backup.test' http://198.51.100.3/ >/dev/null || fail "explicit direct fallback"
curl -fsS -m 15 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
	--data-binary @"$ACTIVATION_TMP/baseline.json" http://127.0.0.1:8086/api/config >/dev/null || fail "activation restore"
route_is main "group «With fallback»"
activation_rule_apply rules-on
if ip netns exec client curl -fsS -m 3 http://198.51.100.3/ >/dev/null 2>&1; then
	fail "active IP block did not reject traffic"
fi
answer=$(ip netns exec client dig +short +time=2 +tries=1 @8.8.8.8 x.ads.test A)
[ "$answer" = "0.0.0.0" ] || fail "active domain block did not affect DNS"
activation_rule_apply entries-off
ip netns exec client curl -fsS -m 3 http://198.51.100.3/ >/dev/null || fail "disabled IP block remained active"
activation_ads_allowed
api_get config | python3 -c 'import json,sys;g=json.load(sys.stdin)["groups"][0];assert len(g["entries"])==2 and len(g["disabled_entries"])==2' || fail "off state deleted original rules"
activation_rule_apply parent-off
ip netns exec client curl -fsS -m 3 http://198.51.100.3/ >/dev/null || fail "disabled group remained active"
activation_ads_allowed
activation_rule_apply parent-on
if ip netns exec client curl -fsS -m 3 http://198.51.100.3/ >/dev/null 2>&1; then
	fail "re-enabled parent did not restore its active child"
fi
activation_ads_allowed
activation_rule_apply geo-off
ip netns exec client curl -fsS -m 3 http://198.51.100.3/ >/dev/null || fail "all-off inverted geo became a global block"
curl -fsS -m 15 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
	--data-binary @"$ACTIVATION_TMP/baseline.json" http://127.0.0.1:8086/api/config >/dev/null || fail "rule activation restore"
route_is main "group «With fallback»"
ok "activation rules: off domain/IP and group release DNS/traffic; parent preserves child state; all-off country inversion stays inactive"
activation_cleanup
ACTIVATION_TMP=""
trap - 0 1 2 15
ok "activation: disabled primary and intermediate bypassed; all-off network/client references block; explicit direct and re-enable restore"

# --- Provider rules in DNS: for split devices a block rule answers locally
# unless an own list holds the name; a full tunnel device (.11) gets the real
# answer. A domain rule learns addresses only from device answers.
api_get config >/tmp/provider-baseline.json
provider_apply() { # JSON list of switched-off provider rule keys
	python3 - "$1" >/tmp/provider-config.json <<'PY'
import json, sys
c = json.load(open("/tmp/provider-baseline.json"))
c["subscriptions"] = [{"id": "prov", "url": "https://198.51.100.2:8444/sub"}]
c["provider_rules"] = {"source": "prov", "disabled": json.loads(sys.argv[1])}
# Provider proxy rules go to the split network's target, which they require.
c["networks"][0]["target"] = "ss"
c["groups"].append({"name": "Provider exception", "target": "direct", "entries": ["keep.provads.test"]})
c["clients"] = [{"name": "Full tunnel", "mac": "02:00:00:00:00:88", "ip": "192.168.77.11", "mode": "full", "target": "ss"}]
print(json.dumps(c))
PY
	curl -fsS -m 30 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
		--data-binary @/tmp/provider-config.json http://127.0.0.1:8086/api/config >/dev/null ||
		{ tail -20 /tmp/keenproxy.log; cat /tmp/provider.log; fail "provider rules apply"; }
}
dig_a() { ip netns exec client dig +short +time=2 +tries=1 @8.8.8.8 "$1" A; }
provider_apply '[]'
grep -q 'GET /sub$' /tmp/provider.log || fail "the subscription was not fetched over HTTPS"
a=$(dig_a x.provads.test)
[ "$a" = "0.0.0.0" ] || fail "provider block rule: '$a'"
a=$(dig_a www.keep.provads.test)
[ "$a" = "198.51.100.3" ] || fail "an own list must win over a provider block rule: '$a'"
a=$(dig_a x.ads.test)
[ "$a" = "0.0.0.0" ] || fail "block group next to provider rules: '$a'"
a=$(ip netns exec client dig -b 192.168.77.11 +short +time=2 +tries=1 @8.8.8.8 x.provads.test A)
[ "$a" = "198.51.100.3" ] || fail "a full tunnel device must get the real answer for a provider block name: '$a'"
a=$(ip netns exec client dig -b 192.168.77.11 +short +time=2 +tries=1 @8.8.8.8 x.ads.test A)
[ "$a" = "0.0.0.0" ] || fail "block group for a full tunnel device: '$a'"
api_get 'journal/routes?limit=200' | python3 -c 'import json,sys; assert any(x["host"]=="x.provads.test." and x.get("source")=="provider" for x in json.load(sys.stdin)["entries"])' ||
	fail "the provider DNS block is not journaled"
ok "provider block rule answers DNS locally for split devices only; an own list and a block group keep their rules"

# Without a name, .4 takes the country tunnel (FI → ss). A device answer for
# provdirect.test sends it directly until the answer's 5-second TTL ends.
a=$(dig_a provdirect.test)
[ "$a" = "198.51.100.4" ] || fail "provider domain: '$a'"
provider_route() { # outbound expected for a request to .4 without a name
	ip netns exec client curl -s -m 3 --http1.0 -H 'Host:' http://198.51.100.4/ >/dev/null || return 1
	api_get 'journal/routes?limit=50' | python3 -c '
import json, sys
e = [x for x in json.load(sys.stdin)["entries"] if x.get("ip") == "198.51.100.4" and x.get("host") == "198.51.100.4"]
assert e and e[0]["outbound"] == sys.argv[1], e[:1]
assert sys.argv[1] != "direct" or "dns-" in e[0].get("rule_raw", ""), e[:1]
' "$1" 2>/dev/null
}
for i in $(seq 1 30); do provider_route direct && break; sleep 0.2; done
provider_route direct || { tail -20 /tmp/keenproxy.log; fail "provider DNS fallback did not route the observed address"; }
sleep 7
for i in $(seq 1 15); do provider_route ss && break; sleep 0.2; done
provider_route ss || fail "an expired provider answer still routes"
# KeenProxy resolves an observed own subdomain again after its 30-second retry
# minimum, but never an observed provider name.
queries() { grep -c "query\[A\] $1 from 198.51.100.1" /tmp/dnsmasq.log || true; }
for i in $(seq 1 200); do [ "$(queries www.keep.provads.test)" -ge 2 ] && break; sleep 0.2; done
[ "$(queries www.keep.provads.test)" -ge 2 ] || fail "the observed own subdomain was not kept warm"
[ "$(queries provdirect.test)" = "1" ] || fail "KeenProxy resolved the provider name itself: $(queries provdirect.test) queries"
ok "provider DNS fallback: a device answer routed the address until its TTL; the provider name was never resolved by KeenProxy"

provider_apply '["block:literals:site"]'
a=$(dig_a y.provads.test)
[ "$a" = "198.51.100.3" ] || fail "a switched-off provider block rule still answers locally: '$a'"
if grep -Eq 'GET /unused-(geosite|geoip)\.dat$' /tmp/provider.log; then
	fail "a literal-only profile requested a dat file"
fi
ok "literal provider rules work without downloading either advertised dat file"
ok "switching the provider block rule off releases its names on Apply"

# A distinct source keeps last-good rules from masking a first download failure.
# The WAN site can be reached directly, so a fallback to direct is observable.
ip netns exec client curl --noproxy '*' -fsS -m 3 -o /dev/null 'http://198.51.100.3/?probe=direct-control'
grep -Eq '^198\.51\.100\.1 .*GET /\?probe=direct-control ' /tmp/http.log || fail "provider failure direct control"
put_config 'c["subscriptions"]=[{"id":"missing-data","url":"https://198.51.100.2:8444/sub-failed"}]; c["provider_rules"]={"source":"missing-data"}; c["groups"]=[]; c["networks"][0].update(default="profile", target="ss")'
grep -q 'GET /missing-geosite.dat$' /tmp/provider.log || fail "the missing geosite file was not requested over HTTPS"
curl -fsS -m 5 -H 'Accept-Language: en' http://127.0.0.1:8086/connections >/tmp/provider-failed.html
grep -Fq 'Provider routing rules could not be loaded.' /tmp/provider-failed.html || fail "missing dat did not report unavailable rules"
server_lines=$(wc -l </tmp/sbserver.log)
ip netns exec client curl --noproxy '*' -fsS -m 3 -o /dev/null 'http://198.51.100.3/?probe=missing-data'
tail -n "+$((server_lines + 1))" /tmp/sbserver.log | grep -q 'inbound/shadowsocks.*198\.51\.100\.3:80' || fail "profile default did not reach the WAN site through ss"
if grep -Eq '^198\.51\.100\.1 .*GET /\?probe=missing-data ' /tmp/http.log; then
	fail "traffic went direct when the geosite download failed"
fi
ok "missing geosite download reports unavailable rules and profile default still uses the tunnel"
curl -fsS -m 15 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
	--data-binary @/tmp/provider-baseline.json http://127.0.0.1:8086/api/config >/dev/null || fail "provider rules restore"

timeout -k 3s 55s python3 -B /work/test/netns/simple_ui_cases.py reserve || {
	tail -20 /tmp/keenproxy.log /tmp/sbserver.log
	fail "subscription reserve scenario"
}

# --- Shutdown removes all interception owned by KeenProxy
kill -TERM $KPID
wait $KPID || true
if iptables-save | grep -q KEENPROXY || ip6tables-save | grep -q KEENPROXY; then
	iptables-save | grep KEENPROXY
	ip6tables-save | grep KEENPROXY
	fail "interception rules remain after shutdown"
fi
ok "SIGTERM removed all KEENPROXY rules of both families"

# --- KeeneticOS: ip6tables without the nat table intercepts IPv6 with TPROXY.
# Wrappers reject the nat table the way a kernel without ip6table_nat does.
NONAT6=$(mktemp -d /tmp/keenproxy-nonat6.XXXXXX)
cat >"$NONAT6/ip6tables" <<'SH'
#!/bin/sh
for a; do [ "$a" = nat ] && { echo "ip6tables v1.8.9 (legacy): can't initialize ip6tables table \`nat': Table does not exist (do you need to insmod?)" >&2; exit 3; }; done
exec /usr/sbin/ip6tables "$@"
SH
cat >"$NONAT6/ip6tables-restore" <<'SH'
#!/bin/sh
input=$(cat)
case "$input" in *'*nat'*) echo "ip6tables-restore v1.8.9 (legacy): ip6tables-restore: unable to initialize table 'nat'" >&2; exit 1;; esac
printf '%s\n' "$input" | /usr/sbin/ip6tables-restore "$@"
SH
chmod 755 "$NONAT6/ip6tables" "$NONAT6/ip6tables-restore"
# br_netfilter (loaded by Docker hosts) runs ip6tables PREROUTING inside the
# bridge; ip6_rcv then drops the socket TPROXY assigned. The setting is per
# network namespace, and a router without br_netfilter behaves like 0.
BRNF6=/proc/sys/net/bridge/bridge-nf-call-ip6tables
[ ! -e "$BRNF6" ] || echo 0 >"$BRNF6"
SSL_CERT_FILE=/tmp/provider-ca.pem $KEENPROXY -config /tmp/config.yaml -rule-sets /tmp/rule-sets-nonat6 -watch 1s \
	-iptables /usr/sbin/iptables -iptables-restore /usr/sbin/iptables-restore \
	-ip6tables "$NONAT6/ip6tables" -ip6tables-restore "$NONAT6/ip6tables-restore" >/tmp/keenproxy-nonat6.log 2>&1 &
KPID=$!
for i in $(seq 1 50); do
	ip6tables -t mangle -C PREROUTING -j KEENPROXY_UDP 2>/dev/null && break
	kill -0 $KPID 2>/dev/null || { cat /tmp/keenproxy-nonat6.log; fail "keenProxy without IPv6 NAT exited"; }
	sleep 0.2
done
ip6tables -t mangle -C PREROUTING -j KEENPROXY_UDP 2>/dev/null || { cat /tmp/keenproxy-nonat6.log; fail "IPv6 TPROXY jump missing without IPv6 NAT"; }
! ip6tables-save -t nat | grep -q KEENPROXY || fail "IPv6 nat rules installed although the wrapper has no nat table"
ip -6 rule | grep -q 'fwmark 0x' || fail "IPv6 TPROXY policy rule missing"
ok "without ip6tables nat, IPv6 interception uses mangle TPROXY and a policy route"
for i in $(seq 1 25); do
	api_get status >/tmp/status-nonat6.json 2>/dev/null && break
	sleep 0.2
done
python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))["ipv6_detail"]; assert d=={"setting":"on","effective":"on","state":"on","path":"tproxy","nat_failure":"no_nat_table"}, d' /tmp/status-nonat6.json ||
	fail "IPv6 status does not explain the TPROXY path: $(cat /tmp/status-nonat6.json)"
api_get 'journal/audit?limit=200' | python3 -c 'import json,sys; assert any(e.get("action")=="IPv6 interception changed" and e.get("ipv6",{}).get("path")=="tproxy" for e in json.load(sys.stdin)["entries"])' ||
	fail "IPv6 status change missing from the audit journal"
ok "status and the audit journal name the IPv6 TPROXY path and why nat is not used"
! ip rule | grep -q 'fwmark 0x' || fail "redirect mode installed an IPv4 TPROXY policy rule"
ip -6 rule del pref 10100 || fail "IPv6 policy rule missing"
for i in $(seq 1 25); do
	ip -6 rule | grep -q 'fwmark 0x' && break
	sleep 0.2
done
ip -6 rule | grep -q 'fwmark 0x' || { cat /tmp/keenproxy-nonat6.log; fail "watchdog did not restore the IPv6 policy rule"; }
ok "redirect mode keeps IPv4 policy routing untouched; the watchdog restores a removed IPv6 rule"
for transport in +notcp +tcp; do
	a=$(ip netns exec client dig -6 "$transport" +short +time=2 +tries=1 @2001:4860:4860::8888 example.test A)
	[ "$a" = "198.51.100.2" ] || { cat /tmp/keenproxy-nonat6.log; fail "IPv6 DNS over TPROXY ($transport): '$a'"; }
	a=$(ip netns exec client dig -6 "$transport" +short +time=2 +tries=1 @fd77::1 x.ads.test AAAA)
	[ "$a" = "::" ] || fail "IPv6 DNS blocking over TPROXY ($transport): '$a'"
done
ok "IPv6 DNS over UDP and TCP to a public resolver and to the router reached KeenProxy through TPROXY"
before=$(grep -c 'inbound/shadowsocks.*2001:db8:113::80' /tmp/sbserver.log || true)
ip netns exec client curl -6 -s -m 5 -o /dev/null 'http://[2001:db8:113::80]/' || { cat /tmp/keenproxy-nonat6.log; fail "IPv6 HTTP through TPROXY"; }
after=$(grep -c 'inbound/shadowsocks.*2001:db8:113::80' /tmp/sbserver.log || true)
[ "$after" -gt "$before" ] || { cat /tmp/sbserver.log; fail "IPv6 TPROXY connection did not arrive through Shadowsocks"; }
ok "IPv6 client HTTP reached an unrouted site through TPROXY and the Shadowsocks tunnel"
kill -TERM $KPID
wait $KPID || true
if ip6tables-save | grep -q KEENPROXY || ip -6 rule | grep -q 'fwmark 0x'; then
	ip6tables-save | grep KEENPROXY; ip -6 rule
	fail "IPv6 TPROXY rules or policy route remain after shutdown"
fi
rm -rf "$NONAT6"
ok "SIGTERM removed the IPv6 TPROXY rules and policy route"
# --- Optional NDM callback: emulate only the firmware socket and callback launch.
# Polling above ran on a non-NDM instance. Here an hour-long interval proves
# that the real generated shell hook, rather than polling, repairs traffic.
mkdir -p /opt/bin /opt/etc/keenproxy /opt/etc/ndm /var/run
cp "$KEENPROXY" /opt/bin/keenproxy
cp /tmp/config.yaml /opt/etc/keenproxy/config.yaml
# The same /opt layout can be used without NDM (for example OpenWrt/Entware).
# It must create no hook state and still repair through the periodic watchdog.
/opt/bin/keenproxy -config /opt/etc/keenproxy/config.yaml -rule-sets /tmp/portable/rule-sets -watch 1s \
    -iptables /usr/sbin/iptables -iptables-restore /usr/sbin/iptables-restore >/tmp/keenproxy-portable.log 2>&1 &
KPID=$!
waitfor "/api/status" '"firewall":true' 10 || { cat /tmp/keenproxy-portable.log; fail "non-NDM managed instance did not start"; }
[ ! -e /opt/etc/ndm/netfilter.d/99-keenproxy.sh ] || fail "hook installed without NDM"
[ ! -e /var/run/keenproxy/netfilter ] || fail "event state created without NDM"
iptables -t nat -D PREROUTING -j KEENPROXY_TCP
waitfor '/api/journal/audit?actor=watchdog' '"trigger":"watchdog"' 5 || fail "non-NDM managed polling did not repair"
iptables -t nat -C PREROUTING -j KEENPROXY_TCP || fail "non-NDM managed repair left missing jump"
ip netns exec client curl -s -m 5 -o /dev/null http://198.51.100.3/ || fail "HTTP after non-NDM managed polling"
kill -TERM "$KPID"
wait "$KPID"
ok "managed Linux without NDM creates no hook and retains polling recovery"
python3 -u - <<'PY' >/tmp/ndm-fixture.log 2>&1 &
import socket,time
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
s.bind('/var/run/ndm.core.socket')
s.listen()
time.sleep(300)
PY
NDMPID=$!
for i in $(seq 1 20); do
    [ -S /var/run/ndm.core.socket ] && break
    sleep 0.1
done
FIREWALL_TEST_DIR=$(mktemp -d /tmp/keenproxy-firewall.XXXXXX)
install -m 755 /work/test/netns/firewall-command.sh "$FIREWALL_TEST_DIR/iptables"
install -m 755 /work/test/netns/firewall-command.sh "$FIREWALL_TEST_DIR/iptables-restore"
/opt/bin/keenproxy -config /opt/etc/keenproxy/config.yaml -rule-sets /tmp/event-rule-sets -watch 1h \
    -iptables "$FIREWALL_TEST_DIR/iptables" -iptables-restore "$FIREWALL_TEST_DIR/iptables-restore" >/tmp/keenproxy-event.log 2>&1 &
KPID=$!
for i in $(seq 1 50); do
    iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null && break
    kill -0 "$KPID" 2>/dev/null || { cat /tmp/keenproxy-event.log; fail "event instance exited"; }
    sleep 0.2
done
HOOK=/opt/etc/ndm/netfilter.d/99-keenproxy.sh
[ -x "$HOOK" ] || { cat /tmp/keenproxy-event.log; fail "NDM hook not installed"; }
iptables -t nat -D PREROUTING -j KEENPROXY_TCP
iptables -t nat -F KEENPROXY_TCP
iptables -t nat -X KEENPROXY_TCP
type=ip6tables table=nat sh "$HOOK"
type=iptables table=raw sh "$HOOK"
if iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null; then
    fail "irrelevant callback repaired IPv4 NAT"
fi
type=iptables table=nat sh "$HOOK"
for i in $(seq 1 30); do
    iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null && break
    sleep 0.1
done
iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null || { cat /tmp/keenproxy-event.log; fail "NDM callback did not restore missing chain"; }
ip netns exec client curl -s -m 5 -o /dev/null http://198.51.100.3/ || fail "HTTP after NDM event recovery"
api_get 'journal/audit?actor=watchdog' | python3 -c 'import json,sys; events=json.load(sys.stdin)["entries"]; assert any(e.get("firewall",{}).get("trigger")=="netfilter_hook" and e["firewall"]["outcome"]=="restored" and e["firewall"].get("duration_ms",-1)>=0 for e in events)' || fail "event recovery source or verification is missing"
if grep -Eq 'checking firewall after netfilter event|interception rules restored and verified|interception rule check failed' /tmp/keenproxy-event.log; then fail "successful event recovery duplicated into system log"; fi
ok "NDM callback restores a deleted chain and HTTP before the one-hour poll"
# Test guarded forwarding with a real IPv4 return path in place.
ip -n wan route add 192.168.77.10/32 via 198.51.100.1
timeout -k 3s 55s python3 -B /work/test/netns/simple_ui_cases.py firewall "$FIREWALL_TEST_DIR" "$HOOK" || {
    tail -40 /tmp/keenproxy-event.log "$FIREWALL_TEST_DIR/dns.log" "$FIREWALL_TEST_DIR/http.log" 2>/dev/null || true
    fail "guarded firewall recovery scenarios"
}
kill -TERM "$KPID"
wait "$KPID"
rm -rf "$FIREWALL_TEST_DIR"
[ ! -e "$HOOK" ] || fail "owned NDM hook remains after stop"
[ ! -e /var/run/keenproxy/netfilter/changed ] || fail "event marker remains after stop"
# IPv6 rules live in ip6tables filter and mangle; an NDM rebuild of either
# must wake the check too, not only the next poll.
/opt/bin/keenproxy -config /opt/etc/keenproxy/config.yaml -rule-sets /tmp/event6-rule-sets -watch 1h \
    -iptables /usr/sbin/iptables -iptables-restore /usr/sbin/iptables-restore >/tmp/keenproxy-event6.log 2>&1 &
KPID=$!
for i in $(seq 1 50); do
    ip6tables -t filter -C INPUT -j KEENPROXY_DNS_GUARD 2>/dev/null && break
    kill -0 "$KPID" 2>/dev/null || { cat /tmp/keenproxy-event6.log; fail "IPv6 event instance exited"; }
    sleep 0.2
done
[ -x "$HOOK" ] || { cat /tmp/keenproxy-event6.log; fail "NDM hook not installed for the IPv6 check"; }
ip6tables -t filter -D INPUT -j KEENPROXY_DNS_GUARD || fail "IPv6 filter jump was not installed"
type=ip6tables table=filter sh "$HOOK"
for i in $(seq 1 30); do
    ip6tables -t filter -C INPUT -j KEENPROXY_DNS_GUARD 2>/dev/null && break
    sleep 0.1
done
ip6tables -t filter -C INPUT -j KEENPROXY_DNS_GUARD 2>/dev/null || { cat /tmp/keenproxy-event6.log; fail "NDM ip6tables callback did not restore the IPv6 jump"; }
kill -TERM "$KPID"
wait "$KPID"
ok "NDM ip6tables callback restores a deleted IPv6 jump before the one-hour poll"
kill "$NDMPID"
ok "NDM lifecycle cleanup is safe"

# --- KeeneticOS without IPv6 interception (intercept.ipv6: auto off OpenWrt):
# VPN devices lose IPv6 beyond the LAN and IPv6 DNS and fall back to IPv4,
# which is intercepted; devices outside the VPN and LAN IPv6 keep working.
ip netns add client2
ip link add veth-c2 type veth peer name eth0 netns client2
ip link set veth-c2 master br0 up
ip -n client2 link set eth0 address 02:00:00:00:77:20
ip -n client2 addr add 192.168.77.20/24 dev eth0
ip -n client2 addr add 2001:db8:77::20/64 dev eth0 nodad
ip -n client2 link set eth0 up && ip -n client2 link set lo up
ip -n client2 route add default via 192.168.77.1
ip -n client2 -6 route add default via 2001:db8:77::1
ip addr add 2001:db8:77::1/64 dev br0 nodad
ip -n client addr add 2001:db8:77::10/64 dev eth0 nodad
ip -n client -6 route replace default via 2001:db8:77::1
ip addr add 2001:db8:200::1/64 dev veth-w nodad
ip -n wan addr add 2001:db8:200::2/64 dev eth0 nodad
ip -n wan -6 route add 2001:db8:77::/64 via 2001:db8:200::1
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
# Resolvers on the router and in the WAN answer IPv6 DNS directly.
dnsmasq -k --no-resolv --no-hosts --listen-address=2001:db8:77::1 --bind-interfaces --pid-file=/tmp/dnsmasq-router6.pid \
	--address=/v6.test/2001:db8:200::2 >/tmp/dnsmasq-router6.log 2>&1 &
DNSR6=$!
ip netns exec wan dnsmasq -k --no-resolv --no-hosts --listen-address=2001:db8:200::2 --bind-interfaces --pid-file=/tmp/dnsmasq-wan6.pid \
	--address=/v6.test/2001:db8:200::2 >/tmp/dnsmasq-wan6.log 2>&1 &
DNSW6=$!
ip netns exec wan python3 -u -m http.server 8080 --bind 2001:db8:200::2 >/tmp/direct6.log 2>&1 &
HTTP6=$!
ip netns exec client2 python3 -u -m http.server 8081 --bind 2001:db8:77::20 >/tmp/lan6.log 2>&1 &
HTTPLAN6=$!
# http.server resolves its own address before listen(); wait for both.
for i in $(seq 1 60); do
	ip netns exec client2 curl -6 -s -m 1 -o /dev/null 'http://[2001:db8:77::20]:8081/' &&
		ip netns exec wan curl -6 -s -m 1 -o /dev/null 'http://[2001:db8:200::2]:8080/' && break
	sleep 0.5
done
for c in client client2; do
	ip netns exec $c curl -6 -s -m 5 -o /dev/null 'http://[2001:db8:200::2]:8080/' || fail "$c: direct IPv6 HTTP before KeenProxy"
done
ip netns exec client curl -6 -s -m 5 -o /dev/null 'http://[2001:db8:77::20]:8081/' || fail "LAN IPv6 HTTP before KeenProxy"
ok "both clients reach an IPv6 site directly before KeenProxy starts"
cat >/tmp/config-block6.yaml <<YAML
lan: {interface: br0}
dns: {listen: "0.0.0.0:5354", upstreams: ["udp://198.51.100.2:53"]}
intercept: {mode: redirect}
geoip: {file: /tmp/geo.mmdb}
connections:
  - {id: ss, type: link, link: "$SS"}
groups:
  - {name: All except Russia, target: ss, countries: [RU], except: true}
networks:
  - {name: LAN, cidr: 192.168.77.0/24, mode: split}
clients:
  - {name: Laptop, mac: "02:00:00:00:77:20", mode: "off"}
YAML
$KEENPROXY -config /tmp/config-block6.yaml -rule-sets /tmp/rule-sets-block6 -watch 1s \
	-iptables /usr/sbin/iptables -iptables-restore /usr/sbin/iptables-restore >/tmp/keenproxy-block6.log 2>&1 &
KPID=$!
for i in $(seq 1 50); do
	ip6tables -t filter -C FORWARD -j KEENPROXY_V6FWD 2>/dev/null && break
	kill -0 $KPID 2>/dev/null || { cat /tmp/keenproxy-block6.log; fail "keenProxy with the IPv6 block exited"; }
	sleep 0.2
done
ip6tables -t filter -C INPUT -j KEENPROXY_V6IN 2>/dev/null || { cat /tmp/keenproxy-block6.log; fail "IPv6 block jumps missing"; }
! ip6tables-save | grep -q 'KEENPROXY_\(TCP\|DNS\|UDP\) ' || fail "IPv6 interception installed although intercept.ipv6 resolves to off"
ok "IPv6 block installed in ip6tables filter instead of IPv6 interception"
dns6_rejected() { ip6tables -t filter -vnxL KEENPROXY_V6DNS | awk 'NR>2 {s+=$1} END {print s+0}'; }
# A VPN device gets an immediate refusal, so Happy Eyeballs switches at once.
rc=0; timeout 4 ip netns exec client curl -6 -s -m 10 -o /dev/null 'http://[2001:db8:200::2]:8080/' || rc=$?
[ "$rc" = 7 ] || fail "VPN device IPv6 HTTP: curl exit $rc, want 7 (connection refused by REJECT)"
before=$(dns6_rejected)
for transport in +notcp +tcp; do
	for server in 2001:db8:77::1 2001:db8:200::2; do
		rc=0; a=$(timeout 4 ip netns exec client dig -6 "$transport" +short +time=5 +tries=1 @$server v6.test AAAA) || rc=$?
		[ "$rc" != 124 ] && ! echo "$a" | grep -qx 2001:db8:200::2 || fail "VPN device IPv6 DNS to $server ($transport): rc $rc, '$a'"
	done
done
[ "$(dns6_rejected)" -ge $((before + 4)) ] || fail "IPv6 DNS of the VPN device was not rejected by the block: $(ip6tables -vnxL KEENPROXY_V6DNS)"
ok "VPN device: IPv6 HTTP and IPv6 DNS to the router and to the internet are refused at once"
a=$(ip netns exec client dig +short +time=2 +tries=1 @8.8.8.8 example.test A)
[ "$a" = "198.51.100.2" ] || fail "VPN device IPv4 DNS: '$a'"
a=$(ip netns exec client dig +short +time=2 +tries=1 @8.8.8.8 v6.test AAAA)
[ -z "$a" ] || fail "IPv4 DNS returned AAAA to a VPN device: '$a'"
ip netns exec client curl -s -m 5 -o /dev/null http://203.0.113.80/ || { cat /tmp/keenproxy-block6.log; fail "VPN device IPv4 through the tunnel"; }
ok "VPN device: IPv4 DNS is intercepted without AAAA and IPv4 HTTP goes through the tunnel"
ip netns exec client2 curl -6 -s -m 5 -o /dev/null 'http://[2001:db8:200::2]:8080/' || fail "device outside the VPN lost IPv6 HTTP"
for server in 2001:db8:77::1 2001:db8:200::2; do
	a=$(ip netns exec client2 dig -6 +short +time=2 +tries=1 @$server v6.test AAAA)
	[ "$a" = "2001:db8:200::2" ] || fail "device outside the VPN lost IPv6 DNS to $server: '$a'"
done
ok "device outside the VPN keeps IPv6 HTTP and IPv6 DNS"
ip -n client -6 neigh flush dev eth0
ip netns exec client ping -6 -c1 -W2 2001:db8:77::1 >/dev/null || fail "VPN device lost IPv6 to the router (ND)"
ip netns exec client ping -6 -c1 -W2 2001:db8:77::20 >/dev/null || fail "VPN device lost IPv6 inside the LAN"
ip netns exec client ping -6 -c1 -W2 ff02::1%eth0 >/dev/null || fail "VPN device lost IPv6 multicast"
ip netns exec client curl -6 -s -m 5 -o /dev/null 'http://[2001:db8:77::20]:8081/' || fail "VPN device lost IPv6 TCP inside the LAN"
ok "VPN device keeps neighbor discovery, multicast, the router and LAN IPv6"
api_get status >/tmp/status-block6.json || fail "status with the IPv6 block"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))["ipv6_detail"]; assert d.get("state")=="off" and d.get("block")=="on", d' /tmp/status-block6.json ||
	fail "status does not report the IPv6 block: $(cat /tmp/status-block6.json)"
api_get 'journal/audit?limit=200' | python3 -c 'import json,sys; assert any(e.get("action")=="IPv6 interception changed" and e.get("ipv6",{}).get("block")=="on" for e in json.load(sys.stdin)["entries"])' ||
	fail "IPv6 block missing from the audit journal"
ok "status and the audit journal report the IPv6 block"
ip6tables -t filter -D FORWARD -j KEENPROXY_V6FWD
for i in $(seq 1 25); do
	ip6tables -t filter -C FORWARD -j KEENPROXY_V6FWD 2>/dev/null && break
	sleep 0.2
done
ip6tables -t filter -C FORWARD -j KEENPROXY_V6FWD 2>/dev/null || { cat /tmp/keenproxy-block6.log; fail "watchdog did not restore the IPv6 block"; }
rc=0; ip netns exec client curl -6 -s -m 5 -o /dev/null 'http://[2001:db8:200::2]:8080/' || rc=$?
[ "$rc" = 7 ] || fail "IPv6 block not effective after its restoration: curl exit $rc"
ok "the watchdog restores a removed IPv6 block jump"
# Firmware may insert its own ACCEPT above the block: the watchdog moves the
# block jump back to the head and keeps the firmware rule.
first_forward() { ip6tables -t filter -S FORWARD | grep -m1 '^-A '; }
ip6tables -t filter -I FORWARD 1 -j ACCEPT
for i in $(seq 1 25); do
	[ "$(first_forward)" = "-A FORWARD -j KEENPROXY_V6FWD" ] && break
	sleep 0.2
done
[ "$(first_forward)" = "-A FORWARD -j KEENPROXY_V6FWD" ] || { ip6tables -S FORWARD; cat /tmp/keenproxy-block6.log; fail "watchdog left a rule above the IPv6 block"; }
ip6tables -t filter -C FORWARD -j ACCEPT || fail "watchdog removed the firmware rule"
rc=0; ip netns exec client curl -6 -s -m 5 -o /dev/null 'http://[2001:db8:200::2]:8080/' || rc=$?
[ "$rc" = 7 ] || fail "IPv6 block bypassed by a rule above it: curl exit $rc"
ip6tables -t filter -D FORWARD -j ACCEPT
ok "the watchdog keeps the IPv6 block jump above a firmware ACCEPT"
# DNS over TLS and other UDP beyond the LAN are refused by the block itself.
counter() { ip6tables -t filter -vnxL "$1" | awk -v m="$2" 'NR>2 && $0 ~ m {s+=$1} END {print s+0}'; }
dot=$(counter KEENPROXY_V6DNS 'dpt:853'); rest=$(counter KEENPROXY_V6REJECT 'reject-with icmp6-adm-prohibited')
timeout 4 ip netns exec client curl -6 -s -m 3 -o /dev/null 'telnet://[2001:db8:200::2]:853' </dev/null || true
ip netns exec client bash -c 'echo x >/dev/udp/2001:db8:200::2/853; echo x >/dev/udp/2001:db8:200::2/4433' || true
[ "$(counter KEENPROXY_V6DNS 'dpt:853')" -ge $((dot + 2)) ] || fail "DNS over TLS of the VPN device was not rejected: $(ip6tables -vnxL KEENPROXY_V6DNS)"
[ "$(counter KEENPROXY_V6REJECT 'reject-with icmp6-adm-prohibited')" -gt "$rest" ] || fail "IPv6 UDP of the VPN device was not rejected: $(ip6tables -vnxL KEENPROXY_V6REJECT)"
ok "VPN device: IPv6 DNS over TLS and other UDP beyond the LAN are refused"
kill -TERM $KPID
wait $KPID || true
! ip6tables-save | grep -q KEENPROXY || { ip6tables-save | grep KEENPROXY; fail "IPv6 block remains after shutdown"; }
ip netns exec client curl -6 -s -m 5 -o /dev/null 'http://[2001:db8:200::2]:8080/' || fail "VPN device IPv6 after shutdown"
ok "SIGTERM removed the IPv6 block"
kill $DNSR6 $DNSW6 $HTTP6 $HTTPLAN6 2>/dev/null || true
ip netns del client2
ip addr del 2001:db8:77::1/64 dev br0
ip -n client addr del 2001:db8:77::10/64 dev eth0
ip -n client -6 route replace default via fd77::1
ip addr del 2001:db8:200::1/64 dev veth-w
ip -n wan addr del 2001:db8:200::2/64 dev eth0
echo 0 >/proc/sys/net/ipv6/conf/all/forwarding

# Add a direct IPv6 return route as well so both families can detect a gap.
ip addr add 2001:db8:1::1/64 dev br0 nodad
ip addr add 2001:db8:2::1/64 dev veth-w nodad
ip -n client addr add 2001:db8:1::2/64 dev eth0 nodad
ip -n wan addr add 2001:db8:2::2/64 dev eth0 nodad
ip -n client -6 route replace default via 2001:db8:1::1
ip -n wan -6 route add default via 2001:db8:2::1
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
PYTHONPATH=/work/test/install python3 -B /work/test/netns/update_guard.py
ok "release replacement and rollback protect IPv4 and IPv6 forwarding"

echo "PASS"
