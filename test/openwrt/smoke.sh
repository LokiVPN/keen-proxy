#!/bin/sh
set -eu

mkdir -p /var/lock
opkg update
opkg install iptables-nft ip6tables-nft iptables-mod-tproxy iptables-mod-extra kmod-ipt-conntrack curl conntrack ucode-mod-socket
iptables --version | grep -F '(nf_tables)'
# eth0 holds the LAN network, so its IPv6 prefix becomes an IPv6 source too.
echo 0 >/proc/sys/net/ipv6/conf/all/disable_ipv6
echo 0 >/proc/sys/net/ipv6/conf/eth0/disable_ipv6
ip addr add 192.0.2.1/24 dev eth0
ip addr add fd00:2::1/64 dev eth0

cat >/tmp/config.yaml <<'YAML'
lan: {interface: eth0}
api: {listen: '127.0.0.1:8086', token_file: /tmp/token}
dns: {listen: '127.0.0.1:5354', upstreams: ['udp://192.0.2.53:53']}
intercept: {mode: tproxy}
networks:
  - {name: LAN, cidr: 192.0.2.0/24, mode: split}
YAML
umask 077
cat /proc/sys/kernel/random/uuid >/tmp/token
IFS= read -r token </tmp/token
cleanup() {
    rc=$?
    trap - EXIT
    if [ "$rc" -ne 0 ]; then cat /tmp/daemon.log >&2; fi
    if [ -n "${pid:-}" ]; then
        kill "$pid" 2>/dev/null || :
        wait "$pid" || :
    fi
    exit "$rc"
}
trap cleanup EXIT
/work/keenproxy -config /tmp/config.yaml -rule-sets /tmp/rules \
    -iptables "$(command -v iptables)" -iptables-restore "$(command -v iptables-restore)" >/tmp/daemon.log 2>&1 &
pid=$!

api() { curl -fsS --max-time 5 -H "Authorization: Bearer $token" "$@"; }
base=http://127.0.0.1:8086/api
for i in $(seq 1 30); do
    if api "$base/config" >/tmp/tproxy.json 2>/dev/null; then break; fi
    kill -0 "$pid"
    sleep 1
done
assert_active() {
    status=$(api "$base/status")
    printf '%s\n' "$status" | grep -Eq '"mode"[[:space:]]*:[[:space:]]*"'"$1"'"'
    printf '%s\n' "$status" | grep -Eq '"firewall"[[:space:]]*:[[:space:]]*true'
    printf '%s\n' "$status" | grep -Eq '"ipv6"[[:space:]]*:[[:space:]]*"on"'
}
assert_tproxy_rule() {
    for tool in iptables ip6tables; do
        rules=$($tool -w -t mangle -S PREROUTING)
        printf '%s\n' "$rules" | grep -Fx -- '-A PREROUTING -j KEENPROXY_UDP'
        rules=$($tool -w -t mangle -S KEENPROXY_UDP)
        printf '%s\n' "$rules" | grep -qF -- ' -j TPROXY '
    done
    ip6tables -w -t mangle -S KEENPROXY_UDP | grep -qF -- '-s fd00:2::/64 -i eth0 -p udp -j TPROXY'
}
apply() { api -X PUT -H 'Content-Type: application/json' --data-binary "@$1" "$base/config" >/dev/null; }

# The legacy IPv4 inventory is not authoritative for this backend.
readiness=$(api "$base/diagnostics/tproxy")
printf 'TPROXY readiness: %s\n' "$readiness"
printf '%s\n' "$readiness" | grep -Eq '"state"[[:space:]]*:[[:space:]]*"unknown"'
assert_active tproxy
assert_tproxy_rule
sed 's/"mode"[[:space:]]*:[[:space:]]*"tproxy"/"mode":"redirect"/' /tmp/tproxy.json >/tmp/redirect.json
apply /tmp/redirect.json
assert_active redirect
for tool in iptables ip6tables; do
    rules=$($tool -w -t mangle -S PREROUTING)
    if printf '%s\n' "$rules" | grep -qFx -- '-A PREROUTING -j KEENPROXY_UDP'; then
        echo "REDIRECT left the $tool TPROXY entry jump enabled" >&2
        exit 1
    fi
done
apply /tmp/tproxy.json
assert_active tproxy
assert_tproxy_rule
echo 'OpenWrt: saved TPROXY and TPROXY → REDIRECT → TPROXY passed for IPv4 and IPv6'

kill "$pid"
wait "$pid"
pid=
# update-guard.sh builds its own 192.0.2.0/24 LAN.
ip addr del 192.0.2.1/24 dev eth0
ip addr del fd00:2::1/64 dev eth0
sh /work/update-guard.sh
