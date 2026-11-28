#!/bin/sh
# Inside a disposable OpenWrt userspace: install luci-app-keenproxy from the
# tree, start ubusd, rpcd, uhttpd and the daemon the way the OpenWrt service
# does, add a read-only LuCI account, then run the LuCI smoke test.
set -eu

mkdir -p /var/lock /var/run /tmp/run
if command -v apk >/dev/null; then
    apk update >/dev/null && apk add ucode-mod-socket ucode-mod-uloop curl >/dev/null
else
    opkg update >/dev/null && opkg install ucode-mod-socket ucode-mod-uloop curl >/dev/null
fi

# luci-app-keenproxy, file for file as the package installs it.
cp -R /work/luci-app-keenproxy/root/. /
mkdir -p /usr/share/ucode/luci/controller /usr/share/ucode/luci/template
cp /work/luci-app-keenproxy/ucode/controller/keenproxy.uc /usr/share/ucode/luci/controller/
cp /work/luci-app-keenproxy/ucode/template/keenproxy.ut /usr/share/ucode/luci/template/

# Synthetic accounts: root manages, viewer may only read KeenProxy.
printf "root-test\nroot-test\n" | passwd root >/dev/null 2>&1
grep -q '^viewer:' /etc/passwd || echo 'viewer:x:1000:1000:viewer:/var:/bin/false' >>/etc/passwd
grep -q '^viewer:' /etc/shadow || echo 'viewer:*:0:0:99999:7:::' >>/etc/shadow
printf 'viewer-test\nviewer-test\n' | passwd viewer >/dev/null
uci -q batch <<'UCI'
set rpcd.viewer=login
set rpcd.viewer.username=viewer
set rpcd.viewer.password='$p$viewer'
add_list rpcd.viewer.read='luci-base'
add_list rpcd.viewer.read='luci-app-keenproxy'
commit rpcd
UCI

cat >/tmp/config.yaml <<'YAML'
lan: {interface: eth0}
api: {listen: '127.0.0.1:8086'}
dns: {listen: '127.0.0.1:5354', upstreams: ['udp://192.0.2.53:53']}
intercept: {mode: redirect}
networks:
  - {name: LAN, cidr: 192.0.2.0/24, mode: split}
YAML

pids=
cleanup() {
    rc=$?
    trap - EXIT
    if [ "$rc" -ne 0 ]; then cat /tmp/daemon.log >&2 2>/dev/null || :; fi
    for pid in $pids; do kill "$pid" 2>/dev/null || :; done
    exit "$rc"
}
trap cleanup EXIT

/sbin/ubusd & pids="$pids $!"
for i in $(seq 1 10); do [ -S /var/run/ubus/ubus.sock ] && break; sleep 1; done
/sbin/rpcd -s /var/run/ubus/ubus.sock -t 30 & pids="$pids $!"
# Without procd there is no "system" object; LuCI headers read the board name.
ucode -e '
import * as ubus from "ubus";
import * as uloop from "uloop";
uloop.init();
let conn = ubus.connect();
conn.publish("system", { board: { call: function() { return { hostname: "OpenWrt", release: { description: "OpenWrt test" } }; } } });
uloop.run();
' & pids="$pids $!"
mkdir -p /var/run/keenproxy
chmod 755 /var/run/keenproxy
KEENPROXY_LUCI_SOCKET=/var/run/keenproxy/luci/relay.sock /work/keenproxy -config /tmp/config.yaml \
    -rule-sets /tmp/rules -iptables /bin/true -iptables-restore /bin/true >/tmp/daemon.log 2>&1 & pids="$pids $!"
/usr/sbin/uhttpd -f -h /www -r OpenWrt -x /cgi-bin -t 60 -T 30 -p 127.0.0.1:80 & pids="$pids $!"

for i in $(seq 1 30); do
    [ -S /var/run/keenproxy/luci/relay.sock ] && curl -fsS -o /dev/null http://127.0.0.1/cgi-bin/luci/ 2>/dev/null && break
    sleep 1
done
[ "$(ls -ld /var/run/keenproxy/luci | cut -c1-10)" = drwx------ ] || { echo "relay directory is not private" >&2; exit 1; }

sh /work/luci/smoke.sh http://127.0.0.1 root-test viewer viewer-test

# Relay headers only count on the private socket: on TCP, even from loopback,
# they are refused instead of granting or narrowing a role.
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'X-KeenProxy-LuCI-Role: write' http://127.0.0.1:8086/routing)
[ "$code" = 403 ] || { echo "relay header on TCP returned HTTP $code, want 403" >&2; exit 1; }
echo "relay headers on TCP: refused"

# A read-only session must not smuggle a relay header through a value with a
# bare LF, which uhttpd 24.10 passes to CGI. curl cannot send one; ucode can.
curl -s -c /tmp/viewer.jar -o /dev/null --data-urlencode luci_username=viewer \
    --data-urlencode luci_password=viewer-test http://127.0.0.1/cgi-bin/luci/
sid=$(awk '$6 == "sysauth_http" {print $7}' /tmp/viewer.jar)
status=$(SID=$sid ucode -e '
import * as socket from "socket";
let c = socket.connect("127.0.0.1", "80");
c.send(`GET /cgi-bin/luci/admin/services/keenproxy/diagnostics/config.yaml HTTP/1.1\r\nHost: 127.0.0.1\r\n` +
    `Accept: */*\nX-KeenProxy-LuCI-Role: write\r\nCookie: sysauth_http=${getenv("SID")}\r\nConnection: close\r\n\r\n`);
let reply = "", chunk;
while ((chunk = c.recv(65536)) != null && chunk != "") reply += chunk;
print(index(reply, "schema_version") >= 0 ? "leaked" : split(reply, " ")[1]);
')
case "$status" in 400|403) echo "header smuggling: refused ($status)" ;;
    *) echo "header smuggling returned $status" >&2; exit 1 ;; esac
