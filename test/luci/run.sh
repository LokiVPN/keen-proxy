#!/bin/sh
# Run the LuCI relay against pinned OpenWrt userspaces in Docker: the
# release's uhttpd, rpcd and LuCI, the luci-app-keenproxy files from this
# tree and the daemon built from it. test/luci/smoke.sh drives it over HTTP,
# including a read-only LuCI account. The kernel is Docker's; no traffic is
# intercepted.
set -eu

work=$(mktemp -d)
owner=keenproxy-luci-$(basename "$work" | tr '[:upper:]' '[:lower:]')
cleanup() {
    rc=$?
    trap - EXIT
    for id in $(docker ps -aq --filter "label=keenproxy.luci.owner=$owner"); do docker rm -f "$id" >/dev/null || rc=1; done
    for id in $(docker images -q --filter "label=keenproxy.luci.owner=$owner"); do docker image rm -f "$id" >/dev/null || rc=1; done
    rm -rf "$work" || rc=1
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

CGO_ENABLED=0 GOOS=linux GOARCH=arm64 "$@" -o "$work/keenproxy" ./cmd/keenproxy

while read -r version rootfs sha; do
    url=https://downloads.openwrt.org/releases/$version/targets/armsr/armv8/$rootfs
    curl -fsSL --retry 3 --max-time 120 -o "$work/$rootfs" "$url"
    (cd "$work" && printf '%s  %s\n' "$sha" "$rootfs" | shasum -a 256 -c -)
    image=$owner:$version
    docker import --platform linux/arm64 --change "LABEL keenproxy.luci.owner=$owner" "$work/$rootfs" "$image" >/dev/null
    rm -f "$work/$rootfs"
    echo "== OpenWrt $version"
    docker run --rm --init --label "keenproxy.luci.owner=$owner" \
        -v "$work/keenproxy:/work/keenproxy:ro" -v "$PWD/test/luci:/work/luci:ro" \
        -v "$PWD/tools/luci-app-keenproxy:/work/luci-app-keenproxy:ro" \
        "$image" /bin/sh /work/luci/container.sh
done <<'PINS'
24.10.5 openwrt-24.10.5-armsr-armv8-rootfs.tar.gz f8f6bba184d691365e15bf6241a3f88afe7af47fc443c6e9ee5de15e1c9d6d43
25.12.6 openwrt-25.12.6-armsr-armv8-rootfs.tar.gz 8fcb00eb886d9add37e111a4ec43d47d57aa74742281c6a8f348a7a7ec37edb7
PINS
