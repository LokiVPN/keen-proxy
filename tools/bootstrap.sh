#!/bin/sh
# Manage a verified KeenProxy release on Entware or native OpenWrt.
(
set -eu
umask 077

fail() { printf 'KeenProxy: %s\n' "$*" >&2; exit 1; }
usage() {
    printf '%s\n' 'Usage: sh -s -- [--version vX.Y.Z] [--lite]' \
        '       sh -s -- --version vX.Y.Z --expect-current vX.Y.Z [--lite]' \
        '       sh -s -- --uninstall' \
        '       sh -s -- --resume-dns-handoff'
}

platform=${KEENPROXY_PLATFORM:-}
if [ -z "$platform" ]; then
    entware_root=${KEENPROXY_PREFIX:-/opt}
    native_root=${KEENPROXY_PREFIX:-/}
    if [ -f "$entware_root/etc/init.d/S99keenproxy" ] &&
        [ ! -L "$entware_root/etc/init.d/S99keenproxy" ] &&
        grep -Fxq '# KeenProxy Entware service' "$entware_root/etc/init.d/S99keenproxy"; then
        platform=entware
    elif [ -f "$native_root/etc/openwrt_release" ]; then
        platform=openwrt
    else
        platform=entware
    fi
fi
case "$platform" in
    entware)
        prefix=${KEENPROXY_PREFIX:-/opt}
        binary_path=bin/keenproxy
        service_path=etc/init.d/S99keenproxy
        controller=S99keenproxy
        release_record=share/keenproxy/release
        firewall_path=sbin
        marker='# KeenProxy Entware service' ;;
    openwrt)
        prefix=${KEENPROXY_PREFIX:-/}
        binary_path=usr/bin/keenproxy
        service_path=etc/init.d/keenproxy
        controller=keenproxy.openwrt
        release_record=usr/share/keenproxy/release
        firewall_path=usr/sbin
        marker='# KeenProxy OpenWrt service' ;;
    *) fail 'unknown KEENPROXY_PLATFORM; use openwrt or entware' ;;
esac
prefix=${prefix%/}
if [ -z "$prefix" ]; then prefix=/; fi
export KEENPROXY_PREFIX="$prefix" KEENPROXY_PLATFORM="$platform"
if [ "$platform" = openwrt ]; then
    PATH="$prefix/usr/bin:$prefix/usr/sbin:$prefix/bin:$prefix/sbin:$PATH"
else
    PATH="$prefix/bin:$prefix/sbin:$PATH"
fi
export PATH
releases=https://github.com/LokiVPN/keen-proxy/releases
version=
expected_current=
variant=full
uninstall=0
resume_dns=0
legacy_optout=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --version) [ "$#" -ge 2 ] && [ -n "$2" ] || fail 'missing --version value'; version=$2; shift ;;
        --expect-current) [ "$#" -ge 2 ] && [ -n "$2" ] || fail 'missing --expect-current value'; expected_current=$2; shift ;;
        --lite) variant=lite ;;
        # Preserve the old updater/CLI input without installing a separate client.
        --without-trusttunnel) legacy_optout=1 ;;
        --uninstall) uninstall=1 ;;
        --resume-dns-handoff) resume_dns=1 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; fail "unknown option: $1" ;;
    esac
    shift
done
if [ "$uninstall" = 1 ] && { [ -n "$version$expected_current" ] || [ "$variant" = lite ] || [ "$legacy_optout" = 1 ]; }; then
    fail '--uninstall cannot be combined with installation options'
fi
if [ "$resume_dns" = 1 ] && {
    [ "$platform" != openwrt ] || [ "$prefix" != / ] || [ "$uninstall" = 1 ] ||
        [ -n "$version$expected_current" ] || [ "$variant" = lite ] || [ "$legacy_optout" = 1 ];
}; then
    fail '--resume-dns-handoff is only available on native OpenWrt and takes no installation options'
fi
if [ -n "$expected_current" ] && [ -z "$version" ]; then
    fail '--expect-current requires an explicit --version'
fi

case "$prefix" in /*) ;; *) fail 'installation prefix must be absolute' ;; esac
if [ "$platform" = openwrt ]; then
    for path in etc/openwrt_release sbin/procd etc/rc.common; do
        [ ! -L "$prefix/$path" ] || fail "unsupported symlink prerequisite: $path"
    done
    [ -f "$prefix/etc/openwrt_release" ] &&
        [ -f "$prefix/sbin/procd" ] && [ -x "$prefix/sbin/procd" ] &&
        [ -f "$prefix/etc/rc.common" ] && [ -x "$prefix/etc/rc.common" ] ||
        fail 'native OpenWrt requires openwrt_release, procd and rc.common'
    grep -Fxq -e "DISTRIB_ID='OpenWrt'" -e 'DISTRIB_ID="OpenWrt"' "$prefix/etc/openwrt_release" ||
        fail 'native installation requires OpenWrt'
else
    [ -x "$prefix/etc/init.d/rc.unslung" ] || fail 'install Entware before running this script'
fi
if [ "$prefix" = /opt ] || [ "$prefix" = / ]; then
    # Some BusyBox installations expose the id applet without an id executable.
    if ! uid=$(id -u 2>/dev/null) && ! uid=$(busybox id -u 2>/dev/null); then
        fail 'cannot determine effective UID; install id or BusyBox with the id applet'
    fi
    case "$uid" in
        0) ;;
        ''|*[!0-9]*) fail 'cannot determine effective UID: invalid id output' ;;
        *) fail 'run this script as root' ;;
    esac
fi
command -v pidof >/dev/null 2>&1 || fail 'missing dependency: pidof'

elf_header() {
    head -c 6 /proc/self/exe | hexdump -v -e '1/1 "%02x"'
}

architecture() {
    cpu=$(uname -m)
    case "$cpu" in
        aarch64|arm64) echo arm64 ;;
        armv[5-8]*|arm) echo armv5 ;;
        x86_64|amd64)
            case "$(elf_header)" in
                7f454c4602??) echo amd64; return ;;
                7f454c4601??) ;;
                *) fail 'cannot determine x86 userspace ELF class' ;;
            esac
            grep -Eq '(^|[[:space:]])sse2([[:space:]]|$)' /proc/cpuinfo ||
                fail '32-bit x86 requires SSE2'
            echo 386 ;;
        i386|i486|i586|i686)
            grep -Eq '(^|[[:space:]])sse2([[:space:]]|$)' /proc/cpuinfo ||
                fail '32-bit x86 requires SSE2'
            echo 386 ;;
        mipsel|mipsle) echo mipsle ;;
        mips|mipsbe)
            case "$(elf_header)" in
                7f454c46??01) echo mipsle ;;
                7f454c46??02) echo mipsbe ;;
                *) fail 'cannot determine MIPS ELF byte order' ;;
            esac ;;
        *) fail "unsupported CPU: $cpu" ;;
    esac
}

fetch() {
    if command -v curl >/dev/null 2>&1; then
        curl --proto '=https' --proto-redir '=https' -fsSL --connect-timeout 20 \
            --max-time 240 --retry 2 "$1" -o "$2" && return 0
    # Stock OpenWrt has no curl. uclient-fetch verifies the server certificate
    # against the system CA bundle; SHA256SUMS travels over the same channel,
    # so TLS verification is what authenticates the release. Other wget
    # implementations (BusyBox) do not verify certificates and are never used.
    elif [ "$platform" = openwrt ] && uclient-fetch -q -T 240 -O "$2" "$1"; then
        return 0
    fi
    free_kib=$(df -k "${2%/*}" 2>/dev/null | awk 'NR == 2 {print $4}')
    case "$free_kib" in
        ''|*[!0-9]*) ;;
        *) hint='free space or use --lite'
           if [ "$variant" = lite ]; then hint='free space'; fi
           [ "$free_kib" -ge 1024 ] ||
            fail "download failed: only $((free_kib / 1024)) MiB free on the installation filesystem; $hint" ;;
    esac
    fail "download failed: $1"
}

# Prefixed paths start with // when the prefix is the root directory.
display_path() {
    case "$1" in //*) printf '%s\n' "${1#/}" ;; *) printf '%s\n' "$1" ;; esac
}

verify() {
    expected=$(awk -v name="$1" '$2 == name {print $1}' "$work/SHA256SUMS")
    case "$expected" in *[!0-9a-fA-F]*) fail "invalid SHA256 entry for $1" ;; esac
    [ "${#expected}" -eq 64 ] || fail "missing or invalid SHA256 entry for $1"
    actual=$(sha256sum "$work/$1")
    [ "${actual%% *}" = "$expected" ] || fail "SHA256 mismatch for $1"
}

ensure_firewall_tools() {
    if [ "$platform" = openwrt ]; then
        [ -x "$prefix/$firewall_path/iptables" ] &&
            [ -x "$prefix/$firewall_path/iptables-restore" ] ||
            fail 'native iptables tools are missing; install iptables and iptables-mod-nat'
    elif [ ! -x "$prefix/sbin/iptables" ] || [ ! -x "$prefix/sbin/iptables-restore" ]; then
        [ -x "$prefix/bin/opkg" ] || fail 'opkg is required to install iptables'
        "$prefix/bin/opkg" update && "$prefix/bin/opkg" install iptables || fail 'cannot install Entware iptables'
    fi
    [ -x "$prefix/$firewall_path/iptables" ] && [ -x "$prefix/$firewall_path/iptables-restore" ] || fail 'iptables tools are missing'
    # Retry only lock contention. Older iptables may not accept a timeout for -w.
    nat_attempts=4
    while ! nat_error=$(LC_ALL=C "$prefix/$firewall_path/iptables" -t nat -S 2>&1 >/dev/null); do
        case "$nat_error" in
            *'Another app is currently holding the xtables lock.'*)
                nat_attempts=$((nat_attempts - 1))
                [ "$nat_attempts" -gt 0 ] || fail 'xtables lock remained busy during the IPv4 NAT check; retry the update'
                sleep 1
                ;;
            *)
                if [ -n "$nat_error" ]; then printf '%s\n' "$nat_error" >&2; fi
                fail 'IPv4 NAT unavailable; check the firmware Netfilter component'
                ;;
        esac
    done
    if [ -n "$nat_error" ]; then printf '%s\n' "$nat_error" >&2; fi
}

lock_service() {
    state="$prefix/var/run/keenproxy"
    if [ "$prefix" = /opt ]; then state=/var/run/keenproxy; fi
    mkdir -p "$state"
    mkdir "$state/action.lock" 2>/dev/null || fail 'service action already in progress'
    service_lock="$state/action.lock"
    printf '%s\n' "$work" > "$service_lock/owner"
}

# Each installed binary is controlled by the script installed alongside it.
service_action() {
    if [ "$platform" = openwrt ]; then
        action=$1
        if [ "$action" = check ]; then action=running; fi
        KEENPROXY_SERVICE_LOCK_TOKEN="$work" sh "$prefix/etc/rc.common" "$service" "$action"
    else
        KEENPROXY_SERVICE_LOCK_TOKEN="$work" sh "$service" "$1"
    fi
}

# Match only the installer-owned rule. FORWARD leaves access to router services
# and the replacement daemon's outbound connections available during startup.
guard_rule() {
    "$1" -w -t filter "$2" FORWARD -m comment --comment keenproxy-release-guard -j DROP
}

find_forwarding_guard() {
    if [ -x "$guard4" ] && guard_rule "$guard4" -C >/dev/null 2>&1; then held4=1; fi
    if [ -x "$guard6" ] && guard_rule "$guard6" -C >/dev/null 2>&1; then held6=1; fi
}

hold_forwarding() {
    ipv6_forwarding=0
    for control in /proc/sys/net/ipv6/conf/*/forwarding; do
        if [ -r "$control" ] && [ "$(cat "$control")" = 1 ]; then
            ipv6_forwarding=1
            break
        fi
    done
    if [ "$ipv6_forwarding" = 1 ] && [ ! -x "$guard6" ]; then
        fail 'IPv6 forwarding is enabled; install ip6tables before updating'
    fi
    if [ "$platform" = openwrt ] && nft list flowtable inet fw4 ft >/dev/null 2>&1; then
        # The guard drops new forwarded flows before fw4 can offload them.
        # Established direct flows stay offloaded and keep their old path.
        echo 'KeenProxy: warning: OpenWrt flow offloading is active; established direct connections bypass the update guard' >&2
    fi
    if [ "$ipv6_forwarding" = 1 ] && [ "$held6" = 0 ]; then
        guard_rule "$guard6" -I || fail 'could not block IPv6 forwarding; service left unchanged'
        held6=1
        if [ "$held4" = 0 ] && ! guard_rule "$guard4" -I; then
            release_forwarding || :
            fail 'could not block IPv4 forwarding; service left unchanged'
        fi
    elif [ "$held4" = 0 ]; then
        guard_rule "$guard4" -I || fail 'could not block IPv4 forwarding; service left unchanged'
    fi
    held4=1
}

# A failed deletion does not distinguish an absent rule from an xtables error.
remove_forwarding_guard() {
    delete_status=0
    delete_error=$(LC_ALL=C guard_rule "$1" -D 2>&1) || delete_status=$?
    if [ "$delete_status" = 0 ]; then return 0; fi
    reason='could not verify that the rule is absent'
    if rules=$("$1" -w -t filter -S FORWARD); then
        if printf '%s\n' "$rules" | grep -Fxq \
            -e '-A FORWARD -m comment --comment keenproxy-release-guard -j DROP' \
            -e '-A FORWARD -m comment --comment "keenproxy-release-guard" -j DROP'; then
            reason='rule is still present'
        elif [ "$?" = 1 ] && [ "$delete_status" = 1 ]; then
            # A listing can omit unsupported matches; only recover a missing-rule error.
            case "$delete_error" in
                *'Bad rule (does a matching rule exist in that chain?).') return 0 ;;
            esac
        fi
    fi
    printf 'KeenProxy: could not release IPv%s forwarding guard: %s\n' "$2" "$reason" >&2
    if [ -n "$delete_error" ]; then printf '%s\n' "$delete_error" >&2; fi
    return 1
}

# With "routed", interception is active, so a family whose guard cannot be
# removed must not keep the other family blocked.
release_forwarding() {
    release_result=0
    if [ "$held4" = 1 ]; then
        if remove_forwarding_guard "$guard4" 4; then
            held4=0
        elif [ "${1:-}" = routed ]; then
            release_result=1
        else
            return 1
        fi
    fi
    if [ "$held6" = 1 ]; then
        remove_forwarding_guard "$guard6" 6 || return 1
        held6=0
    fi
    return "$release_result"
}

start_release() {
    service_action start || return 1
    [ "$held4$held6" != 00 ] || return 0
    attempts=5
    while [ "$attempts" -gt 0 ]; do
        if [ -r "$state/startup-state" ]; then
            case "$(cat "$state/startup-state")" in 'management-only '*) break ;; esac
        fi
        # Older controllers return at the DNS jump. The daemon restores the
        # UDP chain before attaching any jumps, and attaches its jump last.
        if "$guard4" -w -t nat -C PREROUTING -j KEENPROXY_DNS >/dev/null 2>&1 &&
            "$guard4" -w -t nat -C PREROUTING -j KEENPROXY_TCP >/dev/null 2>&1 &&
            mangle=$("$guard4" -w -t mangle -S 2>/dev/null); then
            if ! printf '%s\n' "$mangle" | grep -Fxq -- '-N KEENPROXY_UDP' ||
                printf '%s\n' "$mangle" | grep -Fxq -- '-A PREROUTING -j KEENPROXY_UDP'; then
                return 0
            fi
        fi
        attempts=$((attempts - 1))
        if [ "$attempts" -gt 0 ]; then sleep 1; fi
    done
    echo 'KeenProxy: traffic interception is not active' >&2
    return 1
}

managed_service() {
    [ -f "$service" ] && [ ! -L "$service" ] && grep -Fxq "$marker" "$service"
}

valid_release_tag() {
    case "$1" in ''|*[!0-9A-Za-z.-]*) return 1 ;; esac
    printf '%s\n' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$'
}

release_field() {
    [ -f "$prefix/$release_record" ] && [ ! -L "$prefix/$release_record" ] || return 0
    awk -v field="$1" '$1 == field && NF == 2 {print $2}' "$prefix/$release_record"
}

# The installer lock protects the history read and the staged record moves with the binary.
stage_release_record() {
    previous_tag=$(release_field current)
    if [ "$previous_tag" = "$tag" ]; then
        previous_tag=$(release_field previous)
    fi
    if ! valid_release_tag "$previous_tag"; then previous_tag=; fi
    mkdir -p "$work/payload/${release_record%/*}"
    printf 'current %s\nprevious %s\nvariant %s\n' "$tag" "$previous_tag" "$variant" > "$work/payload/$release_record"
    # Readers of the fields above ignore these lines. The daemon and the
    # service script compare them with the installed files.
    for path in "$binary_path" "$service_path"; do
        sum=$(sha256sum "$work/payload/$path") || fail "could not hash $path"
        printf 'sha256:%s %s\n' "$path" "${sum%% *}" >> "$work/payload/$release_record"
    done
}

# Compare installed files with the hashes in the installed release record.
# Bytes that differ from the verified download mean failing storage or memory.
verify_installed() {
    checked=0
    while read -r key sum; do
        case "$key" in sha256:*) ;; *) continue ;; esac
        actual=$(sha256sum "$prefix/${key#sha256:}") || return 1
        [ "${actual%% *}" = "$sum" ] || return 1
        checked=$((checked + 1))
    done < "$prefix/$release_record"
    [ "$checked" -gt 0 ]
}

backup_file() {
    if [ -e "$prefix/$1" ] || [ -L "$prefix/$1" ]; then
        [ -f "$prefix/$1" ] && [ ! -L "$prefix/$1" ] || fail "unsupported destination: $1"
        mkdir -p "$work/previous/${1%/*}"
        # Payload installation replaces files with mv, never in place, so a
        # hard link keeps the previous release without a second copy on flash.
        ln "$prefix/$1" "$work/previous/$1" 2>/dev/null || cp -p "$prefix/$1" "$work/previous/$1"
    fi
}

install_payload() {
    for path in $payload; do
        mkdir -p "$prefix/${path%/*}" || return 1
        mv -f "$work/payload/$path" "$prefix/$path" || return 1
    done
}

restore_payload() {
    for path in $payload; do
        if [ "$work/previous/$path" -ef "$prefix/$path" ]; then
            # The hard-linked backup is still the installed file; GNU mv
            # refuses to move a file onto itself.
            rm -f "$work/previous/$path" || return 1
        elif [ -f "$work/previous/$path" ]; then
            mv -f "$work/previous/$path" "$prefix/$path" || return 1
        else
            rm -f "$prefix/$path" || return 1
        fi
    done
}

# Print the schema version a configuration file declares, 1 when it has none.
config_schema() {
    schema=$(sed -n 's/^schema_version:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$1" 2>/dev/null | head -n 1)
    printf '%s' "${schema:-1}"
}

# Print the copy the daemon kept for older releases that the candidate reads:
# for each schema older than the current file, newest schema first,
# config.v<schema>.yaml or config.v<schema>.<unix seconds>.yaml, the most
# recently modified copy first.
newest_kept_config() {
    kept_schema=$(($(config_schema "$config") - 1))
    while [ "$kept_schema" -ge 1 ]; do
        newest_kept=
        for kept in "${config%/*}/config.v$kept_schema.yaml" "${config%/*}"/config.v"$kept_schema".*.yaml; do
            [ -f "$kept" ] && [ ! -L "$kept" ] || continue
            if [ -z "$newest_kept" ] || [ "$kept" -nt "$newest_kept" ]; then newest_kept=$kept; fi
        done
        if [ -n "$newest_kept" ] && "$work/$asset" -dry-run -config "$newest_kept" >/dev/null 2>&1; then
            printf '%s' "$newest_kept"
            return
        fi
        kept_schema=$((kept_schema - 1))
    done
}

# An older release cannot read the newer schema. Keep a copy of the newer file
# as config.v<schema>.yaml, or under a timestamped name rather than replacing
# an earlier copy, then atomically replace the configuration with the kept file.
switch_config() {
    newer_schema=$(config_schema "$config")
    config_newer="${config%/*}/config.v$newer_schema.yaml"
    if [ -e "$config_newer" ] || [ -L "$config_newer" ]; then
        config_newer="${config%/*}/config.v$newer_schema.$(date +%s).yaml"
        [ ! -e "$config_newer" ] && [ ! -L "$config_newer" ] || return 1
    fi
    config_temp=$(mktemp "${config%/*}/.config.yaml.XXXXXX") || return 1
    if ! { cp "$config_kept" "$config_temp" && cp -p "$config" "$config_newer"; }; then
        rm -f "$config_newer"
        return 1
    fi
    config_switched=1
    mv -f "$config_temp" "$config"
}

# A new daemon replaces the configuration at its first save, and an older file
# can change in other ways during an update. Keep the file as a safety net so a
# failed update restores it.
snapshot_config() {
    config_snapshot="$work/previous/etc/keenproxy/config.yaml"
    mkdir -p "${config_snapshot%/*}" && cp -p "$config" "$config_snapshot"
}

restore_config() {
    if [ -n "$config_temp" ]; then rm -f "$config_temp"; fi
    if [ "$config_switched" = 1 ]; then
        [ ! -e "$config_newer" ] || mv -f "$config_newer" "$config"
    elif [ -n "$config_snapshot" ] && [ -f "$config_snapshot" ] && ! cmp -s "$config_snapshot" "$config"; then
        mv -f "$config_snapshot" "$config"
    fi
}

# The installed binary discovers the panel URL. A missing flag, empty result, or
# undiscoverable interface must not undo the install or reveal command stderr.
print_panel_access() {
    url_status=0
    url=$("$prefix/$binary_path" --url -config "$config" 2>/dev/null) || url_status=$?
    if [ "$platform" = openwrt ] && [ "$url_status" -eq 0 ]; then
        print_native_access "$url" && return 0
    fi
    if [ "$url_status" -eq 0 ]; then
        case "$url" in
            http://?*) ;;
            *) url_status=1 ;;
        esac
    fi
    if [ "$url_status" -eq 0 ]; then
        case "$url" in
            *[[:space:]]*) url_status=1 ;;
        esac
    fi
    if [ "$url_status" -eq 0 ]; then
        printf 'Access URL: %s\n' "$url"
    else
        printf 'KeenProxy: could not determine the panel access URL; installation kept\n' >&2
        url=
    fi
    return 0
}

# OpenWrt pages admit only loopback clients or LuCI sessions, so the LAN URL
# printed for Entware would answer 403.
print_native_access() {
    case "$1" in http://*:*) ;; *) return 1 ;; esac
    host=${1#http://}
    port=${host##*:}
    host=${host%:*}
    case "$port" in ''|*[!0-9]*) return 1 ;; esac
    for luci_file in \
        usr/share/luci/menu.d/luci-app-keenproxy.json \
        usr/share/rpcd/acl.d/luci-app-keenproxy.json \
        usr/share/ucode/luci/controller/keenproxy.uc \
        usr/share/ucode/luci/template/keenproxy.ut; do
        [ -f "$prefix/$luci_file" ] && [ -s "$prefix/$luci_file" ] && continue
        printf 'Panel: ssh -L %s:127.0.0.1:%s root@%s, then open http://127.0.0.1:%s\n' "$port" "$port" "$host" "$port"
        printf 'If %s supports LuCI, install the matching luci-app-keenproxy files.\n%s\n' "$tag" \
            'https://github.com/LokiVPN/keen-proxy/blob/master/docs/en/getting-started.md#install-the-luci-files--install-luci-files-'
        return 0
    done
    printf 'Panel: LuCI, Services > KeenProxy (http://%s/cgi-bin/luci/admin/services/keenproxy)\n' "$host"
}

# Other interception and policy-routing services can claim the same traffic.
warn_conflicts() {
    [ "$platform" = openwrt ] || return 0
    for conflict in podkop passwall passwall2 homeproxy openclash nikki mihomo sing-box xray v2raya mwan3 pbr adguardhome https-dns-proxy; do
        if [ -x "$prefix/etc/init.d/$conflict" ] && "$prefix/etc/init.d/$conflict" enabled >/dev/null 2>&1; then
            printf 'KeenProxy: warning: %s is enabled and can conflict with KeenProxy interception or routing\n' "$conflict" >&2
        fi
    done
}

restore_autostart() {
    [ "$platform" = openwrt ] && [ "$autostart_saved" = 1 ] || return 0
    if [ "$was_enabled" = 1 ]; then service_action enable; else service_action disable; fi
}

# A native replacement may reach the router's own resolver while FORWARD
# is held. Arm DNS against the live old policy before stopping either binary.
hold_release_dns() {
    [ "$platform" = openwrt ] || return 0
    [ "$was_running" = 1 ] || fail 'protected DNS handoff requires a running old release'
    case "$("$prefix/$binary_path" -release-dns protocol 2>/dev/null)" in
        1|2) ;;
        *) fail 'installed release lacks protected DNS handoff; previous service left running' ;;
    esac
    [ "$("$work/payload/$binary_path" -release-dns protocol 2>/dev/null)" = 2 ] ||
        fail 'candidate release lacks protected DNS handoff; previous service left running'
    ln "$work/payload/$binary_path" "$work/dns-handoff" ||
        fail 'could not retain the DNS handoff executable; previous service left running'
    [ "$("$work/dns-handoff" -release-dns resume-protocol 2>/dev/null)" = 3 ] ||
        fail 'candidate release cannot verify the protected return path; previous service left running'
    hold_native_return_lock || fail 'cannot lock the DNS return checkpoint; previous service left running'
    "$work/dns-handoff" -release-dns preflight-return -release-state "$state" ||
        fail 'cannot write the DNS return checkpoint; previous service left running'
    if ! "$work/dns-handoff" -release-dns prepare -release-state "$state"; then
        if [ -f "$state/release-policy.json" ]; then
            dns_held=1
            complete_dns_return || :
        fi
        fail 'could not arm protected DNS handoff; previous service left running'
    fi
    dns_held=1
}

release_dns() {
    [ "$dns_held" = 1 ] || return 0
    "$work/dns-handoff" -release-dns release -release-state "$state" || return 1
    dns_held=0
}

hold_native_return_lock() {
    local reason
    [ "$return_lock_held" = 0 ] || return 0
    if [ ! -d "$lock" ] || [ -L "$lock" ]; then
        reason='no native installer lock to verify'
    elif ! command -v flock >/dev/null; then
        reason='flock is required to verify the native installer lock'
    elif ! exec 9<"$lock"; then
        reason='could not open the native installer lock'
    elif ! flock -n 9; then
        reason='another installer or DNS return is active'
    else
        return_lock_held=1
        return 0
    fi
    printf 'KeenProxy: %s; retaining DNS protection\n' "$reason" >&2
    return 1
}

# Record a terminal return point before changing DNS or forwarding. An
# interrupted installer may be recovered only through this exact lock.
complete_dns_return() {
    [ "$dns_held" = 1 ] || { release_forwarding routed; return; }
    retain_handoff_work=1
    hold_native_return_lock || return 1
    "$work/dns-handoff" -release-dns "record-return:$held4$held6" -release-state "$state" || return 1
    return_record=1
    release_dns || return 1
    "$work/dns-handoff" -release-dns verify-path -release-state "$state" || return 1
    release_forwarding routed || return 1
    "$work/dns-handoff" -release-dns confirm-return -release-state "$state" || return 1
    retain_handoff_work=0
}

resume_dns_return() {
    local claim phase
    state="$prefix/var/run/keenproxy"
    hold_native_return_lock || return 1
    # Use the installed tool for verification before invoking the staged helper.
    [ -f "$prefix/$binary_path" ] && [ ! -L "$prefix/$binary_path" ] &&
        [ "$("$prefix/$binary_path" -release-dns resume-protocol 2>/dev/null)" = 3 ] ||
        fail 'installed release cannot verify the native DNS return checkpoint'
    claim=$("$prefix/$binary_path" -release-dns verify-return -release-state "$state") ||
        fail 'cannot verify the previous installer and DNS return checkpoint; retaining DNS protection'
    {
        IFS= read -r work && read -r held4 held6 phase
    } <<EOF || fail 'cannot read the verified DNS return checkpoint'
$claim
EOF
    retain_handoff_work=1
    return_record=1
    case "$phase" in
        pending)
            service_action check || fail 'no managed running release; retaining DNS protection'
            "$work/dns-handoff" -release-dns resume -release-state "$state" ||
                fail 'cannot finish the guarded DNS return'
            "$work/dns-handoff" -release-dns verify-path -release-state "$state" ||
                fail 'cannot verify the replacement path; retaining forwarding protection'
            release_forwarding routed || fail 'could not release the forwarding guard'
            "$work/dns-handoff" -release-dns confirm-return -release-state "$state" ||
                fail 'cannot confirm the terminal DNS return'
            ;;
        done) ;;
        *) fail 'invalid DNS return phase' ;;
    esac
    retain_handoff_work=0
}

save_autostart() {
    [ "$platform" = openwrt ] || return 0
    autostart_saved=1
    if service_action enabled; then was_enabled=1; fi
}

finish() {
    result=$?
    trap - EXIT
    keep_work=0
    if [ "$replacing" = 1 ]; then
        echo 'KeenProxy: restoring the previous installation' >&2
        if [ "$platform" = openwrt ] && [ "$autostart_saved" = 0 ] && [ -f "$service" ]; then
            service_action disable || { keep_work=1; result=1; }
        fi
        if { [ "$start_attempted" = 1 ] && ! service_action stop; } || ! restore_payload || ! restore_config; then
            echo "KeenProxy: rollback failed; recovery files retained at $work" >&2
            if [ "$config_switched" = 1 ] && [ -e "$config_newer" ]; then
                echo "KeenProxy: newer configuration kept in $config_newer" >&2
            fi
            keep_work=1
            result=1
        fi
    fi
    if [ "$keep_work" = 0 ] && [ "$result" -ne 0 ] && [ -f "$service" ]; then
        restore_autostart || { echo 'KeenProxy: could not restore service autostart state' >&2; result=1; }
    fi
    if [ "$restart_previous" = 1 ] && [ "$keep_work" = 0 ]; then
        if start_release; then
            complete_dns_return || result=1
        else
            echo 'KeenProxy: previous service did not restore routing; check its status' >&2
        fi
    elif [ "$dns_held" = 1 ] && [ "$retain_handoff_work" = 0 ] &&
         [ "$start_attempted" = 0 ] && [ "$replacing" = 0 ]; then
        complete_dns_return || result=1
    fi
    if [ "$dns_held" = 1 ] || [ "$retain_handoff_work" = 1 ]; then
        if [ "$return_record" = 1 ]; then
            echo "KeenProxy: DNS handoff retained at $work; run --resume-dns-handoff from the LAN" >&2
        else
            echo "KeenProxy: DNS handoff retained at $work; restore the guarded release from the LAN" >&2
        fi
        keep_work=1
    fi
    if [ "$held4$held6" != 00 ]; then
        echo 'KeenProxy: forwarding guard remains active; restore a working release from the LAN' >&2
    fi
    if [ "$return_record" = 1 ] && [ "$keep_work" = 0 ]; then
        finalizer="$work/dns-handoff"
        if [ "$resume_dns" = 1 ]; then finalizer="$prefix/$binary_path"; fi
        if "$finalizer" -release-dns finalize-return -release-state "$state"; then
            if [ "$resume_dns" = 1 ]; then echo 'KeenProxy: DNS handoff completed'; fi
        else
            echo 'KeenProxy: DNS returned but its transaction could not be finalized' >&2
            result=1
        fi
        exit "$result"
    fi
    if [ -n "$service_lock" ] && [ "$dns_held$retain_handoff_work" = 00 ]; then
        rm -f "$service_lock/owner" || :
        rmdir "$service_lock" || :
    fi
    if [ -n "$work" ] && [ "$keep_work" = 0 ]; then rm -rf "$work"; fi
    if [ "$lock_created" = 1 ] && { [ "$platform" != openwrt ] || [ "$keep_work" = 0 ]; }; then
        rmdir "$lock" 2>/dev/null || :
    fi
    exit "$result"
}

# The v1 marker is also used by the daemon to recognize stale owned hooks.
owned_netfilter_hook() {
    [ -f "$1" ] && [ ! -L "$1" ] && {
        IFS= read -r hook_shebang && [ "$hook_shebang" = '#!/bin/sh' ] &&
        IFS= read -r hook_marker && [ "$hook_marker" = '# keenproxy-netfilter-hook-v1' ]
    } < "$1"
}

uninstall_release() {
    lock_service
    hook=etc/ndm/netfilter.d/99-keenproxy.sh
    if [ ! -e "$service" ] && [ ! -L "$service" ] &&
        [ ! -e "$prefix/$binary_path" ] && [ ! -L "$prefix/$binary_path" ]; then
        if owned_netfilter_hook "$prefix/$hook"; then
            if pidof keenproxy >/dev/null 2>&1; then
                fail 'unmanaged process is running; no files removed'
            fi
            rm -f "$prefix/$hook" || fail "could not remove $hook"
        fi
        find_forwarding_guard
        if [ "$held4$held6" != 00 ]; then
            if pidof keenproxy >/dev/null 2>&1; then
                fail 'unmanaged process is running; forwarding guard retained'
            fi
            release_forwarding || fail 'could not release the retained forwarding guard'
        fi
        echo 'KeenProxy: no managed installation found'
        return
    fi
    managed_service || fail 'unmanaged installation; no files removed'
    find_forwarding_guard
    if [ "$platform" = entware ]; then
        grep -Fq 'KEENPROXY_SERVICE_LOCK_TOKEN' "$service" || fail 'init script does not support installer locking; no files removed'
    fi
    for path in $payload; do backup_file "$path"; done
    save_autostart
    if service_action check; then
        restart_previous=1
        service_action stop || fail 'service did not stop cleanly; no files removed'
    elif pidof keenproxy >/dev/null 2>&1; then
        fail 'unmanaged process is running; no files removed'
    fi
    if [ -f "$state/cleanup-required" ] ||
       [ -f "$prefix/etc/keenproxy/config.yaml.apply-scope.json" ] ||
       [ -f "$prefix/etc/keenproxy/config.yaml.route-state.json" ]; then
        "$prefix/$binary_path" -cleanup -config "$prefix/etc/keenproxy/config.yaml" \
            -iptables "$guard4" -iptables-restore "$prefix/$firewall_path/iptables-restore" ||
            fail 'could not remove retained interception; no files removed'
        rm -f "$state/cleanup-required" || fail 'could not clear the interception cleanup marker'
    fi
    if [ "$platform" = openwrt ] && [ -f "$state/release-policy.json" ]; then
        "$prefix/$binary_path" -release-dns stop -release-state "$state" ||
            fail 'could not stop the DNS handoff; no files removed'
    fi
    # Clean shutdown normally removed the hook. Include any owned leftover in
    # the transaction so uninstall rollback also restores it.
    if owned_netfilter_hook "$prefix/$hook"; then
        backup_file "$hook"
        payload="$payload $hook"
    fi
    if [ "$platform" = openwrt ]; then service_action disable || fail 'could not disable service autostart'; fi
    release_forwarding || fail 'could not release forwarding guard; installation retained'
    replacing=1
    for path in $payload; do rm -f "$prefix/$path" || fail "could not remove $path"; done
    replacing=0
    restart_previous=0
    printf 'KeenProxy uninstalled. Settings retained in %s/etc/keenproxy\n' "$prefix"
}

service="$prefix/$service_path"
payload="$binary_path $service_path $release_record"
# Reject linked ancestors too: an isolated root must never redirect writes.
for path in $payload etc/keenproxy/config.yaml; do
    parent=$path
    while [ "$parent" != . ]; do
        [ ! -L "$prefix/$parent" ] || fail "unsupported symlink destination: $parent"
        case "$parent" in */*) parent=${parent%/*} ;; *) parent=. ;; esac
    done
done
if [ -e "$service" ] || [ -L "$service" ]; then
    managed_service || fail 'existing init script is not managed by this installer'
fi
mkdir -p "$prefix/tmp" "$prefix/var/lock"
lock="$prefix/var/lock/keenproxy-install.lock"
lock_created=0
if [ "$resume_dns" = 0 ]; then
    mkdir "$lock" 2>/dev/null || fail 'another installer is active or an interrupted run left a lock'
    lock_created=1
fi
return_lock_held=0
return_record=0
work=
service_lock=
config_kept=
config_newer=
config_temp=
config_snapshot=
config_switched=0
replacing=0
start_attempted=0
was_running=0
restart_previous=0
autostart_saved=0
was_enabled=0
guard4="$prefix/$firewall_path/iptables"
guard6="$prefix/$firewall_path/ip6tables"
held4=0
held6=0
dns_held=0
retain_handoff_work=0
trap finish EXIT
trap 'exit 1' HUP INT TERM
if [ "$resume_dns" = 1 ]; then
    resume_dns_return
    exit 0
fi
if [ "$platform" = openwrt ]; then
    mkdir -p "$prefix/usr/share/keenproxy"
    work=$(mktemp -d "$prefix/usr/share/keenproxy/keenproxy-release.XXXXXX")
else
    work=$(mktemp -d "$prefix/tmp/keenproxy-release.XXXXXX")
fi
if [ "$uninstall" = 1 ]; then
    uninstall_release
    exit 0
fi
if [ -n "$expected_current" ]; then
    valid_release_tag "$expected_current" || fail 'invalid expected release version'
    [ "$(release_field current)" = "$expected_current" ] || fail 'installed release changed or is not recorded'
fi

command -v sha256sum >/dev/null 2>&1 || fail 'missing dependency: sha256sum'
if [ "$platform" = openwrt ]; then
    command -v curl >/dev/null 2>&1 || command -v uclient-fetch >/dev/null 2>&1 ||
        fail 'missing dependency: curl or uclient-fetch'
else
    command -v curl >/dev/null 2>&1 || fail 'missing dependency: curl'
fi
warn_conflicts
arch=$(architecture)
asset="keenproxy-linux-$arch"
if [ "$variant" = lite ]; then asset="keenproxy-lite-linux-$arch"; fi
if [ -f "$prefix/etc/ssl/certs/ca-certificates.crt" ]; then
    export CURL_CA_BUNDLE="$prefix/etc/ssl/certs/ca-certificates.crt"
fi
if [ -z "$version" ]; then
    fetch "$releases/latest/download/BUILD_INFO.txt" "$work/BUILD_INFO.txt"
    version=$(awk '$1 == "Version:" && NF == 2 {print $2}' "$work/BUILD_INFO.txt")
fi
tag="v${version#v}"
valid_release_tag "$tag" || fail 'invalid release version'
base="$releases/download/$tag"
fetch "$base/SHA256SUMS" "$work/SHA256SUMS"
names="$asset $controller"
if [ "$platform" = entware ]; then names="$names install.sh"; fi
for name in $names; do
    fetch "$base/$name" "$work/$name"
    verify "$name"
done
if [ "$platform" = openwrt ]; then
    grep -Fxq "$marker" "$work/$controller" || fail 'native controller is not managed by this installer'
fi

config="$prefix/etc/keenproxy/config.yaml"
config_source="$config"
if [ ! -f "$config" ]; then
    if [ "$platform" = openwrt ]; then
        printf 'schema_version: 1\nlan:\n  interface: br-lan\n' > "$work/config.yaml"
    else
        printf 'schema_version: 1\n' > "$work/config.yaml"
    fi
    config_source="$work/config.yaml"
fi
chmod 755 "$work/$asset"
# Dry-run output can contain connection credentials. Keep it off the console.
if ! "$work/$asset" -dry-run -config "$config_source" >/dev/null 2>&1; then
    # A candidate that reads the file's schema rejected the file itself:
    # refuse the update rather than give it an older file.
    printf 'schema_version: %s\n' "$(config_schema "$config_source")" > "$work/schema-current.yaml"
    if "$work/$asset" -dry-run -config "$work/schema-current.yaml" >/dev/null 2>&1; then
        fail 'candidate binary or configuration failed validation'
    fi
    # A release older than the file's schema gets the newest kept file it reads.
    [ "$config_source" = "$config" ] && config_kept=$(newest_kept_config)
    [ -n "$config_kept" ] || fail 'candidate binary or configuration failed validation'
fi

if [ -e "$service" ] || [ -L "$service" ]; then
    managed_service || fail 'existing init script is not managed by this installer'
fi
ensure_firewall_tools

if [ "$platform" = entware ]; then
    # Historical release installers default to fetching the external client.
    set -- --prefix "$work/payload" --binary "$work/$asset" --without-trusttunnel
    sh "$work/install.sh" "$@" || fail 'could not stage release files'
else
    mkdir -p "$work/payload/${binary_path%/*}"
    mv "$work/$asset" "$work/payload/$binary_path"
    chmod 755 "$work/payload/$binary_path"
fi
mkdir -p "$work/payload/etc/init.d"
chmod 755 "$work/$controller"
cp -p "$work/$controller" "$work/payload/$service_path"

lock_service
if [ -f "$service" ]; then save_autostart; fi
if [ -f "$service" ] && service_action check; then was_running=1; fi
if [ "$was_running" = 0 ] && pidof keenproxy >/dev/null 2>&1; then
    fail 'stop the existing unmanaged KeenProxy process before installing'
fi
stage_release_record
changed=0
for path in $payload; do
    backup_file "$path"
    if ! cmp -s "$work/payload/$path" "$prefix/$path"; then changed=1; fi
    case "$path" in
        bin/*|usr/bin/*|etc/init.d/*) if [ ! -x "$prefix/$path" ]; then changed=1; fi ;;
    esac
done
if [ -n "$config_kept" ]; then changed=1; fi
if [ "$config_source" != "$config" ]; then
    mkdir -p "${config%/*}"
    # Avoid overwriting a configuration created while the release was downloading.
    (set -C; cat "$config_source" > "$config") || fail 'could not create initial configuration'
fi
if [ -f "$service" ]; then
    # A previous failed transaction may have deliberately left these rules in place.
    find_forwarding_guard
    if [ "$platform" = openwrt ] && [ "$held4$held6" != 00 ]; then
        fail 'a previous forwarding guard remains; inspect its owning transaction from the LAN'
    fi
    if [ "$changed" = 1 ] || [ "$was_running" = 0 ]; then
        hold_release_dns
        hold_forwarding
    fi
fi
if [ "$changed" = 1 ]; then
    if [ "$was_running" = 1 ]; then
        restart_previous=1
        service_action stop || fail 'previous service did not stop cleanly'
    fi
    replacing=1
    if [ -n "$config_kept" ]; then
        switch_config || fail 'could not switch to the configuration kept for this release'
    else
        snapshot_config || fail 'could not keep a copy of the configuration'
    fi
    install_payload || fail 'could not install staged files'
    verify_installed || fail 'installed files do not match their SHA256; check the storage device'
    start_attempted=1
    start_release || fail 'new service failed to start with routing'
    if [ "$platform" = openwrt ] && [ "$autostart_saved" = 0 ]; then
        service_action enable || fail 'could not enable service autostart'
    fi
    if [ "$dns_held" = 1 ] && ! complete_dns_return; then
        # A partial DNS return may already direct new clients to the live
        # replacement. Avoid stopping that resolver during cleanup recovery.
        replacing=0
        restart_previous=0
        fail 'new service is running; DNS handoff needs completion from the LAN'
    fi
    restart_previous=0
    replacing=0
elif [ "$was_running" = 0 ] || [ "$held4$held6" != 00 ]; then
    start_release || fail 'service failed to start with routing'
fi
release_forwarding routed || fail 'could not release forwarding guard'
if [ "$config_switched" = 1 ]; then
    printf 'KeenProxy: restored %s for this release; newer configuration kept in %s\n' "$config_kept" "$config_newer"
fi
printf 'KeenProxy %s (%s) installed. Configuration: %s\n' "$tag" "$asset" "$(display_path "$config")"
print_panel_access
)
