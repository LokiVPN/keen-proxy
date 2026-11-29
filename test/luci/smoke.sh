#!/bin/sh
# Smoke test for luci-app-keenproxy against a running OpenWrt system.
#
# Usage: test/luci/smoke.sh URL ADMIN_PASSWORD VIEWER_USER VIEWER_PASSWORD
#   URL is the LuCI origin, for example http://127.0.0.1:8080.
#
# It signs in through LuCI, checks that pages arrive inside the LuCI frame
# with prefixed URLs, that assets and fragments pass through, that the control
# API and cross-site posts are refused, and that a read-only LuCI account
# (VIEWER_USER, with only `read` access to luci-app-keenproxy) cannot write.
# Use synthetic routers only.
set -eu

usage="usage: $0 URL ADMIN_PASSWORD VIEWER_USER VIEWER_PASSWORD"
origin=${1:?$usage}
password=${2:?$usage}
viewer=${3:?$usage}
viewer_password=${4:?$usage}
base=/cgi-bin/luci/admin/services/keenproxy
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

login() { # jar user password
	code=$(curl -s -c "$1" -o /dev/null -w '%{http_code}' \
		--data-urlencode "luci_username=$2" --data-urlencode "luci_password=$3" "$origin/cgi-bin/luci/")
	[ "$code" = 302 ] || fail "LuCI sign-in for $2 returned HTTP $code"
}

get() { # jar path -> body in $work/body, status echoed
	curl -s -b "$1" -o "$work/body" -D "$work/headers" -w '%{http_code}' "$origin$base$2"
}

rev() { # jar path
	get "$1" "$2" >/dev/null
	sed -n 's/.*name="rev" value="\([^"]*\)".*/\1/p' "$work/body" | head -n 1
}

login "$work/admin" root "$password"

for path in "" /overview /routing /routing/check /routing/groups/new /devices /connections /connections/new /diagnostics /diagnostics/config; do
	code=$(get "$work/admin" "$path")
	[ "$code" = 200 ] || fail "$base$path returned HTTP $code"
	grep -q 'class="kp-luci"' "$work/body" || fail "$base$path is not inside the LuCI frame"
	grep -q 'id="view"' "$work/body" || fail "$base$path lacks the LuCI page body"
	if grep -Eo ' (href|action|formaction|src|data-fragment)="/[^"]*"' "$work/body" | grep -Ev '="/(cgi-bin/luci/|luci-static/|")' | grep -q .; then
		fail "$base$path links outside the LuCI prefix"
	fi
done
echo "pages: ok"

code=$(get "$work/admin" /static/luci.css)
[ "$code" = 200 ] && grep -qi '^content-type: text/css' "$work/headers" || fail "luci.css returned HTTP $code"
code=$(get "$work/admin" /fragments/traffic)
[ "$code" = 200 ] && ! grep -q 'id="view"' "$work/body" || fail "traffic fragment returned HTTP $code or a full page"
code=$(get "$work/admin" /diagnostics/config.yaml)
[ "$code" = 200 ] && grep -qi '^content-disposition: attachment' "$work/headers" || fail "configuration download returned HTTP $code"
echo "assets, fragments, downloads: ok"

code=$(get "$work/admin" /api/config)
[ "$code" = 403 ] || fail "control API through LuCI returned HTTP $code, want 403"
code=$(curl -s -o /dev/null -w '%{http_code}' "$origin$base/routing")
[ "$code" = 403 ] || fail "anonymous page returned HTTP $code, want 403"
token=$(rev "$work/admin" /)
code=$(curl -s -b "$work/admin" -H 'Origin: http://attacker.invalid' -o /dev/null -w '%{http_code}' \
	--data-urlencode "rev=$token" --data-urlencode enabled=1 "$origin$base/overview/pause")
[ "$code" = 403 ] || fail "cross-site POST returned HTTP $code, want 403"
code=$(curl -s -b "$work/admin" -o /dev/null -D "$work/headers" -w '%{http_code}' \
	--data-urlencode "rev=$token" --data-urlencode enabled=1 "$origin$base/overview/pause")
[ "$code" = 303 ] && grep -qi "^location: $base/" "$work/headers" || fail "same-site POST returned HTTP $code"
echo "refusals and writes: ok"

login "$work/viewer" "$viewer" "$viewer_password"
code=$(get "$work/viewer" /routing)
[ "$code" = 200 ] || fail "viewer page returned HTTP $code"
token=$(rev "$work/viewer" /)
code=$(curl -s -b "$work/viewer" -o /dev/null -w '%{http_code}' \
	--data-urlencode "rev=$token" --data-urlencode enabled=1 "$origin$base/overview/pause")
[ "$code" = 403 ] || fail "viewer POST returned HTTP $code, want 403"
code=$(get "$work/viewer" /diagnostics/config.yaml)
[ "$code" = 403 ] || fail "viewer configuration download returned HTTP $code, want 403"
echo "read-only role: ok"
echo "luci smoke: passed"
