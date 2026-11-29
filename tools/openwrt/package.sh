#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Build OpenWrt ipk and apk v3 packages for a release from dist/ into dist/.
# apk v3 needs apk-tools 3 mkpkg, which OpenWrt itself does not ship, so the
# builder runs in a pinned Alpine image. Usage: tools/openwrt/package.sh vX.Y.Z [--arch arm64]
set -eu
tag=${1:?usage: tools/openwrt/package.sh vX.Y.Z [build-packages.py options]}
shift
image=alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
set -- --version "$tag" --dist dist --out dist --apk "$@"
if [ -d tools/luci-app-keenproxy ]; then set -- "$@" --luci tools/luci-app-keenproxy; fi
# Installing python3 needs root in the container; hand the packages back to the caller.
docker run --rm -e OWNER="$(id -u):$(id -g)" -v "$PWD:/src" -w /src "$image" sh -c '
    apk add -q --no-cache python3 >/dev/null
    python3 -B tools/openwrt/build-packages.py "$@"
    chown "$OWNER" dist/*.ipk dist/*.apk' packages "$@"
