<img src="docs/assets/logo.png" alt="KeenProxy logo" width="128" align="middle">&nbsp;&nbsp;<img src="docs/assets/ordo-systems-logo.png" alt="Ordo Systems" width="160" align="middle">

# KeenProxy

> Fork of [ordo-systems/keen-proxy](https://github.com/ordo-systems/keen-proxy).

LokiVPN publishes KeenProxy source on `master` and checksummed binaries in GitHub Releases. The original project is maintained by Ordo Systems. [LokiVPN releases](https://github.com/LokiVPN/keen-proxy/releases) · [Ordo Systems upstream](https://github.com/ordo-systems/keen-proxy)

Selective traffic routing for Keenetic and Netcraze routers running Entware, with an embedded [sing-box-lx](https://github.com/Leadaxe/sing-box-lx) engine and a web interface. This experimental branch pins lx.37 on the sing-box 1.14.4 base.

KeenProxy lets you choose which devices, domains, IP ranges, and countries use a tunnel, connect directly, or are blocked. The web panel shows router load and lets you install, schedule, or roll back releases on managed Entware and native OpenWrt installations. Router compatibility and protocol support depend on the firmware, kernel modules, and build tags. The project is experimental.

KeenProxy requires **at least 256 MiB of total router RAM** on Keenetic/Netcraze and OpenWrt. Leave memory headroom for firmware and other services; this is not a guarantee that every workload fits. Experimental OpenWrt builds target x86-64, 32-bit x86 with SSE2, ARM32, ARM64, little-endian MIPS, and big-endian MIPS. [Router requirements](docs/en/getting-started.md#experimental-openwrt-support)

## Documentation

- Install and configure the LokiVPN build. [English guide](docs/en/getting-started.md) · [Russian guide](docs/ru/getting-started.md)
- Sign in, set up a subscription, and use the management pages. [English user guide](docs/en/user-guide.md) · [Russian user guide](docs/ru/user-guide.md)
- Run the experimental KeeneticOS integration in local fixtures. [WebUI prototype](docs/en/development.md#keeneticos-webui-prototype)
- Use the loopback control API for configuration, status, statistics, journals, and TPROXY recovery. [English endpoint list](docs/en/development.md#control-api) · [Russian endpoint list](docs/ru/development.md#control-api)

## What works today

- Device and network policies: split routing, full tunneling, direct access, and per-device overrides identified by MAC address.
- Domain, IP/CIDR, and country groups, including country exclusions. Within routed policies, explicit domain/address rules precede country rules; global block groups are applied first.
- Domain detection from TLS SNI or HTTP Host, with a bounded IPv4 DNS-answer cache as a fallback when the connection has no readable hostname.
- WireGuard, AmneziaWG 2/3 single-peer `.conf` profiles, supported sing-box connection links, raw sing-box outbounds/endpoints, and embedded TrustTunnel.
- Connection failover with recovery hysteresis and explicit direct fallback where configured.
- Xray subscriptions with optional provider routing rules, per-subscription refresh, HTTPS node checks, failover, and balancing by site, by session, or round robin.
- A UDP/TCP DNS frontend, public resolver presets, DoH/DoT, and selectable DNS routing.
- KeeneticOS session sign-in with management and view-only roles. On OpenWrt, `luci-app-keenproxy` shows the pages in LuCI under **Services → KeenProxy** with LuCI sign-in, read/write access and themes. An SSH tunnel provides local recovery access. [Panel access](docs/en/user-guide.md#access-the-panel)
- Responsive server-rendered Overview, Routing, Devices, Connections, and Diagnostics pages in English and Russian, with light and dark themes.
- First-run subscription setup, per-page Save, bulk device switches, connection import and replacement. Advanced settings and private backups use the YAML file.
- Connection statistics and separate HTTP, verified HTTPS, and bounded transfer diagnostics. Download a [diagnostic ZIP](docs/en/troubleshooting.md#download-the-diagnostic-zip) from the panel. The loopback control API serves routing, audit, and system journals.
- Release notifications, manual installation and rollback, and optional scheduled updates from the web panel. [Update guide](docs/en/getting-started.md#update-from-the-panel)

## How routing works

The compiler combines configuration and discovered LAN addresses into sing-box rule sets and a firewall plan. The daemon starts the required services before enabling interception and removes interception first during shutdown.

TCP uses REDIRECT. The `tproxy` mode also enables UDP TPROXY. Client-specific policies take precedence over network policies. Within a routed policy, a country exclusion is applied after explicit domain and address rules. Global blocking rules, including country blocks, are evaluated before those policies.

Readable hostnames remain the primary routing signal. DNS-derived IP rules are used only when no hostname is available. This fallback depends on observed/resolved answers and TTLs; it cannot reliably recover hidden names from ECH or a device's independent encrypted DNS cache.

## Build and try the interface

Requirements:

- Go **1.27.4**, declared by the `go` directive in `go.mod`; Makefile commands select this compiler through `GOTOOLCHAIN`.
- Docker with privileged-container support and at least 2 engine CPUs, Python 3.12+, and repository history for the mandatory build-time memory gates and the network-namespace integration suite.
- For a router: Entware or native OpenWrt/procd, supported Linux kernel facilities, and compatible iptables tools.

Clone the LokiVPN source.

```sh
git clone --branch master https://github.com/LokiVPN/keen-proxy.git
cd keen-proxy
```

Download the pinned Go modules; no Git submodules are required:

```sh
go mod download
```

The root `go.mod` preserves upstream import paths and pins sing-box-lx `v1.14.4-lx.37` plus its matching WireGuard/AWG, sing-tun, gVisor and uTLS forks through five versioned `replace` directives. Update these pins as a reviewed release snapshot, not with `@latest`.

```sh
make build               # Host binary
make build-router        # Linux x86-64, x86/SSE2, ARMv5, ARM64, and both MIPS byte orders
make build-router-lite   # Smaller protocol set for constrained routers
```

The full build enables QUIC, uTLS, WireGuard/AmneziaWG, gVisor, XHTTP and native TrustTunnel. The lite registry retains XHTTP and TrustTunnel over TCP/TLS but excludes QUIC/HTTP/3 and several other protocols; see `internal/engine/registry_lite.go`. See the [connection guide](docs/en/user-guide.md#sing-box-lx-compatibility) for supported link parameters and migration limits.

These three public local build targets run both the [memory regression gate](docs/en/development.md#memory-regression-gate) and the continuous AWG stress gate before producing binaries. Run `make memory-regression` or `make memory-stress` to inspect one report, or `make memory-regression-unit` for the contract tests. Docker absence, invalid evidence, a regression, or a stress failure blocks binary production; neither gate is silently skipped.

CI exposes independent **Memory regression**, **AWG stress (320 MiB)**, **AWG stress ARM64 (320 MiB)**, and **Router builds** checks. The router job uses compilation-only `build-router-ci` and `build-router-lite-ci`; it does not certify memory. Tagged release assets run both gates in separate steps before acknowledging those same-job successes with `make -o memory-stress -o memory-regression` and the public router targets. Neither the CI-only targets nor `-o` are local shortcuts around failed checks.

## Configuration and router installation

The bilingual documentation source is in [docs/en/](docs/en/index.md) and [docs/ru/](docs/ru/index.md), including the user guide. See the [documentation build instructions](docs/en/development.md).

Start with [examples/config.yaml](examples/config.yaml) and [examples/connections.yaml](examples/connections.yaml). Example keys, addresses, and credentials are placeholders and must be replaced. Keep real configuration files and support exports out of Git.

The managed installation paths are:

| Item | Entware | Native OpenWrt |
| --- | --- | --- |
| Binary | `/opt/bin/keenproxy` | `/usr/bin/keenproxy` |
| Configuration | `/opt/etc/keenproxy/config.yaml` | `/etc/keenproxy/config.yaml` |
| Rule sets and derived state | `/opt/var/lib/keenproxy/` | `/var/lib/keenproxy/` |
| Service | `/opt/etc/init.d/S99keenproxy` | `/etc/init.d/keenproxy` (procd) |
| Release record and updater settings | `/opt/share/keenproxy/` and `/opt/var/lib/keenproxy/updates/` | `/usr/share/keenproxy/` |

OpenWrt `/var` is normally volatile; configuration and update preferences use persistent paths. The native starter configuration selects `br-lan`; change it if your LAN bridge has another name. Existing configuration is never rewritten to select a different bridge.

Use these commands from the Entware root shell once a LokiVPN release is available. Install `curl` and a CA bundle if needed. [Releases](https://github.com/LokiVPN/keen-proxy/releases) · [Router preparation guide](docs/en/getting-started.md#prepare-the-router)

```sh
opkg update && opkg install curl ca-bundle ca-certificates
curl -fsSL https://raw.githubusercontent.com/LokiVPN/keen-proxy/master/tools/bootstrap.sh | /opt/bin/sh
```

The bootstrap reads `BUILD_INFO.txt` from the latest published LokiVPN release, selects the matching full or lite LokiVPN asset for the router architecture, and verifies the release files against `SHA256SUMS`. On Entware it installs missing `iptables` tools and registers and starts `/opt/etc/init.d/S99keenproxy`. TrustTunnel runs inside the embedded engine; no separate client is downloaded or supervised. KeenProxy intercepts DNS only for devices that a network or device policy includes, so the starter configuration, which has none, intercepts nothing. Stop any competing interceptor before you include devices.

After successful installation or command-line update, the bootstrap prints the panel URL when available. Run `keenproxy --url` to display it again; it does not start the service. Use `--config /path/to/config.yaml` for a non-default configuration. See [panel access](docs/en/user-guide.md#access-the-panel).

Run the same command again to update. Existing configuration is preserved. Select a specific published release with `--version` or choose the smaller build with `--lite`:

```sh
curl -fsSL https://raw.githubusercontent.com/LokiVPN/keen-proxy/master/tools/bootstrap.sh | /opt/bin/sh -s -- --version vX.Y.Z --lite
```

Replace `vX.Y.Z` with a real release tag. The release must contain the binary, `install.sh`, `S99keenproxy`, and `SHA256SUMS`. If assets are still publishing, retry when they are available. Check or stop the service with `/opt/etc/init.d/S99keenproxy status` or `/opt/etc/init.d/S99keenproxy stop`.

For **native OpenWrt without Entware**, prepare the system dependencies and run the bootstrap with `/bin/sh`; see the [native installation guide](docs/en/getting-started.md#native-openwrt-installation). Releases also publish ipk and apk packages: [install from packages](docs/en/getting-started.md#openwrt-packages). The bootstrap installs `/usr/bin/keenproxy`, enables `/etc/init.d/keenproxy` under procd, and supports panel updates on all six release architectures. Native releases must also contain the checksummed `keenproxy.openwrt` service asset. A release predating that asset cannot be installed or selected as a native rollback target.

```sh
wget -qO- https://raw.githubusercontent.com/LokiVPN/keen-proxy/master/tools/bootstrap.sh | KEENPROXY_PLATFORM=openwrt /bin/sh
```

Use `keenproxy --url -config /etc/keenproxy/config.yaml` for native configuration; the standalone CLI's default configuration path remains the Entware path. Service commands are `/etc/init.d/keenproxy status`, `start`, `stop`, and `restart`. To uninstall, rerun the native command with `/bin/sh -s -- --uninstall`; settings and updater preferences are retained. Existing managed Entware installations on OpenWrt are not automatically migrated.

To remove an installation managed by the bootstrap:

```sh
curl -fsSL https://raw.githubusercontent.com/LokiVPN/keen-proxy/master/tools/bootstrap.sh | /opt/bin/sh -s -- --uninstall
```

This stops KeenProxy and removes its binary and Entware init script. It keeps the configuration, logs, rule sets, and any previously installed external clients. Reinstall with the regular install command to reuse the saved settings.

For offline or manual setup, `tools/install.sh` copies a supplied executable. It preserves configuration and leaves service setup to the operator. After copying the binary and installer to the router, run:

```sh
/opt/bin/sh /opt/tmp/install.sh \
  --binary /opt/tmp/keenproxy-linux-arm64
```

Review the installer before using it. Existing external TrustTunnel executables are left untouched, but KeenProxy no longer uses them. `--without-trusttunnel` remains accepted at the installer boundary for existing updater binaries; new commands do not need it. The obsolete `--trusttunnel-only` mode has been removed.

Enabling interception changes live LAN traffic. Back up the router configuration, retain SSH access and a tested recovery path, and avoid running competing DNS/interception tools simultaneously. The DNS frontend intercepts port 53 only for devices that take part in a network or device policy; devices that are off, and every device while KeenProxy is paused, keep their usual DNS path. Inspect a candidate configuration before starting:

```sh
./bin/keenproxy -dry-run -config /path/to/config.yaml
```

The dry-run output contains generated connection settings and may include secrets. Do not post it publicly without review.

## Validation

```sh
CGO_ENABLED=0 make test
CGO_ENABLED=0 make vet
```

Run `make integration` separately for real DNS/firewall/tunnel tests in disposable Docker network namespaces. It uses a privileged container to create those namespaces; it does not target your router. Auxiliary Go tools under `tools/bench` and `tools/nlprobe` are separate modules.

## Known limits

- IPv6 is intercepted on native OpenWrt (on Keenetic only with `intercept.ipv6: on`) and only where the router has `ip6tables` and the IPv6 matches and targets the rules need; otherwise IPv6 devices bypass KeenProxy and Diagnostics says why. [IPv6](docs/en/network-flow.md#ipv6)
- A successful periodic HTTP probe proves only that request. It does not certify HTTPS downloads, all destinations, or the actual DNS route.
- DNS protection depends on the chosen route and failure policy; configuration alone does not prove the absence of DNS leaks.
- Country data is approximate, and DNS-based routing may be ambiguous on shared/CDN addresses.
- Rule-set file updates are reloaded asynchronously. A written file does not prove immediate packet-level application.
- WireGuard file import accepts the supported single-peer subset. Unsupported options, commands, and multiple peers are rejected.
- AWG import accepts standalone Amnezia `vpn://` client exports, not subscription/service activation keys or server provisioning profiles. Profile DNS does not change KeenProxy DNS; application UDP needs TPROXY, and participant UDP/443 remains rejected.
- Firewall recovery uses a polling watchdog; complete firmware hook integration and hardware fast-path acceleration are not claimed.
- Full-tunnel behavior, kernel features, memory use, and external client compatibility need validation on each router model.

## Contribute

Contributions to router compatibility, tests, documentation, localization, diagnostics, and accessibility are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md), [AGENTS.md](AGENTS.md), and [SECURITY.md](SECURITY.md) before sharing code or diagnostic material. English is the working language for developer documentation and code comments; the interface supports English and Russian.

Maintainers should also read [RELEASING.md](RELEASING.md) before publishing a repository or binary.

Internal work reports and local agent memories are intentionally excluded from the public tree. Public documentation describes supported behavior rather than a private router deployment.

## License and acknowledgements

KeenProxy's original source code is licensed under the **GNU General Public License, version 3 only** (`GPL-3.0-only`). See [LICENSE](LICENSE) for the complete terms. You may use, study, modify, and redistribute it under those terms; distributions must preserve applicable notices and satisfy the license's corresponding-source requirements. The software comes without warranty.

Third-party software and data retain their own licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). In particular, sing-box is GPL-3.0-or-later, and the default DB-IP Lite country database requires attribution: [IP Geolocation by DB-IP](https://db-ip.com/). Other built-in country databases are listed with their terms in the notices.
