# Release history

Use GitHub Releases for the LokiVPN builds. The history below includes LokiVPN releases and earlier Ordo Systems upstream versions. [LokiVPN releases](https://github.com/LokiVPN/keen-proxy/releases)

User-facing changes, compatibility notes, and upgrade guidance by version. This history starts with the transition from **0.8.0 to 0.9.0**; older release notes remain available in [GitHub Releases](https://github.com/ordo-systems/keen-proxy/releases).

| Version | Status | Notes |
| --- | --- | --- |
| [0.18.0](0.18.0.md) | LokiVPN release | Bounded tunnel setup and background probes; IPv4/IPv6 recovery; native OpenWrt protected DNS replacement and planned maintenance for v0.17.0. |
| [0.17.0](0.17.0.md) | LokiVPN release | Optional group routes confined to one subscription node; SSH instructions for incomplete LuCI installations; Go and dependency security updates; preset catalog v0.7.0 with Roblox and official Telegram IP ranges. |
| [0.16.1](0.16.1.md) | LokiVPN release | Diagnostics: the failed Apply step in the panel and the diagnostic ZIP, storage damage checks (unreadable journal records, installed-file SHA256), system resolver counters, subscription events in the ZIP; journal persistence recovery. |
| [0.16.0](0.16.0.md) | LokiVPN release | Upstream fixes: security dependency updates, domain routing with ECH, WireGuard/AmneziaWG imports, presets v0.5.1 and `.ru` suffixes, IPv4 port forwards and hairpin NAT, firewall and installer recovery, sing-box-lx lx.37, release SBOM and provenance; configuration schema 6. |
| [0.15.2](0.15.2.md) | LokiVPN release | IPv6 is blocked for devices and networks that use the VPN while it is not intercepted, as on Keenetic by default; configuration schema 5. |
| [0.15.1](0.15.1.md) | LokiVPN release | IPv6 interception on KeeneticOS through TPROXY without IPv6 NAT, a Diagnostics button for the firmware TPROXY module, and IPv6 reason codes; IPv6 stays off by default on Keenetic. |
| [0.15.0](0.15.0.md) | LokiVPN release | Probe-Report states that the router sent it directly, so the provider can attribute results to the client network. |
| [0.14.0](0.14.0.md) | LokiVPN release | OpenWrt 24.10/25.12 support: LuCI pages, ipk/apk packages and IPv6 interception; IPv6 stays off by default on Keenetic. |
| [0.9.2](0.9.2.md) | Planned | Firewall diagnostics, TPROXY readiness and recovery, and OpenWrt CI coverage. |
| [0.9.1](0.9.1.md) | Released on 2026-11-18 | Lower WireGuard/AWG receive memory under load, DNS options, rule-list import/export, and legacy Entware compatibility. |
| [0.9.0](0.9.0.md) | Released | AWG, embedded TrustTunnel, connection/rule activation, native OpenWrt updates, x86 builds, memory build gates, and secret scanning. |
| [0.8.0](https://github.com/ordo-systems/keen-proxy/releases/tag/v0.8.0) | Released on 2026-11-10 | Upgrade baseline. Added optional NDM callbacks for firewall recovery on compatible Keenetic/Netcraze firmware, alongside the periodic watchdog. |

!!! note "Release assets"
    Use the tagged GitHub release and its complete checksummed assets when installing or updating. A checkout of `master` is not a substitute for a release binary.

Before upgrading, read the target version's compatibility and migration section and the [installation and update guide](../getting-started.md#install-or-update-from-github). For native OpenWrt, follow its [separate installation instructions](../getting-started.md#native-openwrt-installation).
