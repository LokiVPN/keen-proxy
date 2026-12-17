# Changelog

## Unreleased

## 0.18.0

This release bounds pending tunnel setup and background probes, reduces retained routing resources, and strengthens IPv4/IPv6 recovery. Native OpenWrt upgrades from v0.17.0 require planned maintenance because that release lacks protected DNS handoff. This pre-1.0 compatibility change requires a minor bump; configuration schema 6 and preset catalog v0.7.0 remain unchanged. [0.18.0 release notes](docs/en/releases/0.18.0.md)

- Run at most four manual health probes at once and reuse the DNS refresh index. Slow probe rounds can delay failover.
- Skip unreachable client routing classes, cancel obsolete subscription probes, and bound pending VLESS/Hysteria2 setup across TCP/UDP and engine generations. Congested attempts can fail; stalled setup can retain a slot.
- Restore policy routes after failed startup and reconcile stale UDP interception after interrupted Apply. Verify both IP families before releasing native OpenWrt forwarding protection.
- Add protected native DNS replacement and a separate disruptive maintenance path for compatible legacy installations. Document stock bootstrap refusal on v0.17.0, transaction rollback, planned downgrade and loss of runtime protection across reboot.
- Preserve the unresolved original PR 48 AWG TCP reset as a known limitation; later passing tests do not establish its cause or a fix.
- Disclose the separate local ARM64 AWG progress-gate failure on integrated source and the limits of later diagnostics; successful CI does not erase the failed measurement or explain its cause.

## 0.17.0

This release adds an optional group route confined to one subscription node, preserves SSH instructions when OpenWrt LuCI files are incomplete, and updates dependencies for security fixes. Configuration schema 6 and existing route settings are unchanged. [0.17.0 release notes](docs/en/releases/0.17.0.md)

- Add **Only this subscription node** to a group's route choices (`no_fallback: true` with a concrete subscription node). An unavailable node fails without using the subscription reserve; a node removed from the accepted subscription list blocks matching group traffic in the group's existing priority. Failed subscription fetches keep the last accepted list. Bulk route changes preserve these pins. This applies only to recognized group traffic while interception runs. [Use only one subscription node](docs/en/routing.md#only-subscription-node)
- Print the LuCI link only when all four module files exist and are nonempty; otherwise retain the SSH tunnel command and module-install instructions. This checks files, not a live LuCI session.
- Update Go to 1.27.5, x/net to v0.64.0 and x/crypto to v0.60.0 for security fixes. Remove an unchecked allocation capacity computation flagged by CodeQL when extracting runtime outbound tags.
- Bundle preset catalog v0.7.0: add Roblox (two domains and its production IPv4 range) and 14 official IPv4/IPv6 ranges to Telegram, retaining existing entries and license notices.
- Before downgrading with node-only groups configured, save them with an older supported route, such as **Block**; older releases reject `no_fallback` and cannot enforce the node-only restriction. [Upgrade and rollback](docs/en/releases/0.17.0.md#upgrade-and-rollback)

## 0.16.1

This release names the failed Apply step in the panel and the diagnostic ZIP, detects storage damage through unreadable journal records and installed-file SHA256 checks, counts system resolver timeouts, and resumes journal persistence after storage failures. Configuration schema 6 is unchanged. [0.16.1 release notes](docs/en/releases/0.16.1.md)

- Name the failed Apply step. Audit records of failed Apply carry `apply_phase` (`memory_limit`, `compile`, `rule_sets`, `core`, `dns`, `route`, `firewall` or `subscriptions`), the diagnostic ZIP keeps it, and pages that report **Could not save…** add the step, such as **Failed step: writing rule sets to storage.** [Diagnostic ZIP](docs/en/troubleshooting.md#download-the-diagnostic-zip)
- Keep subscription events in the diagnostic ZIP, such as **Subscription refresh failed** and **Subscription nodes unavailable**, with their failure class and without free-form text, instead of reducing them to **Other audit event**.
- Detect storage damage. KeenProxy counts unreadable journal records at load and export (`corrupt_records` in `status.json`); the installer records the SHA256 of `bin/keenproxy` and `S99keenproxy`, verifies the installed files and restores the previous release on a mismatch; KeenProxy rechecks them (`install_integrity`), and `S99keenproxy status` warns about changed files. **Diagnostics → Storage** shows both checks. [Storage damage](docs/en/troubleshooting.md#storage-damage)
- Count DNS queries sent to the router's system resolver and their timeouts and failures (`system_resolver` in `status.json`), so the ZIP shows whether DNS timeouts come from the router's resolver.
- Resume journal persistence after storage failures instead of losing entries until restart. Ported from upstream [#193](https://github.com/ordo-systems/keen-proxy/pull/193). [Journal entries disappear after a restart](docs/en/troubleshooting.md#journal-entries-disappear-after-a-restart)

## 0.16.0

This release ports fixes and features from upstream ordo-systems/keen-proxy: dependencies with security fixes, domain routing for browsers that use ECH, WireGuard and AmneziaWG imports, preset catalog v0.5.1 with top-level suffixes such as `.ru`, IPv4 port forwards and hairpin NAT, firewall and installer recovery fixes, sing-box-lx lx.37, and release SBOM and build provenance. It writes configuration schema 6; the bootstrap with `--version v0.15.2` restores `config.v5.yaml`. [0.16.0 release notes](docs/en/releases/0.16.0.md)

- Preserve the router's IPv4 port forwards and hairpin NAT: UDP replies from LAN servers behind a port forward bypass TPROXY, UDP/443 on forwarded connections bypasses the QUIC rejection, and application interception bypasses the router's own IPv4 addresses, such as a public WAN address, which the watchdog and the NDM hook keep current. The exemptions use the IPv4 `conntrack` match; without it KeenProxy loads the rules without them, interception keeps working, and **Diagnostics → Port forwards** shows **Not exempted** with a reason code such as `no_conntrack_match`. IPv6 is unchanged. Ported from upstream [#164](https://github.com/ordo-systems/keen-proxy/pull/164). [Where interception happens](docs/en/network-flow.md#where-interception-happens)
- Reload the rules for an address family once after a short pause when firmware removes a jump target chain between `iptables-restore` and the jump insertion, in Apply, guarded Apply, the rollback guard and watchdog repair, instead of leaving interception down until the next watchdog tick. The support ZIP records the failed insertion as `firewall.insert` with the `missing_target` reason. Ported from upstream [#121](https://github.com/ordo-systems/keen-proxy/pull/121). [Watchdog](docs/en/troubleshooting.md#why-does-the-watchdog-restore-interception-rules)
- Upgrade the embedded sing-box-lx to v1.14.4-lx.37 with its matching sing-tun and Leadaxe WireGuard/AWG forks, and limit WireGuard/AWG socket reads to 32 datagrams per batch, so each receive loop reserves 2 MiB instead of 8 MiB across repeated Apply. Ported from upstream [#67](https://github.com/ordo-systems/keen-proxy/pull/67).
- Installer and service fixes ported from upstream [#124](https://github.com/ordo-systems/keen-proxy/pull/124), [#95](https://github.com/ordo-systems/keen-proxy/pull/95), [#151](https://github.com/ordo-systems/keen-proxy/pull/151) and [#93](https://github.com/ordo-systems/keen-proxy/pull/93): retry the IPv4 NAT check when the `xtables` lock is busy instead of failing the update; detect the effective UID through BusyBox `id` when standalone `id` fails; release the IPv6 forwarding guard after interception starts even when the IPv4 guard cannot be removed, and report which family failed and why; wait up to 90 seconds for Entware and OpenWrt startup readiness (was 20), with separate Entware messages for an early exit, a startup timeout and a stop timeout, and journal startup phase durations, including the compile, rule-set, sing-box, DNS, TPROXY route and firewall steps of the first activation. [Entware startup](docs/en/troubleshooting.md#entware-startup)
- Bundle preset catalog v0.5.1: it adds the **Meta** preset and exact IPv4 addresses of Discord voice servers to the **Discord** preset. Version PRs and draft releases now check that the bundled catalog is the latest stable one. [Preset catalog](docs/en/development.md#preset-catalog)
- Accept top-level suffixes such as `ru`, `.ru` and `*.ru` in group entries; they match the whole zone at a label boundary. [Groups](docs/en/routing.md#groups)
- Write configuration schema 6, because 0.15.2 reads schema 5 but rejects top-level suffixes. The first save keeps the schema 5 file as `config.v5.yaml`, and installing 0.15.2 with the bootstrap restores it. [Configuration schemas](docs/en/development.md#config-schema)
- Import common WireGuard `.conf` exports: a bare interface address becomes a host prefix (`/32` or `/128`) in imports and manual entry, and a client `ListenPort` is validated and ignored. AmneziaWG `RandomTrailers` and `DisableCookies` accept `on`/`off`. Ported from upstream [#72](https://github.com/ordo-systems/keen-proxy/pull/72) and [#57](https://github.com/ordo-systems/keen-proxy/pull/57).
- Update dependencies with security fixes: Go 1.27.4 (GO-2026-6859, `net/http`), `andybalholm/brotli` v1.3.0 (GO-2026-6888), `klauspost/compress` v1.20.5 (GO-2026-6865), `golang.org/x/crypto` v0.59.0, `go-chi/chi/v5` v5.5.0 and the patched `insomniacslk/dhcp` revision used by the sing-box DHCP DNS transport. Ported from upstream [#105](https://github.com/ordo-systems/keen-proxy/pull/105) and [#140](https://github.com/ordo-systems/keen-proxy/pull/140).
- Make the memory comparison less noisy without loosening it: compare the Hodges–Lehmann shift instead of a difference of medians, and when the first seven pairs come within 4 MiB of the allowance, add pairs 8 to 14 once and decide on all fourteen. Resampling 658 runs of the reference binary lowers false failures on the current code from about 2.1% to 0.05%, and detection of a +14 MiB regression rises from 80% to 88%. Thresholds, reference and workload are unchanged; the first-stage report is kept. [Memory regression gate](docs/en/development.md#memory-regression-gate)
- Keep domain routing for browsers that use ECH: for names in enabled groups (including presets) and in subscription domain routing rules, the DNS listener removes `ech` from HTTPS records, so the client sends an ordinary TLS SNI that the rule can match. Names outside the rules, signed replies and DNSSEC queries keep ECH. A CNAME chain that crosses the rule boundary, such as an alias of a shared ECH CDN, is answered with records owned by the queried name. With AAAA suppressed, HTTPS records also lose `ipv6hint`. Ported from upstream ordo-systems/keen-proxy #138, #148 and #150. [ECH and domain rules](docs/en/network-flow.md#how-the-routing-engine-chooses-the-exit)
- New releases publish an SPDX SBOM (`keenproxy.spdx.json`) and Sigstore build provenance for every file in `SHA256SUMS`. CI adds govulncheck, CodeQL and race-detector workflows and moves pinned Node 20 actions to Node 24 releases. [Verify release provenance](docs/en/getting-started.md#verify-release-provenance), [security scanning](docs/en/development.md#security-scanning)

## 0.15.2

This release blocks IPv6 for devices and networks that use the VPN while IPv6 is not intercepted, as on Keenetic by default, so their IPv6 no longer bypasses the VPN; `intercept.ipv6_block: off` turns the block off. It writes configuration schema 5. [0.15.2 release notes](docs/en/releases/0.15.2.md)

- **Block IPv6 for VPN devices when IPv6 is not intercepted (behavior change, on by default).** On Keenetic IPv6 interception is off by default or unavailable, so IPv6 from devices that use the VPN bypassed it, including IPv6 DNS that returned AAAA records. Now KeenProxy refuses their IPv6 connections beyond the LAN and their IPv6 DNS (ports 53 and 853 to the router and the internet) in the `ip6tables` `filter` table, so they switch to IPv4 at once, which it intercepts. Devices are matched by MAC address, VPN networks by the LAN interface; IPv6 inside the LAN, neighbor discovery, router advertisements, DHCPv6 and devices outside the VPN are not affected. IPv6 DNS to resolvers inside the LAN is refused too. Where IPv6 is intercepted, as on OpenWrt by default, nothing changes; OpenWrt with `intercept.ipv6: off` or with IPv6 interception unavailable gets the block too. **Diagnostics → IPv6** shows **Blocked for VPN devices** or a reason code such as `no_mac_match` when the rules cannot be installed. The watchdog and NDM hook restore the rules, keep their jumps first in `INPUT` and `FORWARD`, and retry a failed installation with backoff; the audit journal records every change. `intercept.ipv6_block: off` turns the block off. The block has not been tested on Keenetic hardware. [IPv6 block](docs/en/network-flow.md#ipv6-block)
- Write configuration schema 5 for `intercept.ipv6_block`. The first save keeps the schema 4 file as `config.v4.yaml`, and installing 0.15.x with the bootstrap restores it.

## 0.15.1

This release intercepts IPv6 on KeeneticOS through TPROXY, where `ip6tables` has no `nat` table, and explains the IPv6 interception state. IPv6 interception stays off by default on Keenetic; `intercept.ipv6: on` turns it on. It keeps configuration schema 4. [0.15.1 release notes](docs/en/releases/0.15.1.md)

- **Intercept IPv6 on KeeneticOS.** KeeneticOS has no `ip6tables` `nat` table, so IPv6 interception reported "the firmware lacks IPv6 NAT or TPROXY support" and IPv6 traffic and DNS bypassed KeenProxy. When the `nat` rules cannot load but `mangle` TPROXY can, KeenProxy now intercepts IPv6 TCP and DNS (UDP and TCP, including queries to the router) with TPROXY alone, in both modes, and IPv6 UDP in `tproxy` mode. Routers with the `nat` table, such as OpenWrt, keep REDIRECT.
- KeeneticOS: NDM `ip6tables` filter and mangle rebuilds now trigger the immediate repair that `iptables` rebuilds already did, and the watchdog restores a removed IPv6 TPROXY policy route. In `redirect` mode the IPv6 TPROXY path leaves IPv4 policy routing untouched.
- KeeneticOS: **Diagnostics → IPv6** can load the firmware TPROXY module (`xt_TPROXY`) without a restart and keep loading it at every start; another button stops that.
- Explain IPv6 interception: **Diagnostics**, `status.json` and the diagnostic ZIP show `intercept.ipv6` and the value in effect, the state (including **Partly** when installed IPv6 jumps disappear), the path (`nat` or `tproxy`) and a fixed reason code such as `no_nat_table` or `no_tproxy_target`; the audit journal records every change. `config.json` in the ZIP now includes `intercept.ipv6`.

## 0.15.0

This release lets the provider attribute Probe-Report availability results to the network of the client's internet connection. It keeps configuration schema 4. [0.15.0 release notes](docs/en/releases/0.15.0.md)

- Mark Probe-Report bodies with `vpn: false` and `direct_checked: true`, so PasarGuard can attribute the country, region and network of the client's internet connection. The router sends reports itself through its own internet route, outside interception and KeenProxy's VPN connections; a network test now checks that router traffic bypasses interception.

## 0.14.0

This release adds supported OpenWrt 24.10 and 25.12 installations: LuCI pages, ipk/apk packages and IPv6 interception. It writes configuration schema 4. The first save after the upgrade keeps the schema 3 file as `config.v3.yaml`; installing an older release with the bootstrap restores it. On Keenetic, IPv6 interception stays off by default; set `intercept.ipv6: on` to try it. [0.14.0 release notes](docs/en/releases/0.14.0.md)

- Show KeenProxy inside LuCI on OpenWrt (`luci-app-keenproxy`): **Services → KeenProxy** opens every page, including routing groups, the preset catalog, **Check an address** and **Configuration**, in the LuCI menu, language and theme, with light and dark modes and phone widths. LuCI sign-in and its `luci-app-keenproxy` read/write access decide who views and who manages; the SSH tunnel keeps working.
- OpenWrt: releases publish ipk (24.10, opkg) and apk v3 (25.12) packages for `amd64`, `arm64`, `armv5` and `mipsle`, full and lite, and `luci-app-keenproxy`. They pull the firewall dependencies, refuse another CPU and keep settings on removal; updates still use the bootstrap or the panel.
- **Intercept IPv6 on OpenWrt.** DNS (including queries to the router's link-local address), TCP and, in `tproxy` mode, UDP from IPv6 devices now go through KeenProxy like IPv4: networks use the IPv6 prefixes of their router interface, devices use their IPv6 neighbor addresses, and traffic to the router and to LAN prefixes stays local. Before, IPv6 traffic and IPv6 DNS bypassed KeenProxy. On Keenetic, IPv6 interception stays off by default until it is tested on hardware; `intercept.ipv6: on` turns it on and `off` keeps IPv4 only. When `ip6tables` or an IPv6 match or target is missing, KeenProxy keeps IPv4 interception and shows the reason under **Diagnostics → IPv6**.
- Write configuration schema 4 for `intercept.ipv6`. The first save keeps the schema 3 file as `config.v3.yaml`, and installing an older release with the bootstrap restores it.
- Answer LAN names (`nas`, `nas.lan`, `home.arpa`, the OpenWrt dnsmasq domain) and reverse lookups of private addresses only through the router's system resolver, on every DNS route, directly rather than through a DNS connection. They used to go to public resolvers and fail with NXDOMAIN for intercepted devices.
- OpenWrt: **Diagnostics** and the bootstrap name enabled proxy, routing and DNS services (podkop, passwall, homeproxy, openclash, nikki/mihomo, sing-box, xray, v2raya, mwan3, pbr, AdGuard Home, https-dns-proxy), which can claim the same traffic.
- OpenWrt: name devices from dnsmasq leases and LuCI host hints.
- OpenWrt: the native service sets the Go memory limit to half of physical RAM, between 128 and 768 MiB, instead of 768 MiB on every router. `system.memory_limit_mib` still overrides it.
- OpenWrt: the bootstrap downloads with the stock `uclient-fetch`, which verifies certificates, when `curl` is missing, keeps the rollback copy as a hard link so an update needs space only for the new binary, and reports a full overlay instead of a bare download error.
- OpenWrt: the bootstrap prints the SSH tunnel command (or the LuCI page once installed) instead of a LAN URL that answers 403, and no longer prints `//etc/...` paths.
- OpenWrt: procd restarts a crashed daemon, and stopping the service after a crash removes the interception rules it left behind (`keenproxy -cleanup`).
- OpenWrt: active flow offloading now produces a warning instead of refusing the update.
- Check for provider opt-in to Probe-Report shortly after startup and, when the provider asks for reports, download each saved subscription and send an availability report about every hour on Keenetic and OpenWrt. Each cycle uses a fresh grant and starts a check of every node, including nodes no routing policy uses; a cycle without finished node checks is recorded as skipped in the audit journal.

## 0.13.1

- Never pick a link-local address (169.254.x, fe80::) for a device. When the router sees several addresses for one device, KeenProxy prefers the one inside a policy network. A Windows computer with an APIPA address beside its DHCP lease no longer appears outside the home network, and its VPN switch works again.

## 0.13.0

This release writes configuration schema 3. The first save after the upgrade keeps the previous file as `config.v2.yaml`; installing an older release with the bootstrap restores the newest kept copy that release reads.

- Rebuild routing around groups. Routing lists every group with a switch, a route (main VPN, direct, block or its own connection), its origin and size, and which group decides sites shared with another group or a subscription group. Groups that keep a specific connection can move to the main VPN in one step.
- Restore the bundled preset catalog (KeenProxy Presets v0.2.1, 62 presets) with source attribution. Add groups from the catalog by category, name or site; a preset group references the catalog, follows its updates with releases and keeps your additions and exclusions. Make an own copy of a preset or delete a group from its card.
- Choose a route for each subscription group (`provider_rules.overrides`); the choice survives refreshes and comes before the provider's defaults.
- Add **Check an address**: the route the current settings take for a site or IP address from a device or the home network, with every matching step.
- Add **Diagnostics → Configuration** to download the YAML, check a file with errors and line numbers, and apply it. If `config.yaml` does not load at startup, KeenProxy starts with the last working configuration and warns instead of stopping.
- Write configuration schema 3: group `id`, `preset`, the `vpn` target and `provider_rules.overrides`. Schema 1 and 2 files load; groups that hold a whole preset become preset references without losing entries. The first save keeps the old file as `config.v<schema>.yaml`, and the installer restores the copy an older release reads on rollback.
- Download provider category files through the subscription tunnel when the direct download fails, and record the cause of each failed attempt (`dns`, `timeout`, `tls`, `http <code>`, ...) in the audit journal without the URL.
- Warn on Overview and Routing when provider categories lack their data, with the number of affected groups, where their traffic goes meanwhile, the next retry and a **Retry now** button. A pending rules note on Routing refreshes until the rules are evaluated.
- Identify subscription, provider rule and probe report requests as `KeenProxy/<version>` instead of `KeenProxy/1`, so PasarGuard can tell client versions apart.
- New setups and resets send remaining traffic as the subscription says (`default: profile`) instead of directly, so missing categories no longer push tunnel traffic past the VPN. Setup states the resulting route in one sentence. Saved choices are unchanged.

## 0.12.0

- Send PasarGuard availability reports when a subscription response carries `Probe-Report: 1` and `Probe-Report-Url`. After a refresh, KeenProxy waits up to 10 minutes for node checks and posts only route IDs, verdicts and delays, without links, credentials, HWID or device details.
- Allow the report address on a separate HTTPS host, because CDNs in front of subscriptions often reject POST requests. Reports never use a proxy, follow no redirects and refuse loopback, private, link-local, CGNAT, multicast and unspecified IP addresses, including names that resolve to them. One attempt is made at most once per 10 minutes per subscription, and the audit journal records the result.

## 0.11.0

This release replaces the Vue panel. A 0.10.x configuration that no longer loads is reset at startup, keeping the LAN settings and the first valid subscription. The first save keeps the original as `config.v1.yaml`. Re-create other connections and rules afterwards. Presets, resource exchange, ad filter lists and YAML import/export are removed.

- Replace the Vue panel with server-rendered pages that look native in the KeeneticOS web UI: Overview, Routing, Devices, Connections, Diagnostics and first-run setup, in English and Russian, without inline scripts or styles.
- Sign in with KeeneticOS accounts. The `manage` role edits settings, and the `view` role is read-only. Stale or cross-origin submissions are refused.
- Read routing rules from the subscription's routing profile, including geosite and geoip categories. Each category is one switch that stays off across updates. The rules come from one selected subscription.
- Choose where the remaining traffic goes: directly (the default for new setups), through the VPN, or as the subscription says.
- Add, replace and remove several subscriptions. Interface texts carry no provider name.
- Show device names from the KeeneticOS host list.
- Use the full page width up to 1440 px and show units on the traffic chart axis.
- Keep a failed firewall rollback behind the drop guard until interception is restored, and mask both parts of a combined user and password.
- Add network tests for subscription reserve switching and failed provider rule downloads, and a candidate-only provider-rules memory phase.

## 0.10.1

- Select the latest published release in the bootstrap and keep explicit version selection.
- Require native ARM64 AWG stress alongside the AMD64 check before release packaging.

## 0.10.0

- Add native Xray subscriptions with provider metadata, refresh, and HTTPS node checks.
- Add subscription failover and balancing by site, by session, and round robin.
- Add local fixtures for the experimental KeeneticOS WebUI route and Orca visual checks.
- Build LokiVPN releases from verified tags in GitHub Actions and use the LokiVPN release channel for installation and updates.
- Record sanitized iptables-restore failure locations in diagnostic archives, distinguishing a rejected Apply from a failed rollback.
- Check TPROXY readiness before startup and Apply, explain unavailable mode in Network settings, and keep the panel available for recovery without switching modes automatically.
- Allow LAN DNS forwarders to bypass UDP/TCP port 53 interception by source IPv4 address without changing interception for other clients or ports.
- Avoid restarting the DNS listener when applying changes that only switch between omitted and empty group lists or group entries.
- Import and export group and local preset resources in TXT, CSV, KeenProxy JSON, sing-box source JSON, and SRS, with preview and shared draft/Apply.
- Raise the memory comparison's absolute allowance from 8 to 12 MiB after retained identical-binary ARM64 and AMD64 false alarms. Keep the 10% relative allowance and AWG stress limits; this reduces detection sensitivity, not application memory use.
- Add full and lite Linux release binaries for x86-64 (AMD64 v1) and 32-bit x86 with SSE2, preserving the pinned compiler and embedded protocol features.
- Support native OpenWrt installation and managed updates through procd on all six release architectures; retain Entware installation and expand its architecture selection. Preserve configuration, checksums, staged validation, and failed-start rollback. Native updates require the new checksummed `keenproxy.openwrt` release asset.
- Raise the documented minimum to 256 MiB of total router RAM for OpenWrt and Keenetic/Netcraze, including lite builds; retain memory headroom warnings and distinguish this requirement from the soft Go memory recommendation.
- Experimental AmneziaWG 2/3 single-peer `.conf` import and editing through the shared draft/Apply workflow, using pinned sing-box-lx 1.14.4-lx.35 and matching dependency forks.
- Use packet-sized buffers in the WireGuard/AmneziaWG receive queue on routers to reduce memory use under load. Large UDP/GRO read slots remain separate; TX is unchanged.
- Support legacy `iptables-restore` with glibc or musl by retrying a known unsupported `-w` diagnostic without the flag while preserving unrelated firewall rules.
- Keep existing DNS ownership and participant UDP/443 rejection; no Amnezia subscription integration.
- Allow a single DNS upstream in Settings and imported YAML; the secondary resolver is optional.
- Enable XHTTP, preserve VLESS encryption and expose REALITY key-share/TLS fragmentation options when importing connection links.
- Reject XHTTP/Vision links without VLESS encryption while preserving compatible encrypted profiles.
- Replace the external TrustTunnel client with the embedded lx outbound, migrate legacy connection settings on load, and remove external-client installation and process status.
- Leave legacy `bin/trusttunnel_client` and `share/keenproxy/trusttunnel/` files under the installation prefix after upgrade/uninstall; remove them manually only after confirming no other service or rollback needs them. Native TrustTunnel selects one endpoint from multi-address links without automatic address fallback.
- API compatibility: remove the `trusttunnel` external-process field from status responses; external consumers must no longer require it.
- Keep lite builds without QUIC/HTTP/3; both registries support XHTTP and native TrustTunnel over TCP/TLS.
- Keep sing-box-lx v1.14.4-lx.35 and its four dependency forks pinned as versioned Go modules; use Go 1.27.3 consistently in local builds and CI.
- Add a System settings tab with an optional process-wide Go memory recommendation through the shared draft/Apply workflow, including CPU/throughput warnings and restart-free application. Default to 768 MiB when no startup Go limit is set; preserve explicit configuration and GOMEMLIMIT precedence.
- Import standalone Amnezia `vpn://` AWG exports locally, with bounded decompression, explicit multi-profile selection and translated errors for service/admin/unsupported exports. No service API calls or device registrations.
- Keep AWG profiles out of redacted support exports and reject excessive junk-packet bursts before starting the engine.
- Mask native AmneziaWG header-protection keys in both Base64 and normalized hexadecimal journal output, including profiles with whitespace around field names.
- Align static and local Go demo build identities with the planned release preview without changing the last published installer version.
- Print the panel URL after installation and updates; add read-only `--url` and `--key` commands for configured access details without starting the service or rotating the token.
- Bound standalone export candidates and their cumulative profile size; preserve edits during asynchronous profile validation and accept validated ordinary WireGuard DNS metadata without importing DNS policy.
- Pause connections, groups, and individual domain/IP/country/category rules without deleting their settings, through the shared draft/Apply workflow; disabled targets use configured fallbacks or block rather than silently route direct.
- Separate connection parameter and diagnostic actions, and keep activation controls available in desktop/mobile layouts and both demos.
- Require a reproducible full-daemon memory regression gate for local application builds, CI, and releases, comparing identical WireGuard workloads against the accepted main checkpoint `e6a1a1d`, application-equivalent to the accepted `37d196c` build, and recording AWG separately. This accepts the current memory footprint as a reference, not as a memory fix.
- Require a separate continuous AWG stress gate before application builds, CI, and releases. The measured daemon uses a 320 MiB Go limit; RSS or lifetime `VmHWM` at or above 384 MiB, stalled streams, or low verified load fail the gate. It never builds the comparison reference.
- Export private memory-gate evidence with host-readable ownership, measure throughput over matching counter timestamps, and replace stale reports when result directories cannot be read.
- Preserve explicit pre-AWG release-asset recovery using the tagged source's verification contract without weakening memory gates for newer source.
- Wait for historical release logs to finish flushing, propagate logger failures without replacing build failures, and document local memory-gate runtime and conflicting host measurements.
- Keep memory-gate fixtures aligned with the current full protocol tags and pinned Go compiler after upstream build changes.
- Report memory comparison, continuous AWG stress, and router compilation as independent CI checks: **Memory regression**, **AWG stress (320 MiB)**, and **Router builds**. CI compiles routers with `build-router-ci` and `build-router-lite-ci`, does not use `make -o`, and does not treat that compilation as a memory certification.
- Keep public local `build`, `build-router`, and `build-router-lite` gated by both memory checks, including under parallel make. Tagged release assets run stress and comparison as separate steps, then `make -o memory-stress -o memory-regression` with the public router targets only after those steps succeed in the same job. The accepted `e6a1a1d` reference, thresholds, sample counts, 320 MiB soft budget, 384 MiB ceiling, and pre-AWG recovery boundary are unchanged.
- Document the separate repository-rules change required to preserve **Tests and builds** and **Network integration** and to add the three new check names. The former combined check **Memory regression and builds** was not a required status, and this change does not update branch protection.

## [0.9.2](https://github.com/ordo-systems/keen-proxy/compare/v0.9.1...v0.9.2) (2026-11-19)


### Bug Fixes

* **diagnostics:** retain firewall restore failure context ([#46](https://github.com/ordo-systems/keen-proxy/issues/46)) ([06ac458](https://github.com/ordo-systems/keen-proxy/commit/06ac4586dac7581416c51203b12a27e30249a60c))

## [0.9.1](https://github.com/ordo-systems/keen-proxy/compare/v0.9.0...v0.9.1) (2026-11-18)


### Bug Fixes

* **dns:** allow a single upstream in Settings and YAML imports ([#42](https://github.com/ordo-systems/keen-proxy/issues/42)) ([e003c02](https://github.com/ordo-systems/keen-proxy/commit/e003c022ee8c6d680a689187abf6321d93641002))
* **dns:** allow LAN resolvers to bypass DNS interception ([#43](https://github.com/ordo-systems/keen-proxy/issues/43)) ([43ae56e](https://github.com/ordo-systems/keen-proxy/commit/43ae56e3338d6a26bee35fc33d4e8ec55cddcadd))
* **netfilter:** support legacy iptables-restore ([#44](https://github.com/ordo-systems/keen-proxy/issues/44)) ([b045b7c](https://github.com/ordo-systems/keen-proxy/commit/b045b7c4505546bfb80e45685ef4b58016e613f5))
* **rules:** import and export resource lists ([#45](https://github.com/ordo-systems/keen-proxy/issues/45)) ([24a100b](https://github.com/ordo-systems/keen-proxy/commit/24a100b49f93d7747d3eb86dd81177d9eeb06b04))
* **wireguard:** pin packet-sized receive buffers ([e63e7cc](https://github.com/ordo-systems/keen-proxy/commit/e63e7cccca0bd160a9d659f2b8b3821581e7d633))
* **wireguard:** reduce queued receive buffer memory ([#40](https://github.com/ordo-systems/keen-proxy/issues/40)) ([e63e7cc](https://github.com/ordo-systems/keen-proxy/commit/e63e7cccca0bd160a9d659f2b8b3821581e7d633))

## [0.9.0](https://github.com/ordo-systems/keen-proxy/compare/v0.8.0...v0.9.0) (2026-11-17)


### Features

* **activation:** disable connections without deleting profiles, credentials or routing references through shared Apply/Discard ([2d14086](https://github.com/ordo-systems/keen-proxy/commit/2d14086848310effe38b7388cb72eb06517fff5e))
* **amneziawg:** import and edit complete native single-peer AWG 2/3 profiles through the shared draft/Apply workflow ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))
* **amneziawg:** reject junk bursts exceeding 256 packets or 1 MiB of worst-case payload before engine activation ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))
* **api:** remove the obsolete trusttunnel external-process status field; external status consumers must adapt ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **build:** add full and lite Linux x86-64 and x86/SSE2 release binaries ([e6a1a1d](https://github.com/ordo-systems/keen-proxy/commit/e6a1a1df2730418cf9edc2a71df4cec3e99be255))
* **build:** require memory regression and 320 MiB AWG stress gates ([ad88975](https://github.com/ordo-systems/keen-proxy/commit/ad889758c933daac06aa085e6dba1af35e5ac8ee))
* **demo:** align static and local Go demo identities with the planned release without changing published installer metadata ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))
* **engine:** keep lite XHTTP and native TrustTunnel on TCP/TLS and reject HTTP/3-only profiles; QUIC requires the full build ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **engine:** pin sing-box-lx v1.14.4-lx.35 and matching Go-module forks for native AWG in full and lite builds ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))
* **failover:** route disabled connection references through enabled reserves or block; only use Direct when explicitly configured ([2d14086](https://github.com/ordo-systems/keen-proxy/commit/2d14086848310effe38b7388cb72eb06517fff5e))
* **import:** bound decompression and profile sizes, reject executable hooks and unsupported exports, and preserve edits during asynchronous validation ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))
* **import:** decode standalone Amnezia vpn:// exports offline without subscription activation, service calls or device registration ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))
* **import:** require explicit selection for multi-profile exports and persist only the selected client configuration ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))
* **installer:** print the panel URL after installation and updates and add read-only --url and --key access commands ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))
* **openwrt:** add native installation and managed updates across six architectures with a 256 MiB router RAM minimum ([e6a1a1d](https://github.com/ordo-systems/keen-proxy/commit/e6a1a1df2730418cf9edc2a71df4cec3e99be255))
* **presets:** preserve child activation choices across parent toggles and preset updates ([2d14086](https://github.com/ordo-systems/keen-proxy/commit/2d14086848310effe38b7388cb72eb06517fff5e))
* **routing:** preserve raw detour references and keep all-disabled geo conditions inactive, including Except mode ([2d14086](https://github.com/ordo-systems/keen-proxy/commit/2d14086848310effe38b7388cb72eb06517fff5e))
* **routing:** toggle groups and individual domain, IP, country and category conditions while retaining their configured values ([2d14086](https://github.com/ordo-systems/keen-proxy/commit/2d14086848310effe38b7388cb72eb06517fff5e))
* **security:** keep native AWG credentials out of redacted support exports and mask header-protection keys in journal output ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))
* **system:** add a process-wide soft Go memory recommendation in Settings &gt; System with a 768 MiB fallback and CPU/throughput warnings ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **system:** honor configuration and startup GOMEMLIMIT including off, apply memory-only changes without restart and restore limits on failure or shutdown ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **trusttunnel:** replace the external client with an embedded outbound and migrate legacy profiles to canonical tt:// links ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **trusttunnel:** select one exported endpoint without automatic address fallback and retain legacy client files for safe manual cleanup ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **ui:** show saved and pending activation state, active rule counts and selected fallbacks in responsive panels and demos ([2d14086](https://github.com/ordo-systems/keen-proxy/commit/2d14086848310effe38b7388cb72eb06517fff5e))
* **vless:** preserve VLESS encryption and REALITY key-share and TLS-fragmentation link parameters ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **xhttp:** support XHTTP and splithttp links with mode, extra JSON and xmux options in full and lite builds ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))


### Bug Fixes

* **build:** select Go 1.27.3 consistently from go.mod for local, CI and release builds ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **installer:** preserve historical update and rollback compatibility without downloading the obsolete TrustTunnel client ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **links:** reject conflicting or unsupported options and XHTTP/Vision without VLESS encryption while retaining encrypted profiles ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **trusttunnel:** reject unrepresentable authentication, transport and TLS-identity options instead of weakening the imported profile ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **ui:** return an empty hosts array instead of null so Connections remains usable after disabling a profile ([2d14086](https://github.com/ordo-systems/keen-proxy/commit/2d14086848310effe38b7388cb72eb06517fff5e))
* **wireguard:** accept validated DNS metadata in ordinary WireGuard imports without changing KeenProxy DNS policy ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))

## [0.8.0](https://github.com/ordo-systems/keen-proxy/compare/v0.7.0...v0.8.0) (2026-11-10)


### Features

* recover firewall rules from optional NDM hooks ([#23](https://github.com/ordo-systems/keen-proxy/issues/23)) ([08a9a43](https://github.com/ordo-systems/keen-proxy/commit/08a9a43f6af89447fc7394f31b18b0618824ee2a))

## [0.7.0](https://github.com/ordo-systems/keen-proxy/compare/v0.6.0...v0.7.0) (2026-11-08)


### Features

* show KeenProxy process resource usage ([#18](https://github.com/ordo-systems/keen-proxy/issues/18)) ([1f9f46f](https://github.com/ordo-systems/keen-proxy/commit/1f9f46fea1c90b1f8a32f182d6f12aafe84f2018))

## [0.6.0](https://github.com/ordo-systems/keen-proxy/compare/v0.5.0...v0.6.0) (2026-11-08)


### Features

* expand router release builds for OpenWrt ([#15](https://github.com/ordo-systems/keen-proxy/issues/15)) ([afcb249](https://github.com/ordo-systems/keen-proxy/commit/afcb24932126ee4a60e862dcce6e53978f740f92))
* organize settings and DNS resolver selection ([#16](https://github.com/ordo-systems/keen-proxy/issues/16)) ([e1ff11a](https://github.com/ordo-systems/keen-proxy/commit/e1ff11ab3eb9c703d58fbf8b9ce29e6c462fd05c))

## [0.5.0](https://github.com/ordo-systems/keen-proxy/compare/v0.4.0...v0.5.0) (2026-11-07)


### Features

* show the running release and build identity ([#13](https://github.com/ordo-systems/keen-proxy/issues/13)) ([236a078](https://github.com/ordo-systems/keen-proxy/commit/236a078106f266026b2d85e01cda31aeac624628))

## [0.4.0](https://github.com/ordo-systems/keen-proxy/compare/v0.3.0...v0.4.0) (2026-11-07)


### Features

* **geoip:** multiple country and category databases with auto-updates ([#6](https://github.com/ordo-systems/keen-proxy/issues/6)) ([868ddaf](https://github.com/ordo-systems/keen-proxy/commit/868ddafb2be21b2e89e44694497d019e998c9f78))


### Bug Fixes

* authenticate Release Please with a scoped GitHub App ([#8](https://github.com/ordo-systems/keen-proxy/issues/8)) ([fd3e50d](https://github.com/ordo-systems/keen-proxy/commit/fd3e50d6799d7964e0434443ce58034fbc8bb547))

## [0.3.0](https://github.com/ordo-systems/keen-proxy/compare/v0.2.0...v0.3.0) (2026-11-07)


### Features

* add release installer and LAN hostname discovery ([#2](https://github.com/ordo-systems/keen-proxy/issues/2)) ([860d756](https://github.com/ordo-systems/keen-proxy/commit/860d756c8eb1094168dff5d7464696124dd241f4))

## [0.2.0](https://github.com/ordo-systems/keen-proxy/compare/v0.1.0...v0.2.0) (2026-11-07)


### Features

* add bilingual documentation and standalone browser demo ([5d0c8e6](https://github.com/ordo-systems/keen-proxy/commit/5d0c8e665903ac1a756a4e5bfd4856c209609975))
