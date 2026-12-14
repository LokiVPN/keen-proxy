# User guide

## Access the panel { #access-the-panel }

1. From your local network, sign in to the KeeneticOS web interface in the browser you will use for KeenProxy.
2. Open **Management → Applications** and choose **Open panel** on the KeenProxy card. If the card is unavailable, use the address printed by the installer. You can get it again with `keenproxy --url`. The default panel port is `8086`.
3. Keep the same hostname as your KeeneticOS session. If you signed in by the router's LAN address, open KeenProxy at `http://ROUTER_LAN_IP:8086`. If you used `my.keenetic.net`, use the card or `http://my.keenetic.net:8086`.

| Router account | Access |
| --- | --- |
| Administrator with web and CLI access | Manage settings, run checks, download support reports and control updates. |
| Read-only or manager account with web access | View pages and status. Settings and management actions are disabled, and connection credentials stay hidden. |
| Other accounts | KeenProxy shows **Access denied**. |

If your session expires, follow **Sign in to KeeneticOS** and reopen KeenProxy. **Sign out** ends the router session. KeenProxy follows your browser's preferred language (Russian or English) and your system's light or dark preference. On phones, swipe the tab bar sideways to see all five tabs.

If the sign-in check is unavailable, use [SSH tunnel access](#ssh-tunnel).

### OpenWrt: LuCI { #openwrt-luci }

With the `luci-app-keenproxy` package installed, open the router's LuCI web interface and choose **Services → KeenProxy**. LuCI handles sign-in, sign-out, the menu and the theme. KeenProxy pages appear inside it in the LuCI language (Russian or English; other languages show English) and follow the selected theme, including dark mode and phone widths. The tabs use LuCI's own names, so **Connections** may read differently from the KeenProxy page headings.

| LuCI access to `luci-app-keenproxy` | Access |
| --- | --- |
| `write` (root and full administrators) | Manage settings, run checks, download support reports and control updates. |
| `read` only | View pages and status. Settings and management actions are disabled, and connection credentials stay hidden. |
| None | The menu item is hidden and LuCI refuses the page. |

To give another LuCI user read-only access, list `luci-app-keenproxy` under `read` (not `write`) in that user's `rpcd` login section, for example `uci add_list rpcd.USER.read='luci-app-keenproxy'`, then `uci commit rpcd` and `/etc/init.d/rpcd reload`.

If the page reports that KeenProxy is not running, start the service with `/etc/init.d/keenproxy start` and reload the page. LuCI talks to the service through a private socket, `/var/run/keenproxy/luci/relay.sock`, so it does not depend on `api.listen` (default `0.0.0.0:8086`). Without LuCI, use [SSH tunnel access](#ssh-tunnel).

The LuCI files come with the [`luci-app-keenproxy` package](getting-started.md#openwrt-packages); after a bootstrap installation, [install the LuCI files by hand](getting-started.md#install-luci-files).

<a name="first-run"></a>

## First run { #first-run }

1. Open KeenProxy with a management account. On a fresh setup it asks for a subscription link.
2. Paste the HTTPS subscription link from your provider's account page and choose **Check**. The check sends a stable device identifier (HWID) specific to the provider's HTTPS origin and may use a device slot. Review the server list and any expiry, usage, rules, or provider message returned. If the device limit is reached, remove an unused device in your account. If the subscription has expired, renew it. Check the link again after either change.
3. Choose **Enable** to save the subscription and apply split routing to the detected home network. This saves `send_hwid: true`, so future refreshes send the identifier. KeenProxy applies the provider's rules when available and sends remaining traffic as the provider's profile says: through the VPN unless the profile sends it directly. Without a profile, remaining traffic uses the VPN. This setup requires a private IPv4 address on the configured LAN interface.
4. Open **Overview** to confirm the selected connection and **Devices** to choose which devices use it. Test an intended site from one of those devices.

If you already have a home network policy, **Overview → Set up subscription** adds the first subscription and keeps that policy. For additional subscriptions or link changes, see [Manage subscriptions](#manage-subscriptions).

For a manual setup, open [Connections](#connections). From the initial setup screen, you can reach it by appending `/connections` to the panel address. Add a connection there. If the home network has no policy yet, configure it in [YAML](#configuration-and-backups). Then select the connection on **Overview**.

<a name="overview"></a>

## Overview { #overview }

- **Enabled** pauses or resumes routing for the whole network. While paused, devices use their regular internet path. **Main connection** groups automatic selection, balancing modes, and pinned nodes under each subscription. The list shows measured node latency where available and includes your manual connections. Both controls apply immediately. With JavaScript disabled, use the accompanying **Save** button.
- The status names the active connection or reserve, identifies its subscription if applicable, and shows when a path is unavailable. It also covers devices with saved routing when new devices connect directly by default. If those devices use different connections, Overview reports device-specific routing.
- Each subscription has its own status, expiry, usage, and refresh information when available. The subscription used by **Main connection** appears first. **Update now** queues a refresh for that block's subscription and **Replace link** opens its replacement form.
- **VPN traffic** covers the last 30 minutes. The vertical axis scales its units to the highest rate in that window. The legend shows the latest incoming and outgoing rates. Raw groups that can use both direct and VPN members may include direct traffic in the chart. The device and routing summaries link to their tabs.

<a name="routing"></a>

## Routing { #routing }

Choose one source under **Rules from subscription**. You can use rules from a different subscription than the one used by **Main connection**. If you change the source, select **Review source** to see whether the chosen subscription offers rules before saving. Choose a mode and select **Save** to apply the source, the mode and the group changes together.

- **By subscription rules** uses your groups, the provider's groups and your choice under **Remaining traffic**. The page explains when rules are loading, missing, or unavailable. When category data could not be downloaded, Overview and Routing show how many groups lack data and where their traffic goes meanwhile; **Retry now** refreshes the subscription and downloads the files again. If the provider stops sending rules, you can keep the saved subscription mode and save your group changes.
- **All traffic through VPN** uses the main connection for traffic that no group decides. For a mixed main connection, the label names the connection and the page shows a selected reserve when known.
- **Only my sites** sends traffic that no group decides directly.

For **Remaining traffic**, choose **Directly**, **Through VPN** to use the main connection, or **As the subscription says** to follow the provider's current default. **As the subscription says** is the default for a new Home policy created by setup or reset. Existing saved choices stay in effect.

**Your groups** come first: block groups, then the others from top to bottom, before every subscription group. Switch a group on or off and choose its route: **Through VPN** follows the main connection, or choose **Direct** or **Block**. A group that already uses a specific connection keeps it as a choice. **Through the main VPN** moves groups with ordinary specific routes at once. A note under a group shows which group decides sites it shares with another one. Select **Add group** to add catalog presets or an own list, and open a group to edit its name, route, entries and catalog exclusions, to make an own copy of a preset, or to delete it. [Routing and DNS](routing.md#groups)

To use one node without fallback, open an existing own list or preset. Under **Route**, select **Only this subscription node** for the node you want, then **Save**. In split mode, if this group decides the route, connections use that node even when it stops responding. The group blocks matching traffic if the node disappears from an accepted list. A failed fetch keeps the last accepted list. The choice cannot verify the exit country or IP address and covers only recognized matches while routing is running. Connections that bypass DNS interception may escape the rule. [Use only one subscription node](routing.md#only-subscription-node)

For each subscription group, keep **As in the subscription** or choose another route. The choice stays after the subscription refreshes. Groups you chose come before the provider's defaults. Saving a different source resets the previous subscription's switches and routes.

**Check an address** shows which group catches a site or IP address for a device or the home network and where the traffic goes. [Check an address](routing.md#check-address)

If the provider stops supplying rules before your switch edits are saved, KeenProxy rejects the save and keeps your draft. You can save the group edits separately. When the rules return, reload **Routing** and change the switches again.

<a name="devices"></a>

## Devices { #devices }

KeenProxy shows devices discovered on the LAN and configured devices, including saved devices that are offline. Switch VPN routing on or off for individual devices, or choose **Enable for all** or **Disable for all**. Review any notice beside a device that has no applicable VPN route. A device with a saved VPN switch and no known IP is waiting for an address. If an address change leaves a VPN-on row without a target, review the row before you save again.

A name saved in KeenProxy takes priority. For discovered devices, KeenProxy looks up names by MAC address in the background. It prefers the name you assigned in KeeneticOS, which may contain spaces, then the hostname reported by KeeneticOS. It falls back to the router's DHCP bindings and local reverse DNS. On OpenWrt, names come from dnsmasq leases and, when LuCI is installed, its host hints, which include static leases and `/etc/ethers`. If no name is available, the row shows **New device**.

**New devices use the VPN right away** sets the default for new home-network devices. The switches displayed for existing devices keep their setting when you change this default. Choose **Save** to apply the list and default. **Cancel** returns to the saved settings.

<a name="connections"></a>

## Connections { #connections }

### Native subscriptions { #native-subscriptions }

Each subscription has its own status, node list, and rule notices. Use **Update now** for that subscription, **Check** for one node, or **Check all nodes** for its catalog. The checks verify the server certificate. These actions keep staged changes on the form. Select **Save** to apply a reserve or a manual connection switch.

In **Reserve if none of the nodes respond**, choose a manual connection, **Direct — without VPN**, or **None — block VPN traffic**. When a manual reserve is down or disabled, its own configured reserve chain decides where traffic goes. **No reserve configured** preserves an unset reserve. [Subscription reserves](routing.md#subscription-reserve)

Under **Main connection** on **Overview**, **Auto — switch nodes on failure** follows the provider order and stays with a working node after failover. **Current** indicates the selected node and can appear alongside **Unavailable** after a failed check. A pinned node remains selected and uses its configured reserve if the node disappears. **Balancing by rotation**, **by site**, and **by session** distribute new connections across eligible nodes. [Selection and balancing](routing.md#subscription-reserve)

KeenProxy accepts HTTPS Xray share lists in plain text or Base64, up to 2 MiB and 256 distinct nodes. If a refresh fails, it retains the last validated list and shows the refresh status. Keep subscription links private. A node name that repeats its own credentials is replaced with a numbered label. Subscription, provider rules and probe report requests send `User-Agent: KeenProxy/<version>`, for example `KeenProxy/0.17.0`; local builds without a release version send `KeenProxy/dev`.

### Manage subscriptions { #manage-subscriptions }

KeenProxy uses the provider title or **Subscription** if the title is missing. If several subscriptions have the same display title, KeenProxy also shows their IDs. The **Main connection** and **Rules from subscription** lists put these IDs first so you can distinguish the choices on a narrow screen. The replacement form and removal warning show the ID of the affected subscription.

- Choose **Add subscription**, paste the HTTPS link, and use **Check**. Review the result and confirm with **Add subscription**. The new source becomes available in the connection list. Your saved network, device, and provider rules settings stay in place.
- Choose **Replace link** in the subscription's block, use **Check** on the new link, then confirm **Replace link**. That subscription keeps its ID and reserve, and saved routing references still point to it.
- Choose **Remove subscription** in its block. If a route or active provider rules use the subscription, KeenProxy lists the references and keeps it. Change or clear those references and try again. If rules from that subscription are off, removal also clears their saved source and switches. Use [YAML](#edit-and-reload-yaml) for references outside the panel.

If a check fails while adding or replacing a subscription, paste the link again to retry. Checking a subscription link sends the provider its stable device identifier (HWID) and may use a device slot before you save. Adding or replacing a link saves `send_hwid: true` for future refreshes, including when the old link had HWID disabled. To replace a link with HWID disabled, edit its `url` in YAML and keep `send_hwid: false`. [Edit and reload YAML](#edit-and-reload-yaml)

On Keenetic and OpenWrt, KeenProxy checks saved subscriptions for `Probe-Report: 1` shortly after startup. The first check is staggered over one to five minutes, including after saving a subscription that advertises reports. When the provider opts in, KeenProxy downloads the subscription and starts a new cycle about every hour. Scheduled and manual refreshes can also supply a fresh delivery. If a successful response omits the opt-in, reporting waits for the next ordinary refresh. This covers every saved subscription, including one whose nodes no routing policy uses, while KeenProxy is running and routing is active.

Each delivery supplies a short-lived grant in `Probe-Report-Url`. KeenProxy starts a check of every node in the subscription, including nodes no policy uses, waits up to 10 minutes for checks started against that delivery, and sends only measured results with the provider's opaque route ID, a verdict (`ok`, `timeout` or `network_error`) and, for working nodes, the delay. The report address may be on another host, because CDNs in front of subscriptions often reject POST requests. A relative address resolves against the final subscription URL. KeenProxy uses direct HTTPS without redirects and refuses embedded credentials, fragments and non-public destinations, including names that resolve to them. The report request carries its own grant and sends no subscription link, HWID, cookies or device details. The router sends the report itself, outside interception and the VPN connections KeenProxy manages, so the report states `vpn: false` and `direct_checked: true` and the provider may attribute the country, region and network of your internet connection from the request address. KeenProxy does not detect a VPN or proxy configured outside it as the router's own internet route, such as a KeeneticOS VPN connection used for internet access or another proxy service on OpenWrt; in that case the provider sees that VPN's address. The daemon attempts at most one report per 10 minutes per subscription. A failure, or a report skipped because no node check finished, is recorded in the [local audit journal](troubleshooting.md#inspect-local-journals) and the daemon waits for the next cycle or ordinary refresh.

### Add or replace a manual connection { #manual-connections }

1. Choose **Add connection**. Use **Paste** for a share link, standalone Amnezia `vpn://` client export, WireGuard or AmneziaWG `.conf` text, or one sing-box outbound or endpoint in JSON. **From file** accepts these formats up to 2 MiB. **Manual** offers WireGuard, VLESS, Shadowsocks, Trojan, Hysteria2, and SOCKS. A WireGuard interface address without a prefix, such as `10.0.0.2`, is saved as a host address (`/32` or `/128`); the client `ListenPort` of an ordinary WireGuard export is checked and ignored because the router chooses its own local port.
2. Choose **Check** and review the type, server, and other details. Credentials stay masked in the review. If an export contains several supported profiles, choose one. For standalone sing-box JSON, omit routing references such as `detour` and `domain_resolver`.
3. For a new connection, review the suggested name and identifier and choose **Save**. Use a unique identifier of up to 32 lowercase letters, digits, hyphens, or underscores, starting with a letter or digit. If the form has expired or the router settings changed, check the profile again before saving.

Open a manual connection by name. Use **Enabled** and **Reserve**, then **Save**. **Check** tests the saved, enabled profile without applying unsaved settings. The page shows the reserve chain, speed, and traffic by site when available. The speed chart scales its vertical axis to the highest rate in its 30-minute window. Raw group profiles link to their traffic members.

Choose **Show parameters** only when you need to read credentials on screen, or **Replace parameters** to reopen the wizard for the same identifier. Replacing keeps existing references. **Delete** lists saved references that must be removed before deletion. Disabling a profile keeps its credentials and references while its configured reserves handle traffic. With no enabled reserve, traffic for the disabled profile is blocked. [Fallback chains](routing.md#fallback-chains)

<a name="diagnostics"></a>

## Diagnostics { #diagnostics }

- Read core, interception, [IPv6](network-flow.md#ipv6), DNS, configuration, country database, watchdog, and load status. Use the refresh link for a new status snapshot.
- On KeeneticOS, the IPv6 row offers **Load TPROXY and load it at startup** when the firmware ships the TPROXY module. A management account can load it from the firmware without a restart and keep loading it at every start; **Stop loading TPROXY at startup** turns that off without unloading the module. [IPv6 devices bypass KeenProxy](troubleshooting.md#ipv6-bypass)
- **Run check** measures HTTP, HTTPS with certificate verification, and a 64 KiB transfer separately. The check uses the current main VPN path without triggering a switch to its reserve. The result identifies the subscription alongside the tested node. When the selected subscription path uses a reserve or blocks traffic, the report names that path and skips the VPN measurements. This applies to automatic selection, balancing without an eligible TCP node, and a missing pinned node. KeenProxy also reports when routing is stopped or paused. Verify the affected app from a device before deciding the issue is resolved.
- **Open Configuration** downloads the settings as YAML (with subscription links and keys, for managers only), or checks a file or pasted text up to 3 MiB and shows problems with their line numbers before applying it. [Configuration and backups](#configuration-and-backups)
- **Storage** reports unreadable journal records and installed files that changed after installation, which usually means a failing USB drive or memory. [Storage damage](troubleshooting.md#storage-damage)
- Under **Support report**, choose **Download ZIP** with a management account. The archive includes status, build details, and recent errors. Review the archive before sharing it. **Copy** copies the build identity. [Diagnostic ZIP contents](troubleshooting.md#download-the-diagnostic-zip)
- Under **Updates**, check for a release, install it, or roll back to the recorded previous version. Confirm the version and wait for the service to come back. If you enable **Install automatically**, save a time in the router's time zone. [Update and rollback requirements](getting-started.md#update-from-the-panel)

## Save changes { #save-changes }

**Routing**, **Devices**, and the connection settings forms apply their changes when you select **Save**. **Overview** applies the main switch and main connection directly. If another window has changed the settings since you opened a form, review the current settings and save again. KeenProxy declines the stale submission.

## Recover access through SSH { #ssh-tunnel }

From a computer on your LAN, forward a local port to the panel's loopback listener on the router. Replace `ROUTER` with its SSH hostname or LAN address. This example uses the Entware SSH port and the default panel port.

```sh
ssh -N -p 222 -L 127.0.0.1:8086:127.0.0.1:8086 root@ROUTER
```

On OpenWrt, omit `-p 222` if SSH uses its default port. Keep the tunnel open and visit `http://127.0.0.1:8086`. The loopback address grants management access over the tunnel. The router listener must accept loopback connections. If its port differs, use that port on the router side of the forward. [Sign-in recovery and service configuration](troubleshooting.md#recover-access)

## Configuration and backups { #configuration-and-backups }

The Entware configuration is `/opt/etc/keenproxy/config.yaml`. Native OpenWrt uses `/etc/keenproxy/config.yaml`. Back it up privately before editing DNS, interfaces, the listener, or advanced rules. It contains subscription links and connection credentials. KeenProxy reads it at service startup.

**Diagnostics → Configuration** downloads the applied file, checks an edited one without applying it, and applies it after a successful check. A checked file larger than 256 KiB is not shown in the form; KeenProxy keeps it for 15 minutes in the same session, and **Apply** uses it. If `config.yaml` does not load at startup, KeenProxy starts with the last working configuration (`config.last-good.yaml`, kept at every save) and warns on Overview; managers see the file's problems on the Configuration page. The broken file stays as it is until you save settings; it is then kept as `config.broken.<unix seconds>.yaml`. [Installation paths and service commands](getting-started.md) · [Loopback control API](development.md#control-api)

### Edit and reload YAML { #edit-and-reload-yaml }

1. From the router's SSH shell, keep a private backup and edit a copy of the active configuration. Merge example snippets into their existing sections.
2. Run `keenproxy -dry-run -config /path/to/candidate.yaml` on the router. Keep the output private because it can include credentials. Correct any errors or a `configuration would be reset after upgrade` warning before proceeding.
3. Put the validated file in the active configuration path, preserving its permissions. Restart with `/opt/etc/init.d/S99keenproxy restart` on Entware or `/etc/init.d/keenproxy restart` on native OpenWrt.
4. Check service state in **Diagnostics** and test traffic from an affected device. If startup or validation of traffic fails, restore the backup and restart again.

### Soft memory limit { #soft-memory-limit }

Use `system.memory_limit_mib` in YAML to set a soft Go memory recommendation for KeenProxy and its embedded engine. The value is a positive integer in MiB. A lower value may increase garbage collection and reduce throughput. Leave headroom for the firmware and other services. [Go memory-limit guide](https://go.dev/doc/gc-guide#Memory_limit)

```yaml
system:
  memory_limit_mib: 400
```

Omit the key to use the inherited Go limit, including `GOMEMLIMIT=off`. With no inherited limit, KeenProxy uses 768 MiB. The native OpenWrt service starts KeenProxy with a limit of half the physical RAM, at least 128 MiB and at most 768 MiB. On a 256 MiB router that is 128 MiB: heavy load then costs more CPU for garbage collection, so raise `system.memory_limit_mib` if the router has free memory. This recommendation can be exceeded and does not cap process RSS.

## Connection compatibility { #connection-compatibility }

### AmneziaWG profiles (experimental lx build)

Import a single-peer AmneziaWG `.conf` file or paste its contents in the connection wizard. AWG fields select **AmneziaWG** automatically. KeenProxy stores the original profile when you save the connection. Unlike a plain WireGuard export, an AmneziaWG profile is kept as written, so its `Address` must include a prefix such as `/32` or `/128`; a bare address is rejected. Keep the file private because it contains the tunnel's private key and may contain a preshared key.

`RandomTrailers` and `DisableCookies` accept `on`/`off`, `true`/`false`, or `1`/`0`. You do not need to rewrite boolean values in an exported profile.

This build embeds [sing-box-lx 1.14.4-lx.37](https://github.com/Leadaxe/sing-box-lx/releases/tag/v1.14.4-lx.37). It supports AWG 2/3 client parameters and application TCP/UDP through a userspace WireGuard endpoint; the outer tunnel uses UDP. No kernel AWG module or additional daemon is required. Unsupported fields, executable hooks and multiple peers are rejected instead of being silently discarded.

For a standalone Amnezia `vpn://` client export, paste the complete link or upload a text or `.vpn` file containing it. KeenProxy decodes the export locally. If it contains several AWG profiles, select one and choose **Check** again. Review the name and ID, then save the selected AWG client configuration.

Compressed and uncompressed standalone exports with supported format versions (missing, 0 or 1) are accepted. The encoded URI is limited to 2 MiB and decoded JSON to 1 MiB. An export may contain at most 32 AWG candidates, with at most 1 MiB of native profile text in total; an over-limit export is rejected as a whole, without partial import. Damaged exports, unsupported protocol options, service/subscription keys and administrator-only exports without client keys are rejected. A `vpn://` link is not necessarily a ready-to-use tunnel: obtain a **client connection export**, not a subscription activation key.

To bound router memory use, junk bursts are limited to 256 packets and 1 MiB of worst-case payload per handshake. The same budget applies to native AWG profiles and core-decoded raw WireGuard endpoints.

The profile's `DNS` setting does not replace KeenProxy DNS settings. Existing routing rules and failover still select the connection; `AllowedIPs` does not install system routes. Application UDP requires **TPROXY** interception. The existing participant **UDP/443 rejection remains enabled**, so importing AWG does not enable client QUIC traffic. Amnezia subscription activation, server provisioning and service API integration are not supported.

For YAML configuration, store the profile as a block scalar:

```yaml
connections:
  - id: awg
    name: AmneziaWG
    type: amneziawg
    amneziawg: |
      [Interface]
      PrivateKey = <client-private-key-base64>
      Address = 10.77.0.2/32
      Jc = 3
      Jmin = 40
      Jmax = 80
      S1 = 20
      S2 = 30
      H1 = 1001
      H2 = 1002
      H3 = 1003
      H4 = 1004
      [Peer]
      PublicKey = <server-public-key-base64>
      Endpoint = vpn.example.com:51820
      AllowedIPs = 0.0.0.0/0
```

Replace the placeholders and obfuscation values with those exported by your server. Before rolling back to an official-sing-box build, remove or replace AmneziaWG connections and save the configuration so the older engine can load it.

### sing-box-lx compatibility { #sing-box-lx-compatibility }

Both builds support XHTTP and native TrustTunnel alongside existing VLESS, REALITY and AWG. Paste server-exported links or a single raw sing-box outbound in the connection wizard. Choose **Check**, review the profile and choose **Save** to apply it.

VLESS links retain their `encryption` setting instead of silently discarding it. REALITY's hybrid key exchange and VLESS encryption are different mechanisms; neither adds support for Xray's `pqv` signatures or `spiderX`. Use parameters matching the server rather than enabling encryption arbitrarily.

Supported link parameters include:

| Feature | Parameters |
| --- | --- |
| XHTTP | `type=xhttp` or `splithttp`, `host`, `path`, `mode=auto/packet-up/stream-up/stream-one`, URL-encoded `extra` JSON and `xmux` |
| VLESS encryption | `encryption=mlkem768x25519plus.…`; `none` leaves this layer disabled |
| REALITY | `key_share=hybrid` or `classical` (alias `keyShare`), alongside `pbk`, `sid`, `sni` and `fp` |
| TLS fragmentation | Explicit boolean `fragment`, `record_fragment` (alias `recordFragment`), and duration `fragment_fallback_delay` (alias `fragmentFallbackDelay`) |

Malformed flags, unsupported XHTTP options, non-empty `pqv`/`fm` and custom `spx` values fail import. Raw sing-box JSON remains available for engine-supported options without a share-link mapping; Apply performs engine validation.

XHTTP (`type=xhttp` or `splithttp`) with `flow=xtls-rprx-vision` requires an enabled VLESS `encryption` layer. Links with this combination and missing or `none` encryption are rejected at import; TLS/REALITY alone does not make it compatible. Encrypted XHTTP/Vision profiles remain supported.

The full build includes QUIC/HTTP/3. Lite keeps TCP/TLS transports, including XHTTP over HTTP/1.1 or HTTP/2 and TrustTunnel over HTTP/2; HTTP/3-only profiles require the full build. This engine-side transport choice does not change participant UDP/443 interception policy.

TrustTunnel uses `type: link` with the complete exported `tt://?…` link. KeenProxy reads legacy `type: trusttunnel` sections and writes the link representation on the next configuration save. The embedded engine handles the connection. Keep an old configuration backup before migration if you need to return to an external-client build.

Upgrades and `--uninstall` leave legacy `bin/trusttunnel_client` and `share/keenproxy/trusttunnel/` files under the installation prefix (normally `/opt`). After confirming that the native connection works, remove these files manually only if no other service uses them and you no longer need an external-client rollback. Back up the old configuration first; generated client files may contain credentials.

The status API no longer returns the `trusttunnel` external-process field. External consumers must stop requiring that field; the native outbound does not have a separately supervised client process.

```yaml
connections:
  - id: tt
    name: TrustTunnel
    type: link
    link: "tt://?REPLACE_WITH_EXPORTED_LINK"
```

The placeholder is not a usable credential. TLS certificate verification stays enabled unless the imported profile explicitly disables it. If an exported option cannot be represented by the embedded implementation, import reports an error rather than silently weakening the profile.

Native TrustTunnel import rejects client-random authentication fields, subscription URLs, differing address ports and unsupported transports. Same-port IP lists use one address (IPv4 preferred), not the external client's address racing. HTTP/2 anti-DPI maps to TLS fragmentation; its packet timing is not identical to the external client. HTTP/3 with anti-DPI is rejected. Link DNS settings do not replace KeenProxy's DNS ownership.

For a link listing several IP addresses on the same port, import selects the first IPv4 address in exported order, otherwise the first IP address. The remaining addresses are not retained as automatic fallbacks: if the selected endpoint fails, the embedded client does not try the other exported addresses.

When certificate verification is enabled, `custom_sni` must match the exported `hostname` (case and a trailing dot are ignored). The native TLS schema cannot transmit one SNI while verifying a different hostname; such profiles are rejected rather than authenticating the wrong identity. This does not automatically disable verification.
