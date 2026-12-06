# How traffic flows through KeenProxy

This guide follows a DNS lookup and a connection from a LAN device through a Keenetic or Netcraze router. It explains which traffic KeenProxy sees, which rule chooses the exit, and where failures can occur.

## Where interception happens

KeenProxy runs on the router. Devices keep their usual LAN gateway and can use ordinary DNS and application connections. When an IPv4 packet enters the configured LAN interface, the router firewall decides whether to send it to a local KeenProxy listener or handle it normally.

[![LAN traffic branches into KeenProxy DNS, the routing engine, or the normal router path](network-diagrams/interception.svg)](network-diagrams/interception.svg)

| Traffic entering the LAN interface | What the router does |
| --- | --- |
| UDP or TCP to port 53 from a participating source | Redirects it to the KeenProxy DNS frontend, even when the device addresses the router itself or a public DNS server. Devices outside every network and device policy, devices that are **Not included**, every device while KeenProxy is paused, and configured [DNS source exclusions](routing.md#dns) keep their usual DNS path. |
| TCP from a participating source to a destination outside the bypass ranges | Uses REDIRECT to hand the connection to sing-box. The engine can recover the original destination and open a separate outbound connection. |
| Other UDP from a participating source | In TPROXY mode, eligible packets are marked and policy routing delivers them locally without rewriting the destination. In REDIRECT mode, ordinary UDP is outside application interception. |
| Forwarded UDP to port 443 from a participating source | Rejected in either mode. Browsers commonly retry over TCP, but an application that requires QUIC may fail. |
| Traffic outside the configured scope | Follows the router's usual path. Examples include bypassed local ranges for application traffic and, when the router cannot intercept IPv6, IPv6 traffic. Traffic switched directly between LAN devices may never reach these firewall rules. |

A network policy matches the source subnet. A device override is configured by MAC address and matched using its current IPv4 address learned through the router's neighbor table, or a configured static address. **Not included** excludes the device from both application and DNS interception, so its DNS follows the router's usual path. Locally originated router traffic does not arrive through the LAN interception rules.

On startup, KeenProxy brings up the engine and DNS listeners before installing interception. On a normal shutdown it removes interception first. While running, it checks whether the router has removed its firewall rules and attempts to restore them. An intentional shutdown returns traffic to the router's usual forwarding rules, so it is distinct from a tunnel failing while KeenProxy is still running.

## IPv6 { #ipv6 }

On native OpenWrt, KeenProxy intercepts IPv6 the same way as IPv4. It sends IPv6 DNS to its own resolver, including queries to the router's link-local address, redirects IPv6 TCP, and in `tproxy` mode also intercepts IPv6 UDP. These rules live in `ip6tables` next to the IPv4 rules. On Keenetic, IPv6 interception is off by default until it is tested on Keenetic hardware; `intercept.ipv6: on` turns it on, and `intercept.ipv6: off` keeps IPv4 only everywhere. Where IPv6 is not intercepted, VPN devices get the [IPv6 block](#ipv6-block). IPv6 addresses take the policy of the device or network they belong to:

- **A network** gets the IPv6 prefixes of the router interface that holds its IPv4 network, such as the unique-local and delegated prefixes of `br-lan`. A new delegated prefix after a provider reconnect is picked up by the watchdog without restarting the engine.
- **A device** gets the IPv6 addresses that the router's neighbor table lists for its MAC address, including temporary privacy and link-local addresses. A new address can follow the network policy for up to one watchdog interval (30 seconds) before the device's own policy applies. A device policy needs a current IPv4 address too.

Traffic to the router's own addresses, to the networks' IPv6 prefixes, and to link-local, unique-local, multicast and loopback addresses is not intercepted, just like private IPv4 ranges.

KeeneticOS has no `ip6tables` `nat` table, so IPv6 REDIRECT is impossible there. When the startup check finds the `nat` rules unavailable but `mangle` TPROXY working, KeenProxy intercepts IPv6 with TPROXY alone, in both modes: IPv6 TCP goes to the engine's TPROXY inbound, IPv6 DNS over UDP and TCP goes to the DNS frontend, which answers from the address and port the device queried, and in `tproxy` mode other IPv6 UDP is intercepted as before. The same device and network policies, exemptions and cleanup apply, and the IPv6 policy route (`ip -6 rule` for the interception mark) is installed even in `redirect` mode; IPv4 policy routing changes only in `tproxy` mode. This path needs `dns.listen` on a wildcard address, as by default. The log records `ip6tables has no nat table; IPv6 TCP and DNS are intercepted with TPROXY`. Routers with the `nat` table, such as OpenWrt, keep REDIRECT.

### IPv6 block for VPN devices { #ipv6-block }

When IPv6 is not intercepted (`intercept.ipv6: off`, `auto` on Keenetic, or interception unavailable), IPv6 from devices that use the VPN would bypass it. KeenProxy then blocks IPv6 for those devices in the `ip6tables` `filter` table instead, so they use IPv4, which it intercepts:

- New IPv6 connections from the device beyond the LAN are refused: TCP with a reset and other traffic with an ICMPv6 "administratively prohibited" error, so Happy Eyeballs and apps switch to IPv4 at once.
- IPv6 DNS and DNS over TLS (ports 53 and 853, UDP and TCP) to the router and to the internet are refused, so the device asks over IPv4. KeenProxy answers IPv4 DNS without AAAA records.
- Traffic to the router's addresses (other than DNS), to the LAN's IPv6 prefixes, and to link-local, unique-local and multicast addresses is untouched, so neighbor discovery, router advertisements, DHCPv6 and IPv6 inside the LAN keep working. The exception is DNS: IPv6 DNS to a resolver inside the LAN, such as Pi-hole or AdGuard Home at a LAN address, is refused too, just as IPv4 DNS is intercepted.
- Devices whose own policy is `full` or `split` are matched by MAC address, because IPv6 privacy addresses change. A network in `full` or `split` mode blocks the LAN interface; its devices with mode `off` and devices whose IPv4 address is outside every VPN network keep IPv6. A device on that interface whose IPv4 address is not yet known, from a static `ip` or the ARP table, is blocked too, even if it belongs to another network: until its address appears, for up to one watchdog interval, and permanently if it uses only IPv6. Devices outside the VPN and a paused router are not affected.

**Diagnostics → IPv6** shows **Blocked for VPN devices**. Without the `REJECT` target the block drops packets instead, and devices switch to IPv4 only after a timeout. If the rules cannot be installed (for example without the `xt_mac` module), the row names the reason code and IPv4 interception continues. The watchdog and the NDM `ip6tables` hook restore removed block rules like interception rules. They also move the block's jumps back to the top of `INPUT` and `FORWARD` when firmware inserts rules above them, so an earlier `ACCEPT` cannot bypass the block; whether KeeneticOS does that has not been checked on hardware yet. If the block cannot be installed for a transient reason, such as a firmware rebuild holding the xtables lock, they retry it at once and then at growing intervals up to 10 minutes, without waiting for the next Apply. Stopping KeenProxy and `keenproxy -cleanup` remove the block. Where IPv6 is intercepted, as on OpenWrt by default, no block is installed; OpenWrt with `intercept.ipv6: off` or with IPv6 interception unavailable gets the block too. `intercept.ipv6_block: off` turns the block off and lets VPN devices use IPv6 directly.

When `ip6tables`, IPv6 in the kernel, or any IPv6 match or target the rules need is missing, KeenProxy keeps intercepting IPv4 and shows the reason under **Diagnostics → IPv6**. It checks the whole IPv6 rule set at startup, and if installing IPv6 rules still fails later, it removes them and continues with IPv4. IPv6 devices then bypass KeenProxy unless IPv6 is turned off on the router; Diagnostics does not warn when the LAN has no IPv6.

## How firewall rules recover after a firmware change

Router firmware may rebuild its firewall when port mappings, interfaces, or other network settings change. This can remove KeenProxy's entry jumps or chains. KeenProxy does not prevent that rebuild; it checks the resulting rules and repairs its interception when needed.

There are two ways to start that check:

| Trigger | Where it is available | What happens |
| --- | --- | --- |
| **Netfilter hook** | Compatible Keenetic/Netcraze NDM firmware on a managed installation | After an IPv4 `nat`, `filter`, or `mangle` table change, NDM runs KeenProxy's small callback. It notifies the running daemon, which checks its current entry jumps and repairs them if a check fails. The engine does not restart. |
| **Watchdog timer** | Every supported runtime, including experimental OpenWrt installations | The periodic check runs every 30 seconds by default. It remains enabled even when the NDM callback is active or could not be installed. |

The optional callback is enabled only for a root Linux process using the managed executable and configuration (equivalent configuration paths and symlinks are accepted), with the NDM core socket and OPKG hook infrastructure present. Ordinary OpenWrt installations do not provide NDM, so no NDM hook is installed; recovery continues through the timer. This does not add native firewall4/nftables support or change the existing [OpenWrt requirements](getting-started.md#experimental-openwrt-support).

Checks and repairs run sequentially while interception is active. Intentionally stopped interception is not reinstalled, and cancellation during shutdown is not reported as a failed recovery. Bursts of callbacks are coalesced, but a single firmware action may rebuild several tables at different times and therefore produce more than one repair. After applying its rules, KeenProxy checks the entry jumps again and increments the restoration counter only when verification passes. A present jump does not prove every rule, policy route, or application connection is healthy.

The repair count appears in **Diagnostics → State → Firewall watchdog**. The local audit journal records each repair attempt with the affected rule, outcome, raw command errors, and trigger when available. The recorded duration measures the check and repair. Packet loss can still occur while callbacks run and rules are applied. Hook errors and failed recovery also appear in the system journal. [Inspect local journals](troubleshooting.md#inspect-local-journals)

See [Troubleshooting](troubleshooting.md#why-does-the-watchdog-restore-interception-rules) for diagnostic evidence and export limits.

## DNS and the application connection are separate

[![A LAN device exchanges DNS messages with KeenProxy, which can query an upstream resolver and remember successful IPv4 answers](network-diagrams/dns.svg)](network-diagrams/dns.svg)

1. The DNS frontend receives the query. A matching DNS block can produce a local answer before contacting an upstream. When suppression of AAAA answers is enabled, the frontend can also return an empty IPv6 address response and removes `ipv6hint` from HTTPS records, except for DNSSEC queries with DO set. LAN names (single-label names and names under `lan`, `home.arpa`, `internal`, `localdomain` or the OpenWrt dnsmasq domain) and reverse lookups of private addresses go only to the router's system resolver (`dns.fallback`, normally dnsmasq on OpenWrt), whatever the DNS route. Public resolvers cannot answer them. KeenProxy sends these queries to the system resolver directly, even when DNS goes through a connection. What happens next is up to that resolver: one that forwards unknown local names, such as single-label Windows lookups like `wpad`, to the provider sends them past the tunnel. Do not point the system resolver back at KeenProxy, or local names will loop.
2. Otherwise, the frontend tries the configured resolvers in order. UDP, DNS over TLS (DoT), and DNS over HTTPS (DoH) are transports for the **router-to-resolver** leg. The device-to-router leg can still be ordinary DNS. An explicit DNS policy can send upstream queries directly or through a selected connection. The bootstrap IP for a named resolver lets the router connect without first resolving that hostname through another resolver, while TLS still verifies the configured server name.
3. If the DNS connection uses a fallback chain, the frontend follows its selected tunnel. If the chain selects Direct, the DNS frontend rejects that exit. It tries the resolvers directly only when DNS policy explicitly allows direct fallback. Otherwise, a failed connection path returns a DNS error. Older configurations without an explicit DNS route can have a separate system-resolver fallback.
4. The frontend returns the answer to the client. Successful IPv4 answers can populate a short-lived name-to-address mapping, including addresses reached through CNAME aliases. KeenProxy also resolves active configured names in the background. These addresses expire according to DNS TTLs. The engine reloads the derived rules asynchronously, so a cache change may take a short time to affect traffic.

The next application connection carries its own destination IP and port. It may expose a hostname in an unencrypted HTTP Host header or TLS SNI. KeenProxy uses that name for matching while preserving the original destination. The DNS-derived IP rules are eligible only when the connection has **no readable hostname**. If a name is visible but matches no domain rule, KeenProxy does not retry domain matching by IP from DNS. Shared CDN addresses, stale answers, and resolvers invisible to the frontend make address inference imperfect.

## How the routing engine chooses the exit

[![After global checks, full tunnel and split routing select a route, which can point to an active member of a connection chain](network-diagrams/routing.svg)](network-diagrams/routing.svg)

1. The engine inspects the beginning of an intercepted flow for a usable name. It bypasses private destinations and then applies global block rules to the remaining traffic. These checks precede device and network routing.
2. A device override takes precedence over its network policy. **Full tunnel** selects the configured connection after the global checks. **Split** evaluates explicit domain and IP groups first, then DNS-derived IP matches for unnamed flows, then [provider rules](routing.md#provider-rules) when they are on, then country and category groups. Unmatched split traffic follows the [default route](routing.md#default-route): Direct unless the network sets another.
3. The selected route can open a direct connection or use a proxy or tunnel. A direct connection opened by the engine and a packet that bypassed interception can both exit without a VPN, but only the former passed through the engine's routing decision. For a tunnel or proxy route, the router connects to the configured remote endpoint, which carries or relays traffic toward the original destination.

For example, suppose **Store → Direct** matches an explicit domain, and a broader country rule sends traffic outside a selected country through a tunnel. A connection whose TLS SNI is `store.example` matches the explicit rule first. A second connection to the same IP with no readable name can still match Store if KeenProxy has a usable DNS mapping. Without that mapping or an explicit IP rule, the country rule may win. When ECH exposes an outer SNI, that visible name can prevent DNS fallback even though the real inner name is hidden.

For domains and subdomains in enabled routing rules, KeenProxy removes `ech` from HTTPS records served by its DNS listener so clients can use an ordinary TLS SNI. Routing rules here are the domain entries of enabled groups, including presets, and the suffix and exact domain rules of enabled subscription routing rules (geosite categories included). A subscription update applies without restarting DNS. Subscription keyword and regex rules are not covered. The policy applies to every device, including devices outside split networks; for them it only exposes the TLS name. It omits service bindings that require ECH. Names outside the rules keep ECH. KeenProxy leaves signed replies and DNSSEC queries with DO set unchanged, and preserves authenticated answers when the client requests the AD bit. This policy does not affect a previously cached ECH configuration or another resolver.

For an unsigned successful lookup outside the rules, KeenProxy omits entire HTTPS record sets from the DNS Additional section when they include service bindings for names inside the rules. It does not rewrite these hints or return partial sets. The requested record keeps its ECH policy; a client that needs an omitted hint can query its owner separately.

Suppose `routed.example` is in a rule and points by CNAME to `edge.cdn.example`. For a complete answer, KeenProxy returns the requested records under `routed.example` rather than exposing the CNAME. It caps the TTL by the shortest CNAME lifetime and strips `ech` only from HTTPS. If `unrelated.example` points to `routed.example`, KeenProxy also answers under `unrelated.example` but keeps ECH. This prevents a client cache from following the alias into a stripped HTTPS record. An independent alias that points straight to `edge.cdn.example` keeps its own CNAME chain, and the CDN's records are not rewritten in place. In a rewritten HTTPS or SVCB service binding, the target `.` is replaced with the original owner's name so the client reaches the same endpoint.

KeenProxy does not mark synthesized replies as authoritative. Explicit CNAME and ANY queries for a chain crossing a rule boundary get an empty answer without negative authority. Zone and subtree records such as SOA, NS, DNAME and DNSSEC records are not copied as answers. For other types, a negative answer keeps the upstream SOA only if its zone also contains the queried name, and its TTL is capped by the chain. For MX, confirmed absence of a terminal MX instead yields an implicit `MX 0` pointing to the terminal name, with a TTL limited by both the CNAME chain and the negative answer. This preserves the hostname used for SMTP. A rewritten reply that cannot fit in a TCP DNS message, even with compression, returns SERVFAIL.

An incomplete chain out of the rules is passed on so the client can continue the lookup. If the incomplete chain contains a link into the rules, KeenProxy returns SERVFAIL rather than sharing that link with the client cache. A CNAME-only NOERROR answer without an SOA counts as incomplete, so an upstream that omits the SOA from a negative answer produces SERVFAIL for such an alias. It also returns SERVFAIL if an unsigned NXDOMAIN response contains a chain crossing the rule boundary: the missing name is the terminal name, not the queried alias. CNAMEs learned earlier or from another resolver can still affect lookups until they expire. With ECH active, the client can send the CDN's public name in the outer SNI, the domain rule may not match, and the remaining policy can select Direct. An explicit IP rule on a shared CDN address also matches other sites.

## What changes when a connection fails

A route can point to a connection with an ordered fallback chain. The rule still chooses the same logical target, while KeenProxy changes which member of that chain carries traffic. It periodically sends an HTTP request through each connection. After the active member has failed for the configured time, KeenProxy selects the first available alternative. It returns to a higher-priority member only after sustained success. If no alternative is available, it keeps the current selection. Direct is an eligible exit only if it was explicitly added to the chain.

Switching can close existing connections, so clients may need to reconnect. The probe reports reachability and response time for its test URL. It cannot establish that a particular website, UDP application, or DNS resolver works through the same connection.

## How to trace one request { #how-to-trace-one-request }

| What you want to establish | What to inspect |
| --- | --- |
| Which DNS path the router used | Compare `dns.route` in YAML with direct fallback events for `target=dns` in the [local audit journal](troubleshooting.md#inspect-local-journals). Observe traffic on the router's external interface to verify the actual resolver path. Application DoH over HTTPS on port 443 can still pass when TCP/UDP port 853 is blocked. |
| Which rule and exit matched | Reproduce the request from the affected device and check the client, destination, rule, and outbound in the [local routes journal](troubleshooting.md#inspect-local-journals). Check the response from the remote service separately. |
| Whether the connection works end to end | Run an HTTPS or transfer check and reproduce the failing application request. For DNS privacy, test from the actual device and observe the router's external traffic under both normal operation and tunnel failure. |

See [Routing and DNS](routing.md) for policy configuration and [Troubleshooting](troubleshooting.md) for additional checks.
