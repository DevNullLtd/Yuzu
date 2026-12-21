# network_config

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Reports network adapter configuration, IP addresses, DNS servers, proxy settings, and the routing table |
| **Version** | 1.0.0 |
| **Kind** | Collector · read-only · gathered (device.network_config.adapters, device.network_config.ip_addresses, device.network_config.dns_servers, device.network_config.proxy, device.network_config.dns_cache, device.network_config.arp, device.network_config.routes, device.network_config.mapped_drives) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `adapters` (definition `device.network_config.adapters`) · `arp` (definition `device.network_config.arp`) · `dns_cache` (definition `device.network_config.dns_cache`) · `dns_servers` (definition `device.network_config.dns_servers`) · `ip_addresses` (definition `device.network_config.ip_addresses`) · `mapped_drives` (definition `device.network_config.mapped_drives`) · `proxy` (definition `device.network_config.proxy`) · `routes` (definition `device.network_config.routes`) |
| **Security** | securable `Infrastructure` · operation Read · risk Low · dispatch ReadOnly · approval gate None |
| **Roles** | execute: endpoint-admin, endpoint-operator · author: content-author |
<!-- END GENERATED -->

## How it works

The plugin reports how a device is attached to its network: its adapters, addresses, resolvers, proxy, resolver cache, neighbour (ARP) table and routing table. Every action is one local read with no state, no network traffic and no background collection; the definitions' `gather.ttlSeconds` (30 to 120 seconds) is the time the agent has to answer, not a cache. Each OS answers through its own native interface rather than by parsing command output, with one exception: the Linux resolver cache runs `resolvectl`. Nothing here captures packets or tests connectivity: the plugin says what the host is configured to do, not what the network does.

| Action | Windows | macOS | Linux |
|---|---|---|---|
| `adapters` | `GetAdaptersAddresses`; loopback is left out, tunnel adapters are listed | `getifaddrs` and `SIOCGIFMEDIA`; `lo0` is listed | rtnetlink link dump; `lo` is left out |
| `ip_addresses` | `GetAdaptersAddresses`; each adapter's own first gateway | `getifaddrs` plus the routing-socket default route; one host-wide gateway | rtnetlink address and route dump; one host-wide default gateway |
| `dns_servers` | each adapter's DNS list | SystemConfiguration dynamic store | `nameserver` lines of `/etc/resolv.conf` |
| `proxy` | WinHTTP Internet Explorer settings of each signed-in user, read in that user's session | SystemConfiguration proxy settings (HTTP and PAC only) | `*_proxy` variables in the agent's own environment |
| `dns_cache` | `DnsGetCacheDataTable` | not supported (returns an `unsupported` row) | `resolvectl cache`, else `systemd-resolve --statistics` |
| `arp` | `GetIpNetTable2` | routing-socket neighbour dump | `/proc/net/arp` (IPv4 only) |
| `routes` | `GetIpForwardTable2` | routing-socket `NET_RT_DUMP` | rtnetlink `RTM_GETROUTE` for IPv4 and IPv6 |
| `mapped_drives` | WNet enumeration of each signed-in user's connected drives, read in that user's session | not supported (returns a `drive\|unsupported` row) | not supported (returns a `drive\|unsupported` row) |

Every `adapters` row ends with a `kind` column, a closed vocabulary (`ethernet`, `loopback`, `tunnel`, `vpn`, `ppp`, `virtual`, `other`) taken only from what the OS declares for the interface, never from the adapter's name on Windows or Linux. The two Windows status rows (a failed read and an empty list) carry `-` in that column:

| OS | Where `kind` comes from | Mapping |
|---|---|---|
| Windows | the adapter's ifType | Ethernet and Wi-Fi: `ethernet`; software loopback: `loopback`; tunnel: `tunnel`; PPP: `ppp`; proprietary virtual: `virtual`; any other type: `other`. Windows never answers `vpn`: the adapter record has no field that says so, so a VPN client reads as `tunnel`, `ppp` or `virtual` by how its driver registers. |
| Linux | the rtnetlink driver kind (`IFLA_INFO_KIND`), then the link type | `wireguard`, `xfrm`, `ovpn`, `vti`, `vti6`: `vpn`; `tun`: `tunnel` (a tap device, which carries Ethernet frames, is `virtual`); `gre`, `gretap`, `ip6gre`, `ip6gretap`, `ipip`, `sit`, `ip6tnl`, `vxlan`, `geneve`, `erspan`, `ip6erspan`, `gtp`, `l2tpeth`, `bareudp`: `tunnel`; `ppp`: `ppp`; any other driver kind (`bridge`, `veth`, `vlan`, ...): `virtual`. With no driver kind the link type decides: Ethernet is `ethernet`, loopback `loopback`, PPP `ppp`, the IP tunnel link types `tunnel`, anything else `other`. |
| macOS | the interface type | loopback, PPP, `gif` and `stf` (tunnel), bridge, VLAN and link aggregate (virtual), Ethernet. A tunnel or VPN pseudo device registers as the unnamed other type, so for that one type the kernel's own unit-name family decides: `utun` is `tunnel`, `ipsec` is `vpn`. An interface with no link-layer entry is `other`. |

The loopback row set differs by OS and is not aligned: Windows and Linux leave loopback out, macOS lists `lo0` with kind `loopback`. On Windows a tunnel adapter's addresses and resolvers also appear in `ip_addresses` and `dns_servers`. The Linux `status` of a device in `IF_OPER_UNKNOWN` (tun, tap, WireGuard) is `up` when both `IFF_UP` and `IFF_LOWER_UP` are set and `down` otherwise; every other known operational state reads `down`, and `unknown` appears only when the kernel sends no operational state.

On Windows `proxy` and `mapped_drives` answer one signed-in user's setting, so the agent runs them in each signed-in user's session through its user-session bridge (the installer-registered task and helper) with a 30-second limit, and the answer holds one `user` row, one `session` row and that user's rows per signed-in session; `session_user` limits the call to one account. When nobody is signed in, or the task is absent, the call is answered `status|not_reachable` (see Caveat 2). `mapped_drives` reads the user's connected drives with `WNetOpenEnumW` and `WNetEnumResourceW` and stops at 256 rows; the plugin reads no registry key for it. The WNet enumeration has no time limit of its own: a read that does not return is answered `status|timeout` and the helper then leaves. On Windows `adapters`, `ip_addresses` and `dns_servers` share one adapter-list read, made inside the agent core and bounded at 5 seconds (see Result status). `arp` and `routes` each stop at 20,000 rows so a very large or forged table cannot grow a response without bound. `routes` reports the configured table (IPv4 and IPv6 together, with destination prefix, gateway, interface, metric, table, route type and origin), not the host's own addresses, and only after per-OS filtering described under Caveat 5. A read that fails or is cut short is reported through the result status, never as an empty success.

```mermaid
flowchart LR
  OP["Operator or workflow"] --> SRV["Server: authz Infrastructure.Read"]
  SRV -- "gRPC mTLS" --> HOST["Agent plugin host"] --> EX["network_config.execute"]
  EX --> WIN["Windows leg: IP Helper, WinHTTP, dnsapi"]
  EX --> MAC["macOS leg: getifaddrs, routing-socket sysctl, SystemConfiguration"]
  EX --> LIN["Linux leg: rtnetlink, resolv.conf, resolvectl, proc net arp"]
  WIN --> ROWS["Rows and typed result status"]
  MAC --> ROWS
  LIN --> ROWS
  ROWS --> RS[("ResponseStore")] --> API["REST /api/responses"]
```

### What you can decide with it

| Question | Action | How to read it, and what it cannot tell you |
|---|---|---|
| Is this device sending all its traffic through a VPN? | `routes` | Look at the default routes (`prefix_len` 0, destination `0.0.0.0` or `::`) and at the split-default pair `0.0.0.0/1` and `128.0.0.0/1` (IPv6 `::/1` and `8000::/1`) that many VPN clients install. A default or split-default route whose `interface` is the VPN adapter means a full tunnel; routes for specific networks via the VPN with a different default means a split tunnel. The table lists routes, it does not work out which route wins for a destination, and on Linux the policy rules that steer traffic between tables are not read. |
| Is there an unexpected default route (a second gateway, a hijacked path)? | `routes` | Count the rows with `prefix_len` 0 per `family` and compare `gateway`, `interface` and `metric`. Windows and Linux give a metric; macOS has none and lists interface-scoped defaults (such as one per VPN tunnel) as ordinary rows. |
| Which networks go via which gateway? | `routes` | Non-default rows with a `gateway` are routed hops; a `gateway` of `-` is directly attached. `origin` says who installed the route, with a different vocabulary per OS (Caveat 5). |
| What are this device's addresses, MACs and link state? | `adapters`, `ip_addresses` | Per adapter. Loopback is skipped on Windows and Linux; tunnel adapters are listed with their `kind`, and a Windows hardware address that is not exactly six bytes reads `-`; see Caveat 2. |
| Which adapters are tunnels or VPNs? | `adapters` | The `kind` column: `tunnel`, `vpn`, `ppp` or `virtual`. It says how the OS declares the interface, not whether traffic is encrypted or which service owns it; Windows never answers `vpn`, so a Windows VPN client appears as `tunnel`, `ppp` or `virtual` and `routes` is the place to see whether traffic goes through it. |
| Which resolvers does it use? | `dns_servers` | Windows: per adapter. macOS: the dynamic store. Linux: only what `/etc/resolv.conf` lists, which on a host that runs a local resolver stub is the stub address, not the upstream servers. |
| Does it use a proxy? | `proxy` | Windows reports each signed-in user's own Internet Explorer setting, one set of rows per user; a user who is not signed in is not read. macOS reports HTTP and PAC only, Linux reports only variables the agent process inherited. A result of `none` is not a statement about any user's browser, and `unavailable` means the read itself failed. |
| Which network drives does a user have connected? | `mapped_drives` | Windows only, for each signed-in user: the drive letter, the remote UNC path and the provider. `drive\|none` means that user has no connected drive; a user who is not signed in answers `not_reachable`, which is not the same answer. |
| Who is on the local subnet? | `arp` | A cache of recently seen neighbours, not a scan. Linux shows IPv4 only; macOS rows have no interface name. |
| What names has the host resolved lately? | `dns_cache` | Windows and Linux only. An empty cache is not the same as "no lookups". |

### Diagrams

#### routes, by OS

```mermaid
flowchart TD
  R["routes"] --> OS{"Which OS?"}
  OS -- "Linux" --> L["One RTM_GETROUTE dump over rtnetlink, IPv4 and IPv6"]
  OS -- "macOS" --> M["One NET_RT_DUMP sysctl, bounded to 64 MiB"]
  OS -- "Windows" --> W["GetIpForwardTable2, IPv4 and IPv6"]
  L --> FL["Drop local table, cloned and host-local route types"]
  M --> FM["Drop neighbour, cloned, multicast, broadcast and own-address entries"]
  W --> FW["Drop the host's own, broadcast and multicast prefixes"]
  FL --> CAP["Stop at 20,000 routes"]
  FM --> CAP
  FW --> CAP
  CAP --> ST{"Table read in full?"}
  ST -- "yes" --> OK["OK, full"]
  ST -- "partly" --> CO["CONSTRAINED, partial, with a reason token"]
  ST -- "not at all" --> UN["UNAVAILABLE, partial, with a reason token"]
```

The three OS legs end in the same decision. A table that was read but cut short or reduced (row cap, a malformed record, a multipath route shown by its first hop only) is `CONSTRAINED`; a table that could not be read, or whose dump failed before any route was decoded, is `UNAVAILABLE`; only a complete read is `OK`, and then zero rows is a genuinely empty table. An exception inside a leg is reported with return code 1.

#### Gateway meaning in `ip_addresses`

| OS | Where `gateway` comes from | Consequence |
|---|---|---|
| Windows | each adapter's own first gateway | a multi-homed host can show a different gateway on each adapter |
| macOS | one system default gateway, resolved once | the same value is repeated on every row |
| Linux | one main-table default gateway, resolved once | the same value is repeated on every row |

On macOS and Linux a host with several default routes still shows a single gateway here; `routes` is the action that shows all of them.

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `adapters` | ✅ supported · rung 1 · GetAdaptersAddresses | ✅ supported · rung 1 · getifaddrs + SIOCGIFMEDIA | ✅ supported · rung 1 · rtnetlink (RTM_GETLINK) |
| `arp` | ✅ supported · rung 1 · GetIpNetTable2 | 🟡 constrained · rung 1 · PF_ROUTE sysctl RTF_LLINFO | 🟡 constrained · rung 1 · /proc/net/arp |
| `dns_cache` | ✅ supported · rung 1 · DnsGetCacheDataTable (dnsapi.dll) | ⛔ unsupported | 🟡 constrained · rung 2 · resolvectl via direct-argv runner |
| `dns_servers` | ✅ supported · rung 1 · GetAdaptersAddresses | ✅ supported · rung 1 · SCDynamicStore | ✅ supported · rung 1 · /etc/resolv.conf read |
| `ip_addresses` | ✅ supported · rung 1 · GetAdaptersAddresses | ✅ supported · rung 1 · getifaddrs + PF_ROUTE sysctl | ✅ supported · rung 1 · rtnetlink (RTM_GETADDR/RTM_GETROUTE) |
| `mapped_drives` | ✅ supported · rung 1 · user_session_bridge+wnet_enum | ⛔ unsupported | ⛔ unsupported |
| `proxy` | ✅ supported · rung 1 · user_session_bridge+winhttp_ie_proxy_config | 🟡 constrained · rung 1 · SCDynamicStoreCopyProxies | 🟡 constrained · rung 1 · environment variables |
| `routes` | 🟡 constrained · rung 1 · GetIpForwardTable2 | 🟡 constrained · rung 1 · PF_ROUTE sysctl NET_RT_DUMP | 🟡 constrained · rung 1 · rtnetlink RTM_GETROUTE (AF_UNSPEC) |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`arp` / macOS** — ip and mac only; the interface name and static/dynamic type are not carried by the RTF_LLINFO dump and are emitted as '-'
- **`arp` / Linux** — IPv4 ARP entries only; /proc/net/arp carries no IPv6 neighbours (they live in the RTM_GETNEIGH table), and non-Ethernet or incomplete entries are not reported
- **`dns_cache` / Linux** — falls back to systemd-resolve statistics, or reports unavailable, when resolvectl is absent
- **`mapped_drives` / Windows** — runs in each signed-in user's session; not_reachable when nobody is signed in or the installer task is absent; answers that user's setting
- **`proxy` / Windows** — runs in each signed-in user's session; not_reachable when nobody is signed in or the installer task is absent; answers that user's setting
- **`proxy` / macOS** — reports the HTTP proxy and PAC URL, checking the primary network service first and then each scoped per-interface service; HTTPS/SOCKS/FTP proxies are not reported, so a host configured with only those reads as none
- **`proxy` / Linux** — reads the *_proxy variables from the agent process's own environment only; a system-wide, desktop-session or package-manager proxy the agent did not inherit is not reported
- **`routes` / Windows** — IPv4 and IPv6; the host's own and broadcast addresses (Protocol Local, full-length prefix) and the multicast prefixes are not reported, connected-subnet routes are; the metric is the route metric alone, without the interface metric
- **`routes` / macOS** — IPv4 and IPv6; macOS has no route metric or table id, so those fields are '-', and the origin is only the RTF_STATIC bit (static, which also covers connected-interface routes), else RTF_DYNAMIC/RTF_MODIFIED (dynamic), else other; entries flagged as neighbour (RTF_LLINFO), cloned, multicast, broadcast or own-address (RTF_LOCAL) are not reported (the limited-broadcast 255.255.255.255/32 route carries none of those flags and is); interface-scoped routes (RTF_IFSCOPE) are listed like any other
- **`routes` / Linux** — main and custom routing tables, IPv4 and IPv6; the local table, cloned entries and host-local route types are not reported; a multipath route reports its first nexthop only and an `ip nexthop` object route carries no resolved gateway (both flagged in the result status)
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | agent service account (LocalSystem today, #1442) | **None.** Every leg is a native Win32 read API; none requires elevation. | 2026-09-07 on bare metal as `SYSTEM`; `routes` 2026-10-03 on bare metal as `SYSTEM` | no dedicated `PERMISSION_DENIED` path: a failed API call returns `rc=1` (the adapter-list calls also declare `UNAVAILABLE`/`PARTIAL` `network_config:adapter_list:win32_<code>`), with an in-band error row for `adapters` and no rows for `ip_addresses` and `dns_servers`, or `GetIpNetTable2 failed (rc=N)` (arp); `routes` instead returns `rc=0` with `UNAVAILABLE`/`PARTIAL` `network_config:routes_table_unavailable` |
| macOS | agent daemon, root (no `_yuzu` account yet, #1455) | **None.** `getifaddrs`, `ioctl(SIOCGIFMEDIA)`, routing-socket sysctl reads and `SCDynamicStore` reads all work unprivileged. | 2026-09-07 as an unprivileged user (euid 501), below the agent's actual root runtime; `routes` 2026-10-03, also euid 501 | `UNAVAILABLE`/`PARTIAL` with a named provenance (for example `network_config:getifaddrs_failed`, `network_config:pf_route_arp_sysctl_failed`, `network_config:pf_route_dump_failed`) |
| Linux | agent's own unprivileged account (`yuzu-agent` on the packaged unit) | **None** for adapters, ip_addresses, dns_servers, proxy, arp and routes (native reads only). `dns_cache` runs `resolvectl` or `systemd-resolve` through the bounded direct-argv runner (no elevation needed, but the tool must be present). | 2026-09-06 in a container as euid 0 (root), more privileged than the agent's real runtime; `routes` 2026-10-03, also euid 0 (an `RTM_GETROUTE` dump is an unprivileged read by design, but it was not measured below root) | `UNAVAILABLE`/`PARTIAL` with a named provenance (for example `network_config:resolv_conf_unreadable`, `network_config:proc_net_arp_unreadable`, `network_config:rtnetlink_routes_dump_incomplete`) |

The two Windows session actions run as each signed-in user inside the session helper, not as the agent service account, so they read that user's own setting and need no grant beyond being signed in.

Binaries and subprocesses: only the Linux `dns_cache` leg spawns a process, `resolvectl cache` falling back to `systemd-resolve --statistics`, both through the bounded direct-argv runner with no `/bin/sh` (`do_dns_cache`). No other action on any OS spawns a process, `routes` included. Sockets used: a raw `AF_NETLINK` socket (Linux adapters, ip_addresses, routes), a throwaway `AF_INET` datagram socket for `ioctl(SIOCGIFMEDIA)` and a routing-socket sysctl (macOS adapters, ip_addresses, arp, routes). No outbound network traffic on any leg; every read is local to the host.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
| Definition | Parameter | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|---|
| `device.network_config.mapped_drives` | `session_user` | string | no | - | - | Reach only the signed-in account with this name, as the device names it (usually DOMAIN\name), compared without regard to ASCII case. Omit to reach every active session, so the answer holds one set of rows per signed-in user. An account that is not signed in is answered status\|not_reachable. |
| `device.network_config.proxy` | `session_user` | string | no | - | - | Windows only: reach only the signed-in account with this name, as the device names it (usually DOMAIN\name), compared without regard to ASCII case. Omit to reach every active session, so the answer holds one set of rows per signed-in user. An account that is not signed in is answered status\|not_reachable. Linux and macOS read the agent's own view and ignore it. |
<!-- END GENERATED -->

### Outputs

Pipe-delimited rows via `write_output()`. `adapters`/`ip_addresses`/`dns_servers`/`arp`/`routes` each emit one
row per record under a single literal-prefix discriminator. `proxy` and `dns_cache` do **not** — see
their own notes below the field tables. Every free-text field of the `adapters`, `ip_addresses`,
`dns_servers`, `arp` and `dns_cache` rows takes the shared row escape (`|` becomes `\|`, CR and LF become a space,
interior backslashes are kept and a trailing backslash becomes `/`), so an adapter, interface or cache name cannot
add a column or forge a row. `-` marks a value the leg could not resolve; it never means
zero, and it is not used as a "no rows" sentinel (a leg that finds nothing on `adapters`/
`ip_addresses`/`dns_servers`/`arp`/`routes` simply emits zero rows, which is itself a legitimate host state
distinguished from failure by the typed result status).

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`device.network_config.adapters` — `name|mac|speed_mbps|status|kind`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `name` | string | - | Windows, Linux, macOS | `en0` | Adapter's OS-reported display name (Windows friendly name; Linux/macOS kernel interface name). A '\|' in the name is written as `\\|` and CR or LF as a space, so the name cannot add a column. Values: free text. |
| `mac` | string | - | Windows, Linux, macOS | `00:00:5e:00:53:04` | Adapter's MAC address, colon-separated hex, or '-' when the leg could not resolve one: loopback and tunnel/utun interfaces, and on Windows any hardware address whose length is not exactly six bytes. |
| `speed_mbps` | int64 | - | Windows, Linux, macOS | `1000` | Link speed reported by the OS, in megabits per second; 0 when unknown, inactive, or not applicable (loopback/tunnel). Values: integer Mbps, 0 for unknown/inactive (Linux/macOS); Windows emits the unclamped TransmitLinkSpeed sentinel (18446744073709) instead of 0 when the adapter reports no known speed — see Caveats. |
| `status` | string | - | Windows, Linux, macOS | `up` | Adapter link state. Windows/Linux report the OS's OPERATIONAL state (IfOperStatus / IFLA_OPERSTATE); macOS reports the ADMINISTRATIVE IFF_UP flag instead, so a cable-unplugged Mac NIC can read 'up' where Windows/Linux would read 'down'. A Linux interface in IF_OPER_UNKNOWN (tun, tap, WireGuard) reads 'up' when both IFF_UP and IFF_LOWER_UP are set and 'down' otherwise. Values: up, down (Windows, macOS); up, down, unknown (Linux, when the kernel omits IFLA_OPERSTATE). |
| `kind` | string | - | Windows, Linux, macOS | `tunnel` | What the OS declares the adapter to be, from its interface type or driver family and never from its name on Windows or Linux. Windows maps the ifType (Ethernet and Wi-Fi: ethernet; loopback; tunnel; ppp; virtual) and never answers vpn, so a VPN client reads as tunnel, ppp or virtual by how its driver registers. Linux maps the rtnetlink driver kind (wireguard, xfrm, ovpn, vti: vpn; tun, gre, ipip, sit, vxlan, geneve and the other encapsulations: tunnel, a tap device virtual; ppp; any other driver kind: virtual) and, with no driver kind, the link type. macOS maps the interface type (if_data ifi_type: a bridge, VLAN or link aggregate is virtual) and, for the unnamed IFT_OTHER type, the kernel's unit-name family (utun: tunnel, ipsec: vpn). The two Windows status rows (a failed read and an empty list) carry '-' in this column. Values: ethernet, loopback, tunnel, vpn, ppp, virtual, other. |

**`device.network_config.arp` — `interface|ip_address|mac_address|entry_type`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `interface` | string | - | Windows, Linux, macOS | `Ethernet` | Owning network interface name; always '-' on macOS, where the PF_ROUTE RTF_LLINFO dump carries no interface field. A '\|' in an interface name is written as `\\|` and CR or LF as a space, so the name cannot add a column. Values: interface name, or '-' (macOS, always). |
| `ip_address` | string | - | Windows, Linux, macOS | `203.0.113.61` | Neighbour's IPv4 or IPv6 address. Values: IPv4 or IPv6 literal. |
| `mac_address` | string | - | Windows, Linux, macOS | `00:00:5e:00:53:0f` | Neighbour's MAC address, colon-separated hex; '-' for a Windows entry with no resolved hardware address yet (incomplete). Linux drops all-zero-MAC rows rather than emitting '-'. Values: colon-separated hex, or '-' (Windows incomplete entries only). |
| `entry_type` | string | - | Windows, Linux, macOS | `dynamic` | Static/dynamic/incomplete classification; always '-' on macOS, where the PF_ROUTE RTF_LLINFO dump carries no such distinction. Values: static, dynamic, incomplete (Windows only); static, dynamic (Linux); '-' (macOS, always). |

**`device.network_config.dns_cache` — `name|record_type|ttl`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `name` | string | - | Windows | `windowsupdate.microsoft.com` | Resolved DNS name of the cached entry; a '\|' in it is written as `\\|` and CR or LF as a space. Populated only on Windows — Linux emits opaque, unparsed resolvectl/systemd-resolve text under a different row shape, and macOS never populates this action at all. See Caveats. Values: free text (FQDN or reverse-lookup name). |
| `record_type` | string | - | Windows | `PTR` | DNS resource-record type of the cached entry, decoded from DnsGetCacheDataTable's wType. Populated only on Windows; an unrecognised wType value reports 'unknown'. Values: A, AAAA, CNAME, PTR, MX, SRV, unknown. |
| `ttl` | int32 | - | Windows | `0` | Always the literal 0 — the Windows leg does not decode a real time-to-live from DnsGetCacheDataTable's cache entry structure, so this is not a measured value. |

**`device.network_config.dns_servers` — `adapter|server|type`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `adapter` | string | - | Windows, Linux, macOS | `system` | Adapter owning this resolver on Windows; Linux and macOS report the system-wide resolver list under the literal value 'system' (resolv.conf and SCDynamicStore are not per-adapter). A '\|' in a Windows adapter name is written as `\\|` and CR or LF as a space, so the name cannot add a column. Values: adapter name (Windows), or the literal 'system' (Linux, macOS). |
| `server` | string | - | Windows, Linux, macOS | `192.0.2.100` | Configured DNS server address. Values: IPv4 or IPv6 literal. |
| `type` | string | - | Windows, Linux, macOS | `IPv4` | Address family of the server value. Values: IPv4, IPv6. |

**`device.network_config.ip_addresses` — `adapter|address|prefix_length|gateway`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `adapter` | string | - | Windows, Linux, macOS | `en0` | Adapter name the address belongs to (same name as the adapters action's name field). A '\|' in the name is written as `\\|` and CR or LF as a space, so the name cannot add a column. Values: free text. |
| `address` | string | - | Windows, Linux, macOS | `203.0.113.131` | IPv4 or IPv6 unicast address assigned to the adapter; an IPv6 link-local zone suffix ('%ifname') is stripped on macOS. Values: IPv4 or IPv6 literal. |
| `prefix_length` | int32 | - | Windows, Linux, macOS | `24` | CIDR prefix length of the address's subnet. Values: integer, 0-32 (IPv4) or 0-128 (IPv6). |
| `gateway` | string | - | Windows, Linux, macOS | `203.0.113.1` | Default gateway address for this row. Windows resolves it per-adapter (FirstGatewayAddress); Linux/macOS resolve a single system-wide default gateway and repeat it on every row. Values: IPv4 literal, or '-' when none or unresolved. |

**`device.network_config.mapped_drives` — `user|session|local|remote|provider|status`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `user` | string | - | Windows | `CORP\alice` | The account of each session the call reached, one user row per session, written by the agent and never by the plugin; the session row after it names the session and the rows after that are that session's answer. Values: account name (usually DOMAIN\name). |
| `session` | int64 | - | Windows | `2` | The id of the session named by the user row before it. Values: integer. |
| `local` | string | - | Windows | `Z:` | The local drive name of a drive\|<local>\|<remote>\|<provider> row, or '-' for a connection with no drive letter. The rows drive\|none (no connected drive), drive\|unavailable\|<token> (the read failed; token is windows:wnet:open_failed or windows:wnet:enum_failed) and drive\|unsupported\|<reason> (Linux and macOS) carry no further columns. Values: a drive letter and colon such as Z:, or '-'. |
| `remote` | string | - | Windows | `\\fileserver\projects` | The remote path the drive is connected to, as the user connected it; a pipe, CR or LF in it is escaped, and a trailing backslash is shown as '/'. Values: UNC path, free text. |
| `provider` | string | - | Windows | `Microsoft Windows Network` | The name of the network provider that holds the connection, or '-' when the OS gave none. Values: free text. |
| `status` | string | - | Windows | `not_reachable` | Present only when a session could not be answered: not_reachable (nobody signed in, or the installer task is absent), busy (four calls already run on that helper, try again later), or timeout (the call was sent and its time ran out). Values: not_reachable, busy, timeout. |

**`device.network_config.proxy` — `user|session|status|proxy_type|proxy_address|bypass`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `user` | string | - | Windows | `CORP\alice` | The account of each session the call reached, one user row per session, written by the agent and never by the plugin; the session row after it names the session and the rows after that are that session's answer. Windows only. Values: account name (usually DOMAIN\name). |
| `session` | int64 | - | Windows | `2` | The id of the session named by the user row before it. Windows only. Values: integer. |
| `status` | string | - | Windows | `not_reachable` | Present only when a session could not be answered: not_reachable (nobody signed in, or the installer task is absent), busy (four calls already run on that helper, try again later), or timeout (the call was sent and its time ran out). Windows only. Values: not_reachable, busy, timeout. |
| `proxy_type` | string | - | Windows, Linux, macOS | `auto_detect` | Proxy mode. Windows and macOS emit a normalized type; Linux instead emits the literal environment-variable name it read (e.g. 'http_proxy', 'HTTPS_PROXY'), and can emit several proxy_type/proxy_address row pairs in one response if more than one variable is set — see Caveats. Values: none, http, pac, auto_detect, unavailable (Windows; unavailable means WinHttpGetIEProxyConfigForCurrentUser failed, with the typed status UNAVAILABLE/PARTIAL and provenance windows:winhttp:ie_proxy_config_failed); none, http, pac (macOS); none, or a literal *_proxy/ALL_PROXY variable name (Linux). |
| `proxy_address` | string | - | Windows, Linux, macOS | `not observed in the captured samples — omitted whenever proxy_type is none or auto_detect` | The proxy host:port (http), the PAC URL (pac), or the environment-variable value (Linux), credential-scrubbed and fail-closed: when the value contains any '@', everything up to the last '@' is replaced by REDACTED@ before the row leaves the endpoint (so a scheme or an earlier entry of a Windows proxy list is dropped too). Row is omitted entirely when proxy_type is none/auto_detect. Values: 'host:port', or 'REDACTED@host:port' when the configured value carried userinfo. |
| `bypass` | string | - | Windows, Linux, macOS | `*.local,169.254/16` | Comma-separated proxy-exception/bypass list; the row is omitted entirely when the list is empty. Values: comma-separated free text. |

**`device.network_config.routes` — `family|destination|prefix_len|gateway|interface|metric|table|route_type|origin`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `family` | string | - | Windows, Linux, macOS | `ipv4` | Address family of the route. Values: ipv4, ipv6. |
| `destination` | string | - | Windows, Linux, macOS | `192.0.2.0` | Destination network address; the default route is 0.0.0.0 or ::. Values: IPv4 or IPv6 literal. |
| `prefix_len` | int32 | - | Windows, Linux, macOS | `24` | Destination prefix length in bits; 0 is the default route, 32 or 128 a host route. Values: 0-32 (ipv4), 0-128 (ipv6). |
| `gateway` | string | - | Windows, Linux, macOS | `192.0.2.1` | Next-hop address; '-' when the route is on-link (directly attached). Linux reports 'nhid:<n>' for a route that references an `ip nexthop` object whose gateway is not resolved, and the first nexthop's gateway for a multipath route. Values: IPv4 or IPv6 literal, 'nhid:<n>' (Linux only), or '-'. |
| `interface` | string | - | Windows, Linux, macOS | `eth0` | Outgoing interface name; '-' when the interface index no longer resolves on Linux and macOS (or, for a Linux blackhole/unreachable/prohibit/throw route or an `ip nexthop` object route, when the route carries none); Windows renders `if<index>` when the alias lookup fails. Values: interface name, `if<index>` (Windows), or '-'. |
| `metric` | string | - | Windows, Linux, macOS | `100` | Route metric (the Linux priority; the Windows route metric, without the interface metric); '-' on macOS, which has no route metric. Values: decimal integer, or '-' (macOS, always). |
| `table` | string | - | Windows, Linux, macOS | `main` | Linux routing table; '-' on Windows and macOS, which have a single table. Values: main, default, or a decimal table id (Linux); '-' (Windows, macOS). |
| `route_type` | string | - | Windows, Linux, macOS | `unicast` | Kind of route. Values: unicast, blackhole, unreachable, prohibit, throw, nat, xresolve, or type<N> for an unknown Linux rtm_type (Linux); unicast, blackhole, reject (macOS); unicast (Windows, always). |
| `origin` | string | - | Windows, Linux, macOS | `kernel` | Who installed the route. Linux: the rtm_protocol name (kernel, boot, static, dhcp, ra, bgp, ospf, ...) or proto<N>. Windows: the NL_ROUTE_PROTOCOL name (local, netmgmt, dhcp, ...) or proto<N>. macOS: static when the kernel set RTF_STATIC (the kernel sets it on connected-interface routes too, which Linux calls kernel and Windows calls local), dynamic for RTF_DYNAMIC or RTF_MODIFIED, else other (the routing socket carries no protocol field). Values: protocol name, or proto<N>. |
<!-- END GENERATED -->

**`proxy` — not one row per record.** Each configured value is its own row: `proxy_type|<value>`,
`proxy_address|<value>` (omitted when there is no proxy), and `bypass|<value>` (omitted when the
list is empty). Windows/macOS emit at most one `proxy_type`/`proxy_address` pair; Linux can emit
several — see Caveats. On Windows each signed-in user's rows follow that user's `user` and `session`
rows, and a failed `WinHttpGetIEProxyConfigForCurrentUser` call is the single row
`proxy_type|unavailable` with the typed status below, never `proxy_type|none`.

| Field | Type | Values | Available | Example |
|---|---|---|---|---|
| `proxy_type` | string | `none` `http` `pac` `auto_detect` `unavailable` (W); `none` `http` `pac` (M); `none`, or a literal `*_proxy`/`ALL_PROXY` variable name (L) | W, M, L | `auto_detect` |
| `proxy_address` | string | `host:port`, a PAC URL, or the raw env-var value (L) | W, M, L | not observed in the captured samples — omitted whenever `proxy_type` is `none`/`auto_detect` |
| `bypass` | string | comma-separated free text | W, M, L | `*.local,169.254/16` |

**`mapped_drives` — one row per connected drive.** `drive|<local>|<remote>|<provider>`, preceded on Windows by
the agent's `user` and `session` rows for each signed-in user. A missing local name (a connection with no
drive letter) or provider is `-`; every field takes the shared row escape (`|` becomes `\|`, CR and LF become
a space, interior backslashes are kept and a trailing backslash becomes `/`). Sentinel rows: `drive|none`
(the user has no connected drive), `drive|unavailable|<token>` (the read failed; the token is
`windows:wnet:open_failed` or `windows:wnet:enum_failed`) and `drive|unsupported|<reason>` (Linux and macOS).

| Field | Type | Values | Available | Example |
|---|---|---|---|---|
| `local` | string | a drive letter and colon, or `-` | W only | `Z:` |
| `remote` | string | the UNC path as the user connected it | W only | `\\fileserver\projects` |
| `provider` | string | the network provider's name, or `-` | W only | `Microsoft Windows Network` |

**`dns_cache` — no shared row shape across platforms.** Windows: `cache_entry|name|record_type|0|` (the literal `0` is a hardcoded placeholder, not a real TTL, and the trailing field is always empty; `do_dns_cache`). Linux (`resolvectl` path): `cache_entry|<raw resolvectl line>`, one opaque field, not split into name, type and TTL. Linux (`systemd-resolve` fallback): `dns_stats|<raw statistics line>`, a different discriminator entirely. Every platform also has sentinel rows: `dns_cache|empty` (Windows, zero entries), `dns_cache|not_available|<reason>` (Windows and Linux, tool missing or query failed; both declare the result status `UNAVAILABLE`, see Result status), `dns_cache|unsupported|<reason>` (macOS, always). The three schema-mapped fields below apply to the Windows structured row only.

| Field | Type | Values | Available | Example |
|---|---|---|---|---|
| `name` | string | free text (FQDN or reverse-lookup name) | W only | `windowsupdate.microsoft.com` |
| `record_type` | enum | `A` `AAAA` `CNAME` `PTR` `MX` `SRV` `unknown` | W only | `PTR` |
| `ttl` | int | literal `0` | W only | `0` |

### Result status

Read the table by its first column. `OK` means the read was complete, and then zero rows is a real empty answer. `CONSTRAINED` means rows were returned but the read was cut short or reduced, with the reason in the provenance column. `UNAVAILABLE` means the source could not be read at all. Every non-`OK` status here is `PARTIAL`, and only actions that set a status appear below.

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `OK` (derived from `UNDECLARED`) | — | — | clean read on any action/OS not listed below |
| `CONSTRAINED` / `PARTIAL` | partial | `network_config:rtnetlink_link_dump_incomplete` | Linux `adapters`, rtnetlink dump incomplete |
| `UNAVAILABLE` / `PARTIAL` | partial | `network_config:getifaddrs_failed` | macOS `adapters`/`ip_addresses`, `getifaddrs()` failed |
| `CONSTRAINED` / `PARTIAL` | partial | `network_config:rtnetlink_dump_incomplete` / `network_config:default_gateway_unresolved_nexthop` | Linux `ip_addresses`, link/addr/route dump incomplete, or a main-table default route in an unresolvable nexthop form |
| `CONSTRAINED` / `PARTIAL` | partial | `network_config:pf_route_default_dump_incomplete` | macOS `ip_addresses`, PF_ROUTE default-route sysctl truncated or failed |
| `UNAVAILABLE` / `PARTIAL` | partial | `network_config:resolv_conf_unreadable` | Linux `dns_servers`, `/etc/resolv.conf` unreadable |
| `UNAVAILABLE` / `PARTIAL` | partial | `network_config:dynamic_store_unavailable` / `network_config:no_systemconfiguration` | macOS `dns_servers`, SCDynamicStore session failed, or built without the SystemConfiguration framework |
| `UNAVAILABLE` / `PARTIAL` | partial | `network_config:proxy_copy_failed` / `network_config:no_systemconfiguration` | macOS `proxy`, `SCDynamicStoreCopyProxies` failed, or built without SystemConfiguration |
| `UNAVAILABLE` / `PARTIAL` (rc 1) | partial | `windows:winhttp:ie_proxy_config_failed` | Windows `proxy`, `WinHttpGetIEProxyConfigForCurrentUser` failed for that user; the row is `proxy_type\|unavailable` |
| `UNAVAILABLE` / `PARTIAL` (rc 1) | partial | `windows:wnet:open_failed` / `windows:wnet:enum_failed` | Windows `mapped_drives`, `WNetOpenEnumW` failed, or `WNetEnumResourceW` failed part-way (or one entry was larger than the 16 KiB buffer); the row is `drive\|unavailable\|<token>` and no drive row is written |
| `CONSTRAINED` / `PARTIAL` | partial | `windows:wnet:row_cap` | Windows `mapped_drives`, the user has more than 256 connected drives; the first 256 are reported |
| `UNAVAILABLE` / `PARTIAL` | partial | `network_config:no_resolver_cache_tool` | Linux `dns_cache`, neither `resolvectl` nor `systemd-resolve` available/usable |
| `UNAVAILABLE` / `PARTIAL` | partial | `network_config:dns_cache:dnsapi_missing` / `network_config:dns_cache:export_missing` / `network_config:dns_cache:query_failed` | Windows `dns_cache`, `dnsapi.dll` could not be loaded, it has no `DnsGetCacheDataTable` export, or the call failed; the row is `dns_cache\|not_available\|<reason>` and the return code is 0 |
| — (forwarded) | — | — | Linux `dns_cache`, a `resolvectl`/`systemd-resolve` subprocess failure is forwarded via `yuzu::agent::forward_runner_failure` (its own CONSTRAINED/UNAVAILABLE classification; not independently verified here — see Caveats) |
| `CONSTRAINED`/`UNAVAILABLE` / `PARTIAL` | partial | `network_config:arp_row_cap_reached`, `network_config:proc_net_arp_unreadable`, `network_config:proc_net_arp_read_error` | Linux `arp`, 20k-row cap hit, or `/proc/net/arp` unreadable/errored |
| `CONSTRAINED`/`UNAVAILABLE` / `PARTIAL` | partial | `network_config:pf_route_arp_sysctl_failed`, `network_config:pf_route_arp_truncated`, `network_config:arp_row_cap_reached` | macOS `arp`, PF_ROUTE ARP sysctl failed/truncated, or 20k-row cap hit |
| `CONSTRAINED` / `PARTIAL` | partial | `network_config:arp_row_cap_reached` | Windows `arp`, 20k-row cap hit |
| `UNAVAILABLE` / `PARTIAL` (rc 1) | partial | `network_config:adapter_list:win32_<code>` | Windows `adapters`, `ip_addresses`, `dns_servers`, the adapter-list read completed but the OS refused it with that Win32 error (the code is also in one agent log warning). `adapters` writes its error row, the other two write no rows |
| `CONSTRAINED` / `PARTIAL` (rc 1) | partial | `network_config:adapter_list:deadline_exceeded` / `network_config:adapter_list:call_in_progress` / `network_config:adapter_list:abandoned_call_pending` | Windows `adapters`, `ip_addresses`, `dns_servers`, the adapter-list read did not complete: no answer within its 5 s limit (or it could not be started), another read still in progress, or an earlier read that passed the limit has still not returned. `adapters` writes its error row, the other two write no rows |
| `CONSTRAINED` / `PARTIAL` | partial | `network_config:routes_row_cap_reached` | `routes` on any OS, the 20k-row cap was hit; the first 20,000 routes are reported, the table is longer |
| `CONSTRAINED` / `PARTIAL` | partial | `network_config:rtnetlink_routes_dump_incomplete` | Linux `routes`, the RTM_GETROUTE dump did not complete (error, truncation, foreign-datagram flood, timeout, the kernel aborting it with an errno in the closing NLMSG_DONE, or the kernel flagging that the table changed during the read — NLM_F_DUMP_INTR, so rows may repeat or be missing); the rows decoded so far are reported |
| `UNAVAILABLE` / `PARTIAL` | partial | `network_config:rtnetlink_routes_dump_incomplete` | Linux `routes`, the dump failed before any route was decoded — no rows, never an empty table |
| `CONSTRAINED` / `PARTIAL` | partial | `network_config:routes_multipath_first_nexthop_only` / `network_config:routes_nexthop_object_unresolved` | Linux `routes`, at least one multipath route reported only its first nexthop, or an `ip nexthop` object route has no resolved gateway (reported as `nhid:<n>`) |
| `UNAVAILABLE` / `PARTIAL` | partial | `network_config:pf_route_dump_failed` / `network_config:pf_route_dump_too_large` | macOS `routes`, the NET_RT_DUMP sysctl failed, or the table exceeded the 64 MiB read bound |
| `CONSTRAINED` / `PARTIAL` | partial | `network_config:pf_route_dump_truncated` | macOS `routes`, a record header was malformed (the parse stops there, later routes are not reported) or a record had a non-contiguous netmask or an undecodable address (that route is skipped, the rest are reported) |
| `UNAVAILABLE` / `PARTIAL` | partial | `network_config:routes_table_unavailable` | Windows `routes`, `GetIpForwardTable2` failed |
| `CONSTRAINED` / `PARTIAL` | partial | `network_config:routes_row_unformattable` | Windows `routes`, a route's destination could not be rendered and was left out |
| `CONSTRAINED` / `PARTIAL` (rc 1) | partial | `network_config:routes_internal_error` | `routes` on any OS, an exception escaped a leg (e.g. an allocation failure); an `error\|routes: internal error` row is written |
| `UNAVAILABLE` / `PARTIAL` | partial | `subprocess_runner:spawn_error` | Linux `dns_cache`, the `resolvectl`/`systemd-resolve` child process could not be spawned at all |
| `CONSTRAINED` / `PARTIAL` | partial | `subprocess_runner:deadline` | Linux `dns_cache`, the runner's deadline elapsed while `resolvectl`/`systemd-resolve` was still running, and it was killed |
| `CONSTRAINED` / `PARTIAL` | partial | `subprocess_runner:cancelled` | Linux `dns_cache`, the `resolvectl`/`systemd-resolve` run was cancelled before it finished |
| `CONSTRAINED` / `PARTIAL` | partial | `subprocess_runner:signaled` | Linux `dns_cache`, the `resolvectl`/`systemd-resolve` child was killed by a signal rather than exiting cleanly |
| `OK` / `PARTIAL` | partial | `subprocess_runner:line_limit` | Linux `dns_cache`, the runner capped `resolvectl`/`systemd-resolve` output at its line limit and killed the still-producing child — a deliberate bounded stop, not a failure |

Windows sets a typed status on `proxy` only when the WinHTTP call failed, on `dns_cache` only when the read could not run, and on `adapters`, `ip_addresses` and `dns_servers` only when the adapter-list read did not complete or the OS refused it (the refusal also returns `rc=1`; see Privileges above). `mapped_drives` sets its own (open or enumeration failure, row cap). `arp` and `routes` set their own (`arp`: row-cap `CONSTRAINED`; `routes`: row cap, an unavailable table, an unformattable row). No action on any OS sets `PERMISSION_DENIED`: a refused read surfaces as `UNAVAILABLE` or `CONSTRAINED` with a named reason, or as an in-band error row.

### Where the data goes

- **Instruction result.** Rows travel over the agent's mTLS gRPC channel as the command response and land in the ResponseStore, queryable at `/api/responses/{id}`.
- **Device page "Get live info".** `ip_addresses`, `arp`, `dns_cache` and `adapters` back four of the live-snapshot cards (`device.live.netconfig` "Adapters & IP", `device.live.arp` "ARP", `device.live.dns_cache` "DNS cache", `device.live.adapters` "Network adapters"), dispatched through the shared "Get live info" chokepoint; the REST route and the MCP tool serve the same four (`kind=netconfig`, `arp`, `dns_cache`, `adapters`) behind a global `Infrastructure:Read` grant. This dispatch is deliberately untracked (no ExecutionTracker row, not in the executions drawer) because it fires one query per card on every click.
- **Daily-sync device_ci source (ADR-0016).** `adapters` is one of the four plugin reads (`hardware`, `device_identity`, `os_info`, `network_config`) the `device_ci` daily-sync source invokes in process to build the device's configuration-item record; its MAC addresses are deduped and sorted, and the first becomes the record's primary MAC. The source splits each row on an unescaped pipe, so an escaped pipe in an adapter name shifts no column, and it does not read the `kind` column. A Windows tunnel adapter whose hardware address is exactly six bytes counts in the MAC roll-up (an all-zero address is dropped); a Windows hardware address of any other length reads `-` and does not. A MAC address is device-identifying data, so this source is in the GDPR personal-data and behavioural-PII tier of the daily-sync routed concern. A failed `adapters` read (a non-zero return code or a truncated capture) aborts the whole sync cycle rather than syncing a partial record.
- **Not consumed by** Echo, DEX or Prometheus metrics.
- **Sensitivity.** `adapters` rows carry the host's own MAC addresses, and `arp` rows carry the MAC and IP address of every other device currently seen on the local subnet: device-identifying data by another route. `routes` rows carry the host's routing topology (internal networks, and the next-hop addresses and interface names of VPN and internal gateways), which is infrastructure detail rather than personal data. `ip_addresses` and `dns_servers` rows carry only this host's own address and resolver configuration. `dns_cache` entries can include hostnames of other devices the host has contacted (for example the names of phones or workstations on the LAN), which is potentially device-identifying. `proxy` and `mapped_drives` rows on Windows name the user: each user's rows follow a `user` row carrying the account name, so a result is personal data about that user, held under the normal read permission. `mapped_drives` rows carry remote UNC paths, which are share names a user chose and can name internal servers and projects. `proxy` rows otherwise carry network configuration only: the `proxy_address` value is credential-scrubbed on every OS and fails closed: when the value contains any `@`, everything up to the LAST `@` is replaced by `REDACTED@` (the scheme, the host of any earlier entry in a Windows proxy list, and a path `@` in a PAC URL are over-redacted on purpose), and a value with no `@` is otherwise reported with the shared row escape (`|` becomes `\|`, CR and LF become a space, interior backslashes are kept and a trailing backslash becomes `/`); the proxy host and port themselves are reported as configured. A decoy `@` in a proxy path makes the whole value read `REDACTED@<tail>`. Only `user:password@` userinfo is scrubbed: a secret in a PAC URL query string or path, or in a `bypass` / `no_proxy` value, is NOT removed (`bypass` values get the row escape only).
- **Siblings:** `echo` has its own ARP collector that enumerates Windows ARP independently for the Echo capture surface; it is not a consumer of this plugin's `arp` action. `network_diag` covers listening ports and active connections, a distinct surface from this plugin's adapter, address, DNS and ARP inventory.
- **MCP / REST.** Discover: `discover_plugins` (summary), then `yuzu://plugin-docs` (this page as data), then `discover_instructions` or `get_definition("device.network_config.arp")`. Run: `execute_instruction {definition_id, parameters}`. Read: `/api/responses/{id}`, or the device page's "Get live info" snapshot for `ip_addresses`, `arp` and `dns_cache`.

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Windows 10.0.26300 x86_64 · bare-metal · 2026-12-19 · interactive user (elevated; addresses, MACs and DNS servers redacted) · leg-hash 665a4c04db08

```
== action=adapters
adapter|Ethernet 4|00:00:5e:00:53:01|18446744073709|down|ethernet
adapter|Tailscale|-|100000|up|virtual
adapter|Ethernet 3|00:00:5e:00:53:02|1000|up|ethernet
adapter|Wi-Fi 2|00:00:5e:00:53:03|18446744073709|down|ethernet
adapter|Local Area Connection* 3|00:00:5e:00:53:04|18446744073709|down|ethernet
adapter|Local Area Connection* 4|00:00:5e:00:53:05|18446744073709|down|ethernet
adapter|Bluetooth Network Connection|00:00:5e:00:53:06|3|down|ethernet
adapter|vEthernet (WSL (Hyper-V firewall))|00:00:5e:00:53:07|10000|up|ethernet
[result_status] UNDECLARED / UNKNOWN

== action=ip_addresses
ip|Ethernet 4|fe80::200:5eff:fe00:5301|64|-
ip|Ethernet 4|169.254.167.91|16|-
ip|Tailscale|fd7a:115c:a1e0::20|128|-
ip|Tailscale|fe80::200:5eff:fe00:5302|64|-
ip|Tailscale|100.64.0.1|32|-
ip|Ethernet 3|fe80::200:5eff:fe00:5303|64|192.0.2.2
ip|Ethernet 3|192.0.2.3|24|192.0.2.2
ip|Wi-Fi 2|fe80::200:5eff:fe00:5304|64|-
ip|Wi-Fi 2|169.254.148.147|16|-
ip|Local Area Connection* 3|fe80::200:5eff:fe00:5305|64|-
ip|Local Area Connection* 3|169.254.37.192|16|-
ip|Local Area Connection* 4|fe80::200:5eff:fe00:5306|64|-
… 12 of 17 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=dns_servers
dns|Ethernet 4|192.0.2.5|IPv4
dns|Ethernet 4|192.0.2.6|IPv4
dns|Tailscale|fec0:0:0:ffff::1|IPv6
dns|Tailscale|fec0:0:0:ffff::2|IPv6
dns|Tailscale|fec0:0:0:ffff::3|IPv6
dns|Ethernet 3|192.0.2.7|IPv4
dns|Ethernet 3|192.0.2.8|IPv4
dns|Wi-Fi 2|fec0:0:0:ffff::1|IPv6
dns|Wi-Fi 2|fec0:0:0:ffff::2|IPv6
dns|Wi-Fi 2|fec0:0:0:ffff::3|IPv6
dns|Local Area Connection* 3|fec0:0:0:ffff::1|IPv6
dns|Local Area Connection* 3|fec0:0:0:ffff::2|IPv6
… 12 of 22 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=proxy
status|not_reachable
[result_status] UNAVAILABLE / PARTIAL / bridge:no_backend
[rc] 1

== action=dns_cache
dns_cache|not_available|query failed
[result_status] UNAVAILABLE / PARTIAL / network_config:dns_cache:query_failed

== action=arp
arp|Loopback Pseudo-Interface 1|224.0.0.22|-|static
arp|Loopback Pseudo-Interface 1|239.255.255.250|-|static
arp|Tailscale|100.100.100.100|-|incomplete
arp|Tailscale|169.254.83.107|-|dynamic
arp|Tailscale|169.254.169.254|-|incomplete
arp|Tailscale|224.0.0.22|-|static
arp|Tailscale|224.0.0.251|-|static
arp|Tailscale|239.255.255.250|-|static
arp|Ethernet 3|169.254.83.107|00:00:00:00:00:00|incomplete
arp|Ethernet 3|169.254.255.255|00:00:00:00:00:00|incomplete
arp|Ethernet 3|192.0.2.2|00:00:5e:00:53:08|dynamic
arp|Ethernet 3|192.0.2.9|00:00:5e:00:53:09|dynamic
… 12 of 149 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=routes
route|ipv4|0.0.0.0|0|192.0.2.2|Ethernet 3|0|-|unicast|netmgmt
route|ipv4|100.64.0.17|32|-|Tailscale|0|-|unicast|netmgmt
route|ipv4|100.100.100.100|32|-|Tailscale|0|-|unicast|netmgmt
route|ipv4|100.64.0.18|32|-|Tailscale|0|-|unicast|netmgmt
route|ipv4|100.64.0.19|32|-|Tailscale|0|-|unicast|netmgmt
route|ipv4|100.64.0.20|32|-|Tailscale|0|-|unicast|netmgmt
route|ipv4|127.0.0.0|8|-|Loopback Pseudo-Interface 1|256|-|unicast|local
route|ipv4|192.0.2.21|20|-|vEthernet (WSL (Hyper-V firewall))|256|-|unicast|local
route|ipv4|192.0.2.22|24|-|Ethernet 3|256|-|unicast|local
route|ipv6|fd7a:115c:a1e0::|48|fd7a:115c:a1e0::53|Tailscale|0|-|unicast|netmgmt
route|ipv6|fd7a:115c:a1e0::53|128|-|Tailscale|0|-|unicast|netmgmt
route|ipv6|fe80::|64|-|Ethernet 3|256|-|unicast|local
… 12 of 18 rows shown
[result_status] OK / FULL

== action=mapped_drives
status|not_reachable
[result_status] UNAVAILABLE / PARTIAL / bridge:no_backend
[rc] 1
```

**macOS** — captured: macos macOS 27.2.1 arm64 · bare-metal · 2026-12-19 · euid 501 (addresses redacted) · leg-hash 665a4c04db08

```
== action=adapters
adapter|lo0|-|0|up|loopback
adapter|gif0|-|0|down|tunnel
adapter|stf0|-|0|down|tunnel
adapter|anpi3|00:00:5e:00:53:01|0|up|ethernet
adapter|anpi0|00:00:5e:00:53:02|0|up|ethernet
adapter|anpi1|00:00:5e:00:53:03|0|up|ethernet
adapter|en0|00:00:5e:00:53:04|1000|up|ethernet
adapter|en5|00:00:5e:00:53:05|0|up|ethernet
adapter|en6|00:00:5e:00:53:06|0|up|ethernet
adapter|en7|00:00:5e:00:53:07|0|up|ethernet
adapter|en2|00:00:5e:00:53:08|0|up|ethernet
adapter|en3|00:00:5e:00:53:09|0|up|ethernet
… 12 of 32 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=ip_addresses
ip|en0|203.0.113.66|24|203.0.113.1
ip|en0|fe80::200:5eff:fe00:5380|64|203.0.113.1
ip|awdl0|fe80::200:5eff:fe00:5381|64|203.0.113.1
ip|llw0|fe80::200:5eff:fe00:5381|64|203.0.113.1
ip|utun0|fe80::200:5eff:fe00:5382|64|203.0.113.1
ip|utun1|fe80::200:5eff:fe00:5383|64|203.0.113.1
ip|utun2|fe80::200:5eff:fe00:5384|64|203.0.113.1
ip|utun3|fe80::200:5eff:fe00:5385|64|203.0.113.1
ip|bridge100|198.51.100.2|24|203.0.113.1
ip|bridge100|fe80::200:5eff:fe00:5386|64|203.0.113.1
ip|bridge100|2001:db8:1::1|64|203.0.113.1
ip|bridge101|192.0.2.2|24|203.0.113.1
… 12 of 19 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=dns_servers
dns|system|100.100.100.100|IPv4
dns|system|fd7a:115c:a1e0::53|IPv6
dns|system|192.0.2.100|IPv4
dns|system|192.0.2.101|IPv4
[result_status] UNDECLARED / UNKNOWN

== action=proxy
bypass|*.local,169.254/16
proxy_type|none
[result_status] UNDECLARED / UNKNOWN

== action=dns_cache
dns_cache|unsupported|macOS does not expose DNS resolver cache contents
[result_status] UNDECLARED / UNKNOWN

== action=arp
[result_status] UNDECLARED / UNKNOWN

== action=routes
route|ipv4|0.0.0.0|0|203.0.113.1|en0|-|-|unicast|static
route|ipv4|0.0.0.0|0|-|bridge100|-|-|unicast|static
route|ipv4|0.0.0.0|0|-|bridge101|-|-|unicast|static
route|ipv4|0.0.0.0|0|-|utun7|-|-|unicast|static
route|ipv4|192.0.2.0|24|-|bridge101|-|-|unicast|other
route|ipv4|198.51.100.0|24|-|bridge100|-|-|unicast|other
route|ipv4|100.64.0.0|10|-|utun7|-|-|unicast|static
route|ipv4|100.100.100.100|32|-|utun7|-|-|unicast|static
route|ipv4|127.0.0.0|8|127.0.0.1|lo0|-|-|unicast|static
route|ipv4|169.254.0.0|16|-|en0|-|-|unicast|static
route|ipv4|203.0.113.0|24|-|en0|-|-|unicast|static
route|ipv4|203.0.113.1|32|-|en0|-|-|unicast|static
… 12 of 37 rows shown
[result_status] OK / FULL
```

**Linux** — captured: linux Ubuntu 26.04.1 LTS x86_64 · vm · 2026-12-19 · euid 0 (root; addresses and MACs redacted) · leg-hash 665a4c04db08

```
== action=adapters
adapter|eth0|00:00:5e:00:53:01|10000|up|ethernet
adapter|docker0|00:00:5e:00:53:02|10000|up|virtual
adapter|veth561966e|00:00:5e:00:53:03|10000|up|virtual
adapter|vh173|00:00:5e:00:53:04|10000|up|virtual
[result_status] UNDECLARED / UNKNOWN

== action=ip_addresses
ip|eth0|192.0.2.1|20|192.0.2.2
ip|docker0|192.0.2.3|16|192.0.2.2
ip|vh173|192.0.2.4|30|192.0.2.2
ip|eth0|fe80::200:5eff:fe00:5301|64|192.0.2.2
ip|docker0|fe80::200:5eff:fe00:5302|64|192.0.2.2
ip|veth561966e|fe80::200:5eff:fe00:5303|64|192.0.2.2
ip|vh173|fe80::200:5eff:fe00:5304|64|192.0.2.2
[result_status] UNDECLARED / UNKNOWN

== action=dns_servers
dns|system|192.0.2.5|IPv4
[result_status] UNDECLARED / UNKNOWN

== action=proxy
proxy_type|none
[result_status] UNDECLARED / UNKNOWN

== action=dns_cache
dns_cache|not_available|no systemd-resolved
[result_status] UNAVAILABLE / PARTIAL / network_config:no_resolver_cache_tool

== action=arp
arp|docker0|192.0.2.6|00:00:5e:00:53:05|dynamic
arp|eth0|192.0.2.2|00:00:5e:00:53:06|dynamic
arp|vh173|192.0.2.7|00:00:5e:00:53:07|dynamic
arp|docker0|192.0.2.8|00:00:5e:00:53:08|dynamic
arp|docker0|192.0.2.9|00:00:5e:00:53:09|dynamic
[result_status] UNDECLARED / UNKNOWN

== action=routes
route|ipv4|0.0.0.0|0|192.0.2.2|eth0|0|main|unicast|kernel
route|ipv4|192.0.2.10|30|-|vh173|0|main|unicast|kernel
route|ipv4|192.0.2.11|16|-|docker0|0|main|unicast|kernel
route|ipv4|192.0.2.12|20|-|eth0|0|main|unicast|kernel
route|ipv6|fe80::|64|-|eth0|256|main|unicast|kernel
route|ipv6|fe80::|64|-|docker0|256|main|unicast|kernel
route|ipv6|fe80::|64|-|veth561966e|256|main|unicast|kernel
route|ipv6|fe80::|64|-|vh173|256|main|unicast|kernel
[result_status] OK / FULL

== action=mapped_drives
drive|unsupported|mapped drives are read on Windows only
[result_status] UNDECLARED / UNKNOWN
```
<!-- END GENERATED -->

The Linux `arp` block shows zero rows with no `[not captured]` or `[rc]` marker: a genuinely empty `/proc/net/arp` table on this container host, not a capture failure.

## Caveats and known gaps

1. **Windows `speed_mbps` is not clamped for an unknown-speed adapter.** `TransmitLinkSpeed` is divided by 1,000,000 with no sentinel check (`windows_adapter_rows`); when the API reports its "unknown speed" value (`ULONG64_MAX`) the row shows `18446744073709` instead of `0`, as on four of the eight adapters in the Windows sample (`Ethernet 4`, `Wi-Fi 2`, `Local Area Connection* 3`, `Local Area Connection* 4`). Any consumer treating `speed_mbps` as a real figure must guard against that value.
2. **Each action sees less than its name suggests.** On Windows `adapters`, `ip_addresses` and `dns_servers` skip loopback and list tunnel adapters, and `proxy` returns each signed-in user's own setting, not the agent account's. On Linux `dns_servers` reads only `/etc/resolv.conf` and `proxy` only the agent's inherited environment, so a resolver or proxy managed elsewhere is not reported. On Windows `proxy` and `mapped_drives` run in a signed-in user's session, so an unattended device (nobody signed in, or the installer-registered task or helper absent) answers `status|not_reachable` and no `proxy_*` or `drive` row exists: a policy or bundle step that reads them there reads `not_reachable`, which is unknown, not evidence of "no proxy" or "no mapped drives", and a compliance rule must treat it as unevaluated. Linux and macOS never answer `not_reachable` here: `proxy` reads the agent's own environment or the system store, and `mapped_drives` answers `drive|unsupported`.
3. **Some row shapes differ by platform and are not normalised.** `dns_cache` has no shared shape (a structured `name|type|0|` row on Windows, one raw line under `cache_entry|` or a `dns_stats|` line on Linux, an `unsupported` row on macOS), so a consumer that parses `cache_entry|` as name, type and TTL everywhere will misparse Linux. Linux `proxy_type` is the raw environment-variable name (`http_proxy`, `HTTPS_PROXY`, ...) and can appear several times in one response, where Windows and macOS emit `none`, `http`, `pac` or `auto_detect` once. `ip_addresses.gateway` is per adapter on Windows but one host-wide value repeated on every row on macOS and Linux.
4. **The `adapters` loopback asymmetry is deliberate; do not "align" it.** Windows and Linux leave loopback out, while macOS reports `lo0` as a real adapter with kind `loopback`. Changing either side silently alters what the fleet reports.
5. **`routes` is the configured table, filtered differently on each OS.** Linux reports the main and custom tables but drops the local table, cloned entries and local, broadcast, anycast and multicast route types, shows only the first nexthop of a multipath route, and shows an `ip nexthop`-object route's gateway as `nhid:<n>` (the last two are flagged in the result status). macOS has no metric or table id (both `-`), calls a route `static` whenever the kernel sets `RTF_STATIC` (which includes connected-interface routes that Linux calls `kernel` and Windows `local`), lists interface-scoped routes like any other, and drops the entries the kernel flags as neighbour, cloned, multicast, broadcast or own-address (the filter is flag-based, so an ordinary host route such as `255.255.255.255/32` can still appear). Windows reports the route metric alone (the interface metric Windows adds when ranking routes is not shown) and drops the host's own, broadcast and multicast prefixes while keeping connected-subnet routes, so a cross-OS comparison must not assume the same filter or the same `origin` vocabulary.

## Troubleshooting

| Token or status | What it means | What to do |
|---|---|---|
| `status\|not_reachable` | Windows: nobody is signed in, or the installer task is absent | Sign a user in, or reinstall the agent package so the task and helper exist; the call answers per signed-in user |
| `status\|busy` | four calls already run on that user's helper | Try again later |
| `status\|timeout` | the call was sent and its 30 seconds ran out | Try again; if it repeats for one user, check that user's session is responsive |
| `windows:winhttp:ie_proxy_config_failed` | `WinHttpGetIEProxyConfigForCurrentUser` failed for that user; the agent log has one warning with the Win32 error | Read the error in the log; the row is `proxy_type\|unavailable`, never `none` |
| `windows:wnet:open_failed` | `WNetOpenEnumW` failed; the agent log has one warning with the Win32 error | Read the error in the log |
| `windows:wnet:enum_failed` | `WNetEnumResourceW` failed part-way, or one connection entry was larger than the 16 KiB buffer | Read the error in the log; no drive row is written, so the answer is never a short list read as complete |
| `windows:wnet:row_cap` | the user has more than 256 connected drives | The first 256 are reported; the rest are not read |
| `network_config:adapter_list:win32_<code>` | the Windows adapter-list read completed but the OS refused it with that Win32 error | Look up the code; `adapters` writes `adapter\|Error enumerating adapters\|-\|0\|unknown\|-` and returns 1, `ip_addresses` and `dns_servers` write no rows |
| `network_config:dns_cache:dnsapi_missing` / `:export_missing` / `:query_failed` | Windows `dns_cache` could not load `dnsapi.dll`, found no `DnsGetCacheDataTable` export, or the call failed | The row is `dns_cache\|not_available\|<reason>`; an unavailable status is not an empty cache |

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/network_config/src/network_config_netlink.hpp` · `agents/plugins/network_config/src/network_config_parsers.hpp` · `agents/plugins/network_config/src/network_config_plugin.cpp` · `agents/plugins/network_config/src/network_config_routes_ifname.hpp` · `agents/plugins/network_config/src/network_config_routes_legs.hpp` · `agents/plugins/network_config/src/network_config_routes_linux.cpp` · `agents/plugins/network_config/src/network_config_routes_macos.cpp` · `agents/plugins/network_config/src/network_config_routes_parsers.hpp` · `agents/plugins/network_config/src/network_config_routes_win.cpp`
- Definitions: `content/definitions/network_config.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_c.hpp`
- Tests: `tests/test_network_config_routes_definition.py` · `tests/unit/test_network_config_local_dispatcher.cpp` · `tests/unit/test_network_config_parsers.cpp` · `tests/unit/test_network_config_routes.cpp`
- Privilege row: `docs/agent-privilege-model.md`
<!-- END GENERATED -->
