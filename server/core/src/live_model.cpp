/// @file live_model.cpp
/// PURE live-read model: the kind table and the plugin-output parsers. See live_model.hpp.

#include "live_model.hpp"

#include "result_parsing.hpp" // find_unescaped_pipe / unescape_pipes (escape-aware split, #7040); header-only and pure

#include <algorithm>
#include <cctype>
#include <unordered_map>
#include <utility>

namespace yuzu::server::live {

namespace {

struct KindEntry {
    const char* token; ///< the allowlist token callers send as `kind`
    LiveKind kind;
};

// The ONE kind table. Order is the dashboard's historical order. The rows flagged rest_v1 are
// the REST and MCP subset.
const std::vector<KindEntry>& kind_table() {
    static const std::vector<KindEntry> kTable = [] {
        std::vector<KindEntry> t;
        const auto add = [&t](const char* token, LiveKind k) {
            t.push_back(KindEntry{token, std::move(k)});
        };
        LiveKind uptime{"os_info", "uptime", "Uptime", "device.live.uptime"};
        uptime.rest_v1 = true;
        add("uptime", std::move(uptime));
        LiveKind processes{"processes", "list_hashed", "Running processes",
                           "device.live.processes"};
        processes.rest_v1 = true;
        // list_hashed hashes every running image under the plugin's own 120 s action budget
        // (kActionBudget in agents/plugins/processes/src/processes_plugin.cpp), above the 25 s poll.
        processes.slow = true;
        add("processes", std::move(processes));
        // tree + hash; joins live connections by pid (Windows)
        LiveKind process_tree{"processes", "list_tree", "Processes", "device.live.process_tree",
                              "network_diag", "connections"};
        // list_tree hashes every image under the same 120 s kActionBudget as list_hashed
        // (processes_plugin.cpp do_list_tree), so its retry hints are the slow price.
        process_tree.slow = true;
        // Served on REST and MCP (the last of the 22): the tree is the primary read and the
        // connections (`plugin2`/`action2`) are a SECOND command of the same request, joined by pid
        // only where the agent reports a pid (see `plan_process_tree_connections`).
        process_tree.rest_v1 = true;
        // A busy host runs thousands of processes; 2000 nodes (about 200 bytes each) fit the MCP
        // 1 MiB device-output cap with room to spare and keep the answer well under the transport's
        // practical size. The output schema's maxItems mirrors it (a test pins that).
        process_tree.mcp_max_rows = 2000;
        add("process_tree", std::move(process_tree));
        // services/list: the wire row differs per OS, so the columns come from `os_shapes` and a
        // render needs the device OS (resolve_kind_for_os); it never guesses. The agent writes the
        // free-text cells RAW (agents/plugins/services/src/services_plugin.cpp: the Windows display
        // name and the Linux description can hold a pipe), so `escaped_rows` stays false and each
        // shape carries an absorb rule that keeps the cells after the free text in their columns:
        //   windows `svc|name|display|status|startup`  display_name absorbs, status and startup anchored
        //   linux   `svc|name|status|description`      description (last) absorbs
        //   darwin  `svc|label|pid|last_exit_status|startup`  label absorbs (it carries no pipe, so
        //           this only catches a malformed row; the other three are numbers or a closed word)
        // macOS `last_exit_status` is launchctl's LAST EXIT code, never a run state: whether a job is
        // running is `pid != "-"`, and the API never derives running or stopped from either (the
        // dashboard's count of "run" in the status stays, unchanged, for the dashboard). An older
        // macOS agent wrote four fields (no startup): the row is padded and startup reads empty.
        // The macOS agent caps the list at 512 rows and then writes the sentinel
        // `svc|__truncated__|-|<total>|-`, reported as a note with no `truncated` flag (the list is
        // incomplete, as for hw_drivers). A Windows SCM-open failure writes nothing, and every device
        // has services, so no data row stays a device_error. slow: see RETRY CLASS below.
        // mcp_max_rows 1000: Windows lists about 200 to 450, macOS is capped at 512 by the agent, a
        // Linux server about 300 to 700 units under `--all`; a longer Linux list is cut and flagged
        // `truncated` (REST serves up to 20000). Raising it also raises the output schema's base
        // `rows` bound and adds a branch for each kind that stays at 1000.
        LiveKind services{"services", "list", "Services", "device.live.services", "", "", "svc", {}};
        services.os_shapes = {
            {"windows", {"name", "display_name", "status", "startup"}, 1, 2},
            {"linux", {"name", "status", "description"}, 2, 0},
            {"darwin", {"label", "pid", "last_exit_status", "startup"}, 0, 3}};
        services.status_rows = {{{0, "__truncated__", true}}};
        services.slow = true;
        services.rest_v1 = true;
        add("services", std::move(services));
        // The next six kinds (users, netconfig, arp, dns_cache, listening, connections) have their own
        // typed parsers and renderers on the dashboard (device_routes.cpp tests the kind token BEFORE
        // the generic branch), and ALSO declare `row_prefix` and `columns` here so the REST and MCP
        // surfaces render them through the shared generic builder. The two paths read the same wire
        // text; neither changes the other. The grant each needs is its catalogue pair's own securable
        // (decided by the dispatch chokepoint, never here): UserManagement:Read for `users`,
        // Infrastructure:Read for the rest. Cells are the device's text, never redacted here: the data
        // class of each kind (account names and remote hosts, resolved DNS names, remote endpoints,
        // neighbour MACs, SSID and BSSID) is stated in the manual and the OpenAPI text.
        //
        // NO-OUTPUT RULE: `no_output_is_normal` marks the kinds whose plugin leg writes no line at all
        // on a healthy empty device (see its comment in live_model.hpp). Evidence per kind is the
        // producing plugin source named beside the row.
        // users/logged_on: Linux utmp, macOS `who` and Windows WTS write one `user|` row per session
        // and nothing else (users_plugin.cpp do_logged_on), so nobody logged on is zero lines. The
        // second column is the remote host on Linux and macOS and the DOMAIN (or `local`) on Windows, hence
        // `host_or_domain`. Free text is written raw (no safe_output_field), so `escaped_rows` stays
        // false: a Linux user or host string can hold a pipe, so the host cell absorbs surplus cells and
        // the last two (logon_type, session) are anchored from the row end, which keeps a hostile
        // ut_host or ut_user from moving a cell into logon_type or session (the user and host
        // cells themselves can still be split wrongly). A silently failed read (Linux nothing,
        // macOS `who` runner failure forwarded with rc 0) also reads as 200 count 0.
        LiveKind users{"users", "logged_on", "Logged-in users", "device.live.users", "", "",
                       "user", {"user", "host_or_domain", "logon_type", "session"}};
        users.empty_is_normal = true;
        users.no_output_is_normal = true;
        users.absorb_column = 1; // host_or_domain
        users.absorb_tail = 2;   // logon_type, session
        users.mcp_max_rows = 256; // a Windows RDS host can hold hundreds of sessions
        users.rest_v1 = true;
        add("users", std::move(users));
        // network_config/ip_addresses: `ip|adapter|address|prefix_len|gateway`, one row per ADDRESS
        // (a container host multiplies them, hence the 1000 cap). Linux and macOS repeat the host
        // default gateway on every row (or `-`); Windows gives the adapter's first gateway. A table
        // with no address (a bare network namespace; loopback is excluded) writes nothing, and a
        // failed read declares itself through `result_status` (CONSTRAINED or UNAVAILABLE) with the
        // rows it has.
        LiveKind netconfig{"network_config", "ip_addresses", "Adapters & IP", "device.live.netconfig",
                           "", "", "ip", {"adapter", "address", "prefix_len", "gateway"}};
        netconfig.escaped_rows = true; // the adapter name is written through row_field
        netconfig.empty_is_normal = true;
        netconfig.no_output_is_normal = true;
        netconfig.rest_v1 = true;
        add("netconfig", std::move(netconfig));
        // network_config/arp: `arp|iface|ip|mac|type`. A failed read writes `error|...` as the FIRST
        // line (a device_error before any parsing, live_read_poll.cpp), so an empty table with no
        // error is the only zero-line case. Windows lists IPv4 and IPv6 neighbours including
        // incomplete ones (mac `-`); Linux reads /proc/net/arp (IPv4, resolved entries); macOS gives
        // `-` for iface and type. Third-party addresses: neighbour MACs and IPs on the local network.
        LiveKind arp{"network_config", "arp", "ARP", "device.live.arp", "", "", "arp",
                     {"iface", "ip", "mac", "type"}};
        arp.escaped_rows = true; // the interface name is written through row_field
        arp.empty_is_normal = true;
        arp.no_output_is_normal = true;
        arp.rest_v1 = true;
        add("arp", std::move(arp));
        // network_config/dns_cache: Windows `cache_entry|name|type|0|` (the literal 0 and the empty
        // fourth cell are placeholders; parse_generic_rows trims them to the two columns; the name is
        // written through row_field, so a pipe in it stays in its cell), always at least one line
        // (`dns_cache|empty` or `dns_cache|not_available|...` are sentinels outside the `cache_entry`
        // prefix, so they surface as raw rows and notes with count 0). A Windows read that could not run
        // (dnsapi.dll or its export missing, the query failing) writes `dns_cache|not_available|<reason>`
        // AND declares `result_status` unavailable, as the Linux leg does when no resolver cache tool
        // exists: a 200 count 0 whose status says "could not read". A Linux line is
        // `cache_entry|<resolvectl line>` (one cell, the name column; record_type is then empty).
        // KNOWN AGENT-SIDE DEFECTS, not fixed here (ledger residuals): (1) on the one host observed (systemd 259) the
        // Linux leg runs `resolvectl cache`, which is not a verb ("Unknown command verb"), and the
        // fallback `systemd-resolve --statistics` no longer exists, so the leg ends in the UNAVAILABLE
        // sentinel `dns_cache|not_available|no systemd-resolved`: the answer is 200 count 0 with
        // `result_status` unavailable and that line in the notes: a 200 count 0 that a caller reading
        // `result_status` first is told is "could not read" (a test pins it), NOT a 502; (2) a Linux
        // host where only `systemd-resolve --statistics` works writes `dns_stats|...` lines with no
        // status: a 200 count 0 with the statistics in the notes and `result_status` undeclared, which
        // carries no signal beyond the notes themselves (a test pins it, a ledger residual); (3) macOS
        // cannot expose the cache at all and answers `dns_cache|unsupported|...` with status OK, so a
        // macOS answer is 200 count 0 with the sentinel in the notes and an undeclared status. All
        // three are documented, not hidden; none is a device_error.
        // slow: two 15 s tools on Linux and an undeadlined `DnsGetCacheDataTable` on Windows.
        LiveKind dns_cache{"network_config", "dns_cache", "DNS cache", "device.live.dns_cache", "", "",
                           "cache_entry", {"name", "record_type"}};
        dns_cache.escaped_rows = true; // the cached name is written through row_field
        dns_cache.empty_is_normal = true;
        dns_cache.slow = true;
        dns_cache.rest_v1 = true;
        add("dns_cache", std::move(dns_cache));
        // network_diag: no status line, no `error|` line and no typed status on any path
        // (network_diag_plugin.cpp), so an empty socket table and a failed read are both zero lines.
        // TCP only. Windows reads IPv4 only; Linux adds IPv6 but writes the address as RAW hex (a
        // 32-character string, not text); macOS writes `*` for a wildcard listener. KNOWN AGENT-SIDE
        // DEFECT (ledger residual): the fifth column is the owning PID on Windows and macOS but the
        // socket INODE on Linux (`pid_or_inode`); it is never a PID there. Remote endpoints in
        // `connections` are behavioural data.
        LiveKind listening{"network_diag", "listening", "Listening ports", "device.live.listening",
                           "", "", "listen", {"proto", "address", "port", "pid_or_inode"}};
        listening.empty_is_normal = true;
        listening.no_output_is_normal = true;
        listening.rest_v1 = true;
        add("listening", std::move(listening));
        LiveKind connections{"network_diag", "connections", "Active connections",
                             "device.live.connections", "", "", "conn",
                             {"proto", "local_address", "local_port", "remote_address", "remote_port",
                              "pid_or_inode"}};
        connections.empty_is_normal = true;
        connections.no_output_is_normal = true;
        connections.rest_v1 = true;
        add("connections", std::move(connections));
        // echo/status: key/value lines (`config|<name>_enabled|true|false|errored`, `config|<name>_rows|N`
        // and about two hundred other lines), not a row table, so it has its own builder
        // (live_result_json.cpp, parse_capture_status) and no `columns`. The JSON reports the agent's
        // real tri-state; the dashboard card keeps showing `errored` as off (its parser reads only
        // `== "true"`), a recorded discrepancy. An old agent that reports no `_enabled` key yields no
        // source, which is a device_error (empty_is_normal stays false). mcp_max_rows 64: the agent
        // reports seventeen sources today.
        LiveKind capture_sources{"echo", "status", "Capture sources", "device.live.capture_sources"};
        capture_sources.mcp_max_rows = 64;
        capture_sources.rest_v1 = true;
        add("capture_sources", std::move(capture_sources));
        // disk_space/free writes exactly one `disk|` row (the platform root volume) or an `error|`
        // line with a non-zero exit, so an answer with no row is never a normal one.
        LiveKind disk{"disk_space", "free", "Disk space", "device.live.disk"};
        disk.mcp_max_rows = 16;
        disk.rest_v1 = true;
        add("disk", std::move(disk));

        // Physical-kit panels. Ten cards surfacing physical-hardware detail, reusing plugin
        // actions that already exist on the agent. Each emits flat
        // `<row_prefix>|field1|field2|...` lines (see the per-kind plugin doc); the generic
        // pipe-row path (parse_generic_rows + render_device_live_generic) drives all ten
        // off the `columns` list rather than a bespoke parser per kind. plugin2/action2 are
        // empty: these kinds have no secondary joined dispatch.
        // The JSON surfaces (rest_v1) report a status row (a placeholder or an "unavailable" marker
        // the plugin writes under the kind's own prefix) as a `notes` entry and not as a data row.
        // `empty_is_normal` is the per-kind answer to "can a healthy device return no data row".
        // Evidence per kind is the producing plugin: hardware/disks, memory and processors write a
        // sentinel row only when the read failed (every device has disks, memory and a CPU), so an
        // answer with no data row stays a `device_error`. mcp_max_rows is the MCP row cap (the output
        // schema's maxItems mirror it): a device has at most a few dozen of each of these.
        // RETRY CLASS (owner decision 2026-11-28): the eight kinds hw_disks, hw_memory,
        // hw_processors, hw_drivers, battery, thermal, smart and volumes are flagged `slow`, with
        // processes and process_tree. They are not slow for one reason. On Windows hw_disks,
        // hw_memory, hw_processors and hw_drivers read through WMI and can take up to 60 s
        // (wmi_bounded's default deadline), above the 25 s poll; smart and volumes (disk_actions)
        // have NO deadline at all (disk_actions_win.cpp banner); battery (GetSystemPowerStatus,
        // CallNtPowerInformation) and thermal (a bounded PDH call) are fast on Windows
        // (power_health_plugin.cpp banner). All eight are priced in the one class so that a single
        // rule covers every hardware and disk read, conservatively (owner decision 2026-11-28).
        // Each retry is a fresh command that executes for real, so a quick-kind hint could land
        // inside a still running first command and park agent pool workers. The slow hint price
        // (120000 ms, mcp_retry.hpp) is a conservative figure above the 60 s WMI bound, NOT a
        // measured budget for these kinds. KNOWN LIMIT: Windows smart and volumes never return if
        // the storage stack wedges, so no hint is fully honest for them. `wifi` and `dns_cache` are
        // slow too, and so is `services` (C2 defaults, not measured); `disk`, `uptime`, `users`,
        // `netconfig`, `arp`, `listening`, `connections`, `adapters` and `capture_sources` are quick.
        LiveKind hw_disks{"hardware", "disks", "Disks", "device.live.hw_disks", "", "",
                          "disk", {"index", "model", "size_gb", "media_type", "interface"}};
        hw_disks.mcp_max_rows = 256;
        // `disk|0|unknown|0|unknown|unknown`: written when no disk could be enumerated.
        hw_disks.status_rows = {{{0, "0", true}, {1, "unknown", true}, {2, "0", true},
                                 {3, "unknown", true}, {4, "unknown", true}}};
        hw_disks.rest_v1 = true;
        hw_disks.slow = true; // see RETRY CLASS above
        add("hw_disks", std::move(hw_disks));
        // These kinds' actions write every free-text field of a row through safe_output_field (a
        // literal pipe becomes `\|`, a backslash is folded to `/`), so they declare `escaped_rows`
        // and are split on an UNESCAPED pipe: hw_memory and hw_processors (the hardware plugin's
        // dimm and cpu rows, #7040), and smart, volumes and thermal (disk_actions' format_smart_row
        // and format_volume_row, power_health's format_thermal_line). Battery has no free text, so
        // it needs no escape. hw_disks and hw_drivers keep the raw split: the hardware plugin writes
        // their model, name and provider text unescaped (hardware_plugin.cpp, disk and driver rows),
        // so a pipe inside such a field still shifts the cells after it, and an escape-aware split
        // would let a field that ends in a backslash swallow the next separator.
        LiveKind hw_memory{"hardware", "memory", "Memory", "device.live.hw_memory", "", "",
                           "dimm", {"slot", "size_mb", "type", "speed_mhz"}};
        hw_memory.escaped_rows = true;
        hw_memory.mcp_max_rows = 256;
        // `dimm|unknown|0|unknown|0|-|-|-` (no module read) and `dimm|total|unknown|unknown|0|-|-|-`
        // (the macOS total could not be read). A `dimm|total|<N>|...` row with a number is data.
        // The status-row signature is content-only: a real DIMM whose DeviceLocator is "unknown",
        // capacity unparseable (0) and type "unknown" is indistinguishable from the sentinel and
        // reads as a status row; hw_memory then answers device_error (accepted LOW, low confidence).
        hw_memory.status_rows = {{{0, "unknown", true}, {1, "0", true}, {2, "unknown", true}},
                                 {{0, "total", true}, {1, "unknown", true}}};
        hw_memory.rest_v1 = true;
        hw_memory.slow = true; // see RETRY CLASS above
        add("hw_memory", std::move(hw_memory));
        LiveKind hw_processors{"hardware", "processors", "Processors", "device.live.hw_processors",
                               "", "", "cpu", {"index", "model", "cores", "threads", "clock_mhz"}};
        hw_processors.escaped_rows = true;
        hw_processors.mcp_max_rows = 256;
        // `cpu|0|unknown|0|0|0|-|-`: written when no processor could be read.
        hw_processors.status_rows = {{{0, "0", true}, {1, "unknown", true}, {2, "0", true},
                                      {3, "0", true}, {4, "0", true}}};
        hw_processors.rest_v1 = true;
        hw_processors.slow = true; // see RETRY CLASS above
        add("hw_processors", std::move(hw_processors));
        // Drivers: Windows and Linux. The plugin answers a sentinel row on macOS (no leg) and on a
        // Linux kernel with no loaded module, so a healthy device can have no data row. A
        // `driver|<N>|__truncated__` row is the plugin's own row-cap marker (Windows, 512 rows):
        // the list is incomplete, and the marker is reported as a note.
        LiveKind hw_drivers{"hardware", "drivers", "Drivers", "device.live.hw_drivers", "", "",
                            "driver", {"index", "name", "version", "date", "provider", "device_class"}};
        hw_drivers.empty_is_normal = true;
        hw_drivers.mcp_max_rows = 1000;
        // Content-only signature, as for hw_memory: a first driver whose name is "unknown" (index 0)
        // reads as the sentinel, so hw_drivers answers 200 with count 0 and that row in the notes
        // (accepted LOW, low confidence).
        hw_drivers.status_rows = {{{0, "0", true}, {1, "unknown", true}},
                                  {{1, "__truncated__", true}}};
        hw_drivers.rest_v1 = true;
        hw_drivers.slow = true; // see RETRY CLASS above
        add("hw_drivers", std::move(hw_drivers));
        // Battery: the plugin always writes at least one row (macOS loops the power sources, Linux the
        // Battery-type supplies, power_health_plugin.cpp); `present` 0 (a desktop, a server, a VM) is a
        // normal answer, reported as a note.
        LiveKind battery{"power_health", "battery", "Battery", "device.live.battery", "", "",
                         "battery",
                         {"present", "state", "percent", "time_to_empty_min", "cycle_count",
                          "health_percent"}};
        battery.empty_is_normal = true;
        battery.mcp_max_rows = 64;
        battery.status_rows = {{{0, "1", false}}};
        battery.rest_v1 = true;
        battery.slow = true; // see RETRY CLASS above
        add("battery", std::move(battery));
        // Thermal: status `ok` rows carry a zone and a temperature; `constrained` (no zone exposed,
        // the normal case on a desktop or a VM) and `unavailable` rows are notes.
        LiveKind thermal{"power_health", "thermal", "Thermal", "device.live.thermal", "", "",
                         "thermal", {"status", "zone_or_detail", "celsius"}};
        thermal.escaped_rows = true; // the zone name is written through safe_output_field
        thermal.empty_is_normal = true;
        thermal.mcp_max_rows = 256;
        thermal.status_rows = {{{0, "ok", false}}};
        thermal.rest_v1 = true;
        thermal.slow = true; // see RETRY CLASS above
        add("thermal", std::move(thermal));
        // SMART: Windows and macOS only. On Linux the plugin answers one placeholder row whose
        // device and model are both `-` and an unavailable status, so an empty data set is a normal
        // answer. The test needs the model column too: a macOS block device that resolved no BSD name
        // is written with device `-` and its real model (disk_actions_macos.cpp), and that is a data
        // row, not a placeholder.
        LiveKind smart{"disk_actions", "smart", "Disk health (SMART)", "device.live.smart", "", "",
                       "smart",
                       {"device", "model", "bus", "media", "health", "pct_used", "spare_pct",
                        "detail"}};
        smart.escaped_rows = true; // device, model and detail go through safe_output_field
        smart.empty_is_normal = true;
        smart.mcp_max_rows = 128; // the Windows probe walks at most 64 physical drives
        smart.status_rows = {{{0, "-", true}, {1, "-", true}}};
        smart.rest_v1 = true;
        smart.slow = true; // see RETRY CLASS above
        add("smart", std::move(smart));
        // Volumes: Windows and macOS only; the Linux placeholder row has volume `-`.
        LiveKind volumes{"disk_actions", "volumes", "Volumes", "device.live.volumes", "", "",
                         "volume", {"volume", "mount_points", "device", "fstype", "total_bytes", "detail"}};
        volumes.escaped_rows = true; // volume, mount points, device, fstype and detail likewise
        volumes.empty_is_normal = true;
        volumes.mcp_max_rows = 256;
        volumes.status_rows = {{{0, "-", true}}};
        volumes.rest_v1 = true;
        volumes.slow = true; // see RETRY CLASS above
        add("volumes", std::move(volumes));
        // Adapters: `adapter|name|mac|speed_mbps|status|kind` on every OS. The name is written
        // through row_field, so `escaped_rows` is true and a pipe in it stays in the name cell. The
        // declared columns are the first four: the kind (the last cell) is not shown on this card, so
        // the generic parser cuts it. Windows writes two status rows, matched on the NAME alone because
        // a Linux tun or wireguard device legitimately reads `-|0|unknown` after its name:
        // `adapter|No adapters found|-|0|unknown|-` (rc 0) and `adapter|Error enumerating adapters|-|0|unknown|-`
        // (rc 1, so a device_failed before parsing). Every reachable device has an adapter, so no data
        // row stays a device_error (this also covers a macOS getifaddrs failure, which writes nothing
        // with rc 0, and a Linux network namespace with only loopback). mcp_max_rows 256: a container
        // host has hundreds of veth devices. SPEED: a Windows adapter with no link reads
        // 18446744073709 in `speed_mbps` (the API's all-ones speed over 10^6, written unchecked by
        // the agent); the server maps exactly that value to 0 (`unknown_speed_column`), as Linux and
        // macOS write unknown. 0 therefore means "no speed known" on every OS (owner ruling, X1).
        LiveKind adapters{"network_config", "adapters", "Network adapters", "device.live.adapters",
                          "", "", "adapter", {"name", "mac", "speed_mbps", "status"}};
        adapters.escaped_rows = true;
        adapters.status_rows = {{{0, "No adapters found", true}},
                                {{0, "Error enumerating adapters", true}}};
        adapters.unknown_speed_column = 2;
        adapters.mcp_max_rows = 256;
        adapters.rest_v1 = true;
        add("adapters", std::move(adapters));
        // Wi-Fi: every free-text cell (SSID, security, BSSID, interface description) goes through
        // safe_output_field on all three legs (wifi_plugin.cpp `sof`, wifi_corewlan.hpp), so the
        // escape-aware split is valid. Three status rows land under the data prefix with the message in
        // column 2: `connected|none|Not connected|0|none|none` (a normal answer on a wired desktop),
        // `connected|none|No wireless interface|0|none|none` (a Windows host with no wireless adapter)
        // and `connected|unknown|Wi-Fi connection state could not be determined (...)|0|none|none`
        // with a typed UNAVAILABLE status. Every row the plugin writes has two more cells than the five
        // declared columns (the channel and the noise floor); the parse keeps the first five. The
        // plugin always writes a line, so the no-line rule applies. Column 5 (`interface_or_channel`)
        // is the DEVICE name on Linux (`-` on the iwconfig leg), an interface description on Windows
        // and the channel number on macOS; an SSID can read
        // `<ssid-withheld>` on macOS. The BSSID is
        // the access point's hardware address, a location key in public wardriving databases: treat
        // the whole row as personal data. mcp_max_rows 16: Windows writes one row per connected radio.
        LiveKind wifi{"wifi", "connected", "Wi-Fi", "device.live.wifi", "", "", "connected",
                      {"ssid", "signal", "security", "bssid", "interface_or_channel"}};
        wifi.escaped_rows = true;
        wifi.empty_is_normal = true;
        wifi.status_rows = {{{0, "none", true}, {1, "Not connected", true}},
                            {{0, "none", true}, {1, "No wireless interface", true}},
                            {{0, "unknown", true}, {2, "0", true}, {3, "none", true}, {4, "none", true}}};
        wifi.slow = true; // the Linux ladder (D-Bus, nmcli, iwconfig) can exceed the 25 s poll
        wifi.mcp_max_rows = 16;
        wifi.rest_v1 = true;
        add("wifi", std::move(wifi));
        return t;
    }();
    return kTable;
}

std::string to_lower(std::string s) {
    for (char& c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

} // namespace

std::optional<LiveKind> resolve_dashboard_kind(const std::string& kind) {
    for (const auto& e : kind_table())
        if (kind == e.token)
            return e.kind;
    return std::nullopt;
}

bool kind_is_slow(std::string_view token) {
    for (const auto& e : kind_table())
        if (token == e.token)
            return e.kind.slow;
    return false;
}

std::vector<LiveGrantPair> kind_grant_pairs(std::string_view token) {
    // Every pair is a Read. Keyed by the table token, not by the kind's plugin, so a second kind
    // on the same plugin action cannot inherit a securable by accident. A kind with no entry has
    // no pair and a caller refuses it (tests/unit/server/test_live_model.cpp walks the whole table,
    // test_authz_gates.cpp walks it under the seeded ITServiceOwner role, and
    // test_capability_catalogue.cpp pins every pair to the catalogue's own row).
    struct Grant {
        std::string_view token;
        std::string_view securable;
    };
    static constexpr Grant kGrants[] = {
        {"uptime", "Inventory"},          {"processes", "Inventory"},
        {"process_tree", "Inventory"},    {"services", "Infrastructure"},
        {"users", "UserManagement"},      {"netconfig", "Infrastructure"},
        {"arp", "Infrastructure"},        {"dns_cache", "Infrastructure"},
        {"listening", "Infrastructure"},  {"connections", "Infrastructure"},
        {"capture_sources", "Infrastructure"}, {"disk", "Inventory"},
        {"hw_disks", "Inventory"},        {"hw_memory", "Inventory"},
        {"hw_processors", "Inventory"},   {"hw_drivers", "Inventory"},
        {"battery", "Inventory"},         {"thermal", "Inventory"},
        {"smart", "Inventory"},           {"volumes", "Inventory"},
        {"adapters", "Infrastructure"},   {"wifi", "Infrastructure"}};
    for (const auto& g : kGrants) {
        if (g.token != token)
            continue;
        std::vector<LiveGrantPair> pairs{{g.securable, "Read"}};
        // The tree's second command is the connections kind's own pair.
        if (token == "process_tree")
            pairs.push_back({"Infrastructure", "Read"});
        return pairs;
    }
    return {};
}

std::optional<LiveKind> resolve_rest_kind(const std::string& kind) {
    for (const auto& e : kind_table())
        if (kind == e.token)
            return e.kind.rest_v1 ? std::optional<LiveKind>(e.kind) : std::nullopt;
    return std::nullopt;
}

bool is_live_os(std::string_view os) {
    return os == "windows" || os == "linux" || os == "darwin";
}

std::optional<LiveKind> resolve_kind_for_os(const LiveKind& kind, std::string_view os) {
    if (kind.os_shapes.empty())
        return kind;
    for (const auto& shape : kind.os_shapes) {
        if (shape.os != os)
            continue;
        LiveKind out = kind;
        out.columns = shape.columns;
        out.absorb_column = shape.absorb_column;
        out.absorb_tail = shape.absorb_tail;
        return out;
    }
    return std::nullopt;
}

bool is_status_row(const LiveKind& kind, const std::vector<std::string>& fields) {
    for (const auto& conj : kind.status_rows) {
        bool all = !conj.empty();
        for (const auto& t : conj) {
            const bool eq = t.column < fields.size() && fields[t.column] == t.value;
            const bool eq_empty = t.column >= fields.size() && t.value.empty();
            if ((eq || eq_empty) != t.equal) {
                all = false;
                break;
            }
        }
        if (all)
            return true;
    }
    return false;
}

std::vector<std::string> rest_kind_tokens() {
    std::vector<std::string> tokens;
    for (const auto& e : kind_table())
        if (e.kind.rest_v1)
            tokens.emplace_back(e.token);
    return tokens;
}

std::string rest_kind_list(std::string_view separator) {
    std::string out;
    for (const auto& t : rest_kind_tokens()) {
        if (!out.empty())
            out += separator;
        out += t;
    }
    return out;
}

std::vector<std::string> dashboard_kind_tokens() {
    std::vector<std::string> tokens;
    tokens.reserve(kind_table().size());
    for (const auto& e : kind_table())
        tokens.emplace_back(e.token);
    return tokens;
}

std::vector<std::string> split_lines(const std::string& output) {
    std::vector<std::string> lines;
    std::size_t pos = 0;
    while (pos < output.size()) {
        const auto nl = output.find('\n', pos);
        std::string line =
            output.substr(pos, (nl == std::string::npos ? output.size() : nl) - pos);
        pos = (nl == std::string::npos) ? output.size() : nl + 1;
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (!line.empty())
            lines.push_back(std::move(line));
    }
    return lines;
}

std::vector<std::string> pipe_fields(const std::string& line, std::size_t max_fields) {
    std::vector<std::string> f;
    if (max_fields != 0)
        f.reserve(max_fields);
    std::size_t p = 0;
    while (true) {
        const auto q = line.find('|', p);
        f.push_back(line.substr(p, q == std::string::npos ? std::string::npos : q - p));
        if (q == std::string::npos || (max_fields != 0 && f.size() >= max_fields))
            break;
        p = q + 1;
    }
    return f;
}

namespace {
/// The first `max_fields` cells of a generic row. `escaped` splits on an unescaped pipe and
/// unescapes each cell (the same split as `split_all_pipes`); otherwise every pipe separates. The
/// split stops at `max_fields`, so a line made of pipes builds at most that many strings, and the
/// vector holds no spare capacity beyond the reservation. As in `pipe_fields`, `max_fields` 0 means
/// unbounded (callers pass columns + 1, which is at least 1).
std::vector<std::string> split_cells(const std::string& line, bool escaped, std::size_t max_fields) {
    if (!escaped)
        return pipe_fields(line, max_fields);
    std::vector<std::string> cells;
    if (max_fields != 0)
        cells.reserve(max_fields);
    std::size_t pos = 0;
    while (true) {
        const auto p = find_unescaped_pipe(line, pos);
        cells.push_back(unescape_pipes(
            line.substr(pos, p == std::string::npos ? std::string::npos : p - pos)));
        if (p == std::string::npos || (max_fields != 0 && cells.size() >= max_fields))
            break;
        pos = p + 1;
    }
    return cells;
}

/// The cells of a row that has MORE cells than `kind.columns` for a kind with an absorb rule (see
/// `LiveKind::absorb_column`): the prefix token, the `absorb_column` cells before the free-text one
/// from the front, the `absorb_tail` cells after it from the END, and everything between, pipes
/// included, as the free-text cell. Precondition: the row has more than `kind.columns.size()` pipes
/// and `absorb_column + 1 + absorb_tail <= kind.columns.size()`. The result has `columns + 1` entries.
std::vector<std::string> split_absorbing(const std::string& line, const LiveKind& kind) {
    std::vector<std::string> out;
    out.reserve(kind.columns.size() + 1);
    std::size_t pos = line.find('|');
    out.push_back(line.substr(0, pos)); // the prefix token
    pos += 1;
    for (std::size_t i = 0; i < kind.absorb_column; ++i) {
        const auto q = line.find('|', pos);
        out.push_back(line.substr(pos, q - pos));
        pos = q + 1;
    }
    std::vector<std::string> tail(kind.absorb_tail);
    std::size_t end = line.size();
    for (std::size_t t = kind.absorb_tail; t-- > 0;) {
        const auto q = line.rfind('|', end - 1);
        tail[t] = line.substr(q + 1, end - q - 1);
        end = q;
    }
    out.push_back(line.substr(pos, end - pos));
    for (auto& cell : tail)
        out.push_back(std::move(cell));
    return out;
}
} // namespace

namespace {
// Keep a skipped (non-data) line while fewer than kMaxLiveRows are kept; past the bound only the
// COUNT survives (`dropped`, when the caller wants it), so the note total a caller reports is the
// true total up to the first cut and never an undercount: once a parser stops at its data-row cap
// (`rows_capped`), later lines are never visited (the answer is truncated anyway). A caller that
// passes no `skipped` keeps and counts nothing.
void keep_skipped(std::vector<std::string>* skipped, std::size_t* dropped, const std::string& line) {
    if (skipped == nullptr)
        return;
    if (skipped->size() < kMaxLiveRows)
        skipped->push_back(line);
    else if (dropped != nullptr)
        ++*dropped;
}
} // namespace

std::vector<ProcRow> parse_processes(const std::string& output, std::vector<std::string>* skipped,
                                     std::size_t* skipped_dropped) {
    std::vector<ProcRow> procs;
    for (const auto& l : split_lines(output)) {
        if (l.rfind("proc|", 0) != 0) {
            keep_skipped(skipped, skipped_dropped, l);
            continue;
        }
        const auto a = l.find('|');        // after "proc"
        const auto b = l.find('|', a + 1); // after pid
        if (b == std::string::npos) {
            keep_skipped(skipped, skipped_dropped, l);
            continue;
        }
        const auto c = l.find('|', b + 1); // after name
        ProcRow p;
        try {
            p.pid = std::stoll(l.substr(a + 1, b - a - 1));
        } catch (...) {
            p.pid = 0;
        }
        if (c == std::string::npos) {
            p.name = l.substr(b + 1);
        } else {
            p.name = l.substr(b + 1, c - b - 1);
            const auto e = l.find('|', c + 1); // after sha256 (path may contain none)
            if (e == std::string::npos) {
                p.sha256 = l.substr(c + 1);
            } else {
                p.sha256 = l.substr(c + 1, e - c - 1);
                p.path = l.substr(e + 1);
            }
        }
        procs.push_back(std::move(p));
    }
    return procs;
}

Uptime parse_uptime(const std::string& output, std::vector<std::string>* skipped,
                    std::size_t* skipped_dropped) {
    Uptime u;
    for (const auto& l : split_lines(output)) {
        const auto bar = l.find('|');
        if (bar == std::string::npos) {
            keep_skipped(skipped, skipped_dropped, l);
            continue;
        }
        const auto k = l.substr(0, bar);
        const auto v = l.substr(bar + 1);
        if (k == "uptime_display") {
            u.display = v;
        } else if (k == "uptime_seconds") {
            try {
                u.seconds = static_cast<std::int64_t>(std::stoll(v));
            } catch (...) {
                keep_skipped(skipped, skipped_dropped, l);
            }
        } else {
            keep_skipped(skipped, skipped_dropped, l);
        }
    }
    return u;
}

std::vector<LiveProcNode> parse_process_tree(const std::string& output,
                                             std::vector<std::string>* skipped,
                                             std::size_t* skipped_dropped, bool* rows_capped) {
    std::vector<LiveProcNode> nodes;
    for (const auto& l : split_lines(output)) {
        if (!l.starts_with("proc|")) {
            keep_skipped(skipped, skipped_dropped, l);
            continue;
        }
        // `proc|pid|ppid|name|sha256|path`: six cells are all that is read, so a line made of pipes
        // builds at most six strings (the last kept cell ends at the next pipe, as before).
        auto f = pipe_fields(l, 6);
        if (f.size() < 4) {
            keep_skipped(skipped, skipped_dropped, l);
            continue;
        }
        LiveProcNode n;
        // Guard the 64-bit-unsigned-long -> uint32 narrowing: a forged pid/ppid above
        // UINT32_MAX would otherwise truncate (e.g. 2^32 -> 0) and collide with the
        // "ppid==0 => root" sentinel, corrupting parent->child attribution.
        try {
            unsigned long v = std::stoul(f[1]);
            if (v > 0xFFFFFFFFUL) {
                keep_skipped(skipped, skipped_dropped, l);
                continue;
            }
            n.pid = static_cast<std::uint32_t>(v);
        } catch (...) {
            keep_skipped(skipped, skipped_dropped, l);
            continue;
        }
        try {
            unsigned long v = std::stoul(f[2]);
            n.ppid = (v > 0xFFFFFFFFUL) ? 0u : static_cast<std::uint32_t>(v);
        } catch (...) {
            n.ppid = 0;
        }
        n.name = f[3];
        if (f.size() > 4)
            n.sha256 = f[4];
        if (f.size() > 5)
            n.path = f[5];
        if (nodes.size() >= kMaxLiveRows) {
            // A further data row exists: the cap cut something. The lines after it are never
            // visited (the answer is truncated anyway).
            if (rows_capped != nullptr)
                *rows_capped = true;
            break;
        }
        nodes.push_back(std::move(n));
    }
    return nodes;
}

std::vector<LiveConn> parse_process_conns(const std::string& output,
                                          std::vector<std::string>* skipped,
                                          std::size_t* skipped_dropped, bool* rows_capped) {
    std::vector<LiveConn> conns;
    for (const auto& l : split_lines(output)) {
        if (!l.starts_with("conn|")) { // conn|tcp|lip|lport|rip|rport|pid (Windows, macOS)
            keep_skipped(skipped, skipped_dropped, l);
            continue;
        }
        // `conn|proto|lip|lport|rip|rport|pid`: seven cells are all that is read (see the tree parser).
        auto f = pipe_fields(l, 7);
        if (f.size() < 7) {
            keep_skipped(skipped, skipped_dropped, l);
            continue;
        }
        LiveConn c;
        // Guard the uint32 narrowing exactly as the node-pid parse: a forged pid >
        // UINT32_MAX must not silently truncate (on LP64 std::stoul would not throw), so
        // the join key cannot collide via truncation.
        try {
            unsigned long v = std::stoul(f[6]);
            if (v > 0xFFFFFFFFUL) {
                keep_skipped(skipped, skipped_dropped, l);
                continue;
            }
            c.pid = static_cast<std::uint32_t>(v);
        } catch (...) {
            keep_skipped(skipped, skipped_dropped, l);
            continue;
        }
        c.remote_addr = f[4];
        try {
            c.remote_port = std::stoi(f[5]);
        } catch (...) {
        }
        try {
            c.local_port = std::stoi(f[3]);
        } catch (...) {
        }
        if (conns.size() >= kMaxLiveRows) {
            if (rows_capped != nullptr)
                *rows_capped = true;
            break;
        }
        conns.push_back(std::move(c));
    }
    return conns;
}

LiveConnectionsPlan plan_process_tree_connections(std::string_view agent_os) {
    // The join key is the pid on the connection row. Windows (`dwOwningPid`) and macOS (the socket
    // walk's pid) report one; the Linux leg reports the socket INODE in that field
    // (agents/plugins/network_diag/src/network_diag_plugin.cpp parse_proc_tcp), which is not a pid and
    // can equal an unrelated process's pid. Joining on it would attach connections to the wrong
    // process, so Linux is never asked (owner ruling 2026-11-29). An OS outside the agent's closed
    // vocabulary is never guessed at.
    if (agent_os == "windows" || agent_os == "darwin")
        return {true, {}};
    if (agent_os == "linux")
        return {false, kConnectionsNoPidAttribution};
    return {false, kConnectionsOsUnknown};
}

LiveServices parse_services(const std::string& output, const std::string& agent_os) {
    // The agent's own OS (authoritative, from the device record) disambiguates same-arity
    // service-row shapes (K-4): "darwin"/"macos" selects macOS. Empty when the lookup was
    // unavailable, in which case the 4-field branch falls back to content-sniffing the
    // pid column.
    const std::string os_lc = to_lower(agent_os);
    const bool os_is_macos = os_lc == "darwin" || os_lc == "macos";
    const bool os_known = !os_lc.empty();

    LiveServices out;
    for (const auto& l : split_lines(output)) {
        if (!l.starts_with("svc|"))
            continue;
        auto f = pipe_fields(l);
        LiveService s;
        if (f.size() >= 5) {
            // Two distinct 5-field shapes share this arity: Windows
            // svc|name|display|status|startup and macOS (C-1.12, P10 fix)
            // svc|label|pid|status|startup. Prefer the agent's authoritative OS (K-4) so a
            // Windows service whose display name is all digits (or "-") is never misread
            // as a macOS PID. When the OS is unknown (device record unavailable, rare and
            // transient), default to Windows rather than content-sniffing the pid column
            // (UP-5): a 5-field row with a display name is historically the Windows shape,
            // and the sniff is exactly what dropped a numeric Windows display name in the
            // K-4 bug.
            const bool macos = os_known ? os_is_macos : false;
            s.name = f[1];
            if (macos) {
                s.status = f[3];
                s.startup = f[4]; // svc|label|pid|status|startup
            } else {
                s.display = f[2];
                s.status = f[3];
                s.startup = f[4]; // svc|name|display|status|startup
            }
        } else if (f.size() == 4) {
            // Two distinct 4-field shapes share this arity: Linux svc|name|status|description
            // and macOS svc|label|pid|status. Prefer the agent's authoritative OS (K-4); fall
            // back to sniffing the pid column when unknown, so the macOS State cell shows the
            // status, not the PID (consistency B1). A stopped launchd service reports pid
            // "-", not a number, so the sentinel counts as macOS in the fallback.
            s.name = f[1];
            const bool macos =
                os_known ? os_is_macos
                         : (f[2] == "-" ||
                            (!f[2].empty() && std::all_of(f[2].begin(), f[2].end(),
                                                          [](unsigned char ch) {
                                                              return std::isdigit(ch) != 0;
                                                          })));
            if (macos) {
                s.status = f[3]; // svc|label|pid|status
            } else {
                s.status = f[2];
                s.display = f[3]; // svc|name|status|description
            }
        } else {
            continue;
        }
        std::string st = s.status;
        for (char& c : st)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (st.find("run") != std::string::npos)
            ++out.running;
        out.rows.push_back(std::move(s));
        if (out.rows.size() >= kMaxLiveRows)
            break;
    }
    return out;
}

std::vector<LiveUserRow> parse_users(const std::string& output) {
    std::vector<LiveUserRow> rows; // user|user|host|logon_type|tty
    for (const auto& l : split_lines(output)) {
        if (!l.starts_with("user|"))
            continue;
        auto f = pipe_fields(l);
        if (f.size() < 2)
            continue;
        LiveUserRow u;
        u.user = f[1];
        if (f.size() > 2)
            u.host = f[2];
        if (f.size() > 3)
            u.logon_type = f[3];
        if (f.size() > 4)
            u.session = f[4];
        rows.push_back(std::move(u));
        if (rows.size() >= kMaxLiveRows)
            break;
    }
    return rows;
}

std::vector<LiveNetAddr> parse_netconfig(const std::string& output) {
    std::vector<LiveNetAddr> rows; // ip|adapter|addr|prefix|gateway
    for (const auto& l : split_lines(output)) {
        if (!l.starts_with("ip|"))
            continue;
        auto f = split_cells(l, true, 0);
        if (f.size() < 3)
            continue;
        LiveNetAddr a;
        a.adapter = f[1];
        a.ip = f[2];
        if (f.size() > 3) {
            try {
                a.prefix = std::stoi(f[3]);
            } catch (...) {
            }
        }
        if (f.size() > 4 && f[4] != "-" && f[4] != "0.0.0.0")
            a.gateway = f[4];
        rows.push_back(std::move(a));
        if (rows.size() >= kMaxLiveRows)
            break;
    }
    return rows;
}

std::vector<LiveArpEntry> parse_arp(const std::string& output) {
    std::vector<LiveArpEntry> rows; // arp|iface|ip|mac|type
    for (const auto& l : split_lines(output)) {
        if (!l.starts_with("arp|"))
            continue;
        auto f = split_cells(l, true, 0);
        if (f.size() < 5)
            continue;
        LiveArpEntry a{f[1], f[2], (f[3] == "-" ? "" : f[3]), f[4]};
        rows.push_back(std::move(a));
        if (rows.size() >= kMaxLiveRows)
            break;
    }
    return rows;
}

std::vector<LiveDnsEntry> parse_dns_cache(const std::string& output) {
    std::vector<LiveDnsEntry> rows; // cache_entry|name|type|...
    for (const auto& l : split_lines(output)) {
        if (!l.starts_with("cache_entry|"))
            continue;
        auto f = split_cells(l, true, 0);
        if (f.size() < 3 || f[1] == "not_available")
            continue;
        rows.push_back(LiveDnsEntry{f[1], f[2]});
        if (rows.size() >= kMaxLiveRows)
            break;
    }
    return rows;
}

std::vector<LiveListen> parse_listening(const std::string& output) {
    std::vector<LiveListen> rows; // listen|tcp|ip|port|pid
    for (const auto& l : split_lines(output)) {
        if (!l.starts_with("listen|"))
            continue;
        auto f = pipe_fields(l);
        if (f.size() < 4)
            continue;
        LiveListen s;
        s.proto = f[1];
        s.ip = f[2];
        try {
            s.port = std::stoi(f[3]);
        } catch (...) {
        }
        if (f.size() > 4) {
            try {
                s.pid = std::stoll(f[4]);
            } catch (...) {
            }
        }
        rows.push_back(std::move(s));
        if (rows.size() >= kMaxLiveRows)
            break;
    }
    return rows;
}

std::vector<LiveConnRow> parse_connections(const std::string& output) {
    std::vector<LiveConnRow> rows; // conn|tcp|lip|lport|rip|rport|pid
    for (const auto& l : split_lines(output)) {
        if (!l.starts_with("conn|"))
            continue;
        auto f = pipe_fields(l);
        if (f.size() < 6)
            continue;
        LiveConnRow c;
        c.proto = f[1];
        c.local = f[2] + ":" + f[3];
        c.remote = f[4] + ":" + f[5];
        c.state = "ESTABLISHED"; // network_diag/connections emits established only
        rows.push_back(std::move(c));
        if (rows.size() >= kMaxLiveRows)
            break;
    }
    return rows;
}

LiveCaptureSources parse_capture_sources(const std::string& output) {
    // Display order + presentation metadata. The server does NOT link the agent's
    // echo_schema_registry, so source name/$-table/category are held here; a row is
    // returned only for a source the agent actually reported (its `<src>_enabled` key is
    // present in echo/status), so an older agent without arp/dns yields no phantom rows.
    // Hand-maintained: the os-capability-matrix "will drift; durable fix = generate from
    // machine-readable metadata" situation, tracked as a follow-up.
    struct Meta {
        const char* name;
        const char* dollar;
        const char* category;
    };
    static const Meta kSrc[] = {
        {"process", "Process", "Activity"},  {"tcp", "TCP", "Network"},
        {"service", "Service", "Inventory"}, {"user", "User", "Identity"},
        {"perf", "Perf", "Performance"},     {"procperf", "ProcPerf", "Performance"},
        {"netqual", "NetQual", "Network"},   {"module", "Module", "Inventory"},
        {"arp", "ARP", "Network"},           {"dns", "DNS", "Network"},
        {"registry", "Registry", "System"}};
    std::unordered_map<std::string, std::string> cfg;
    for (const auto& l : split_lines(output)) {
        if (!l.starts_with("config|"))
            continue;
        auto f = pipe_fields(l); // config|<key>|<value>
        if (f.size() >= 3)
            cfg[f[1]] = f[2];
    }
    LiveCaptureSources out;
    for (const auto& m : kSrc) {
        auto en = cfg.find(std::string(m.name) + "_enabled");
        if (en == cfg.end())
            continue; // agent did not report this source (older agent / not built)
        LiveCaptureSource s;
        s.name = m.name;
        s.dollar = m.dollar;
        s.category = m.category;
        s.enabled = (en->second == "true");
        // Row count: `<src>_rows` is the hourly count.
        auto rows_it = cfg.find(std::string(m.name) + "_rows");
        if (rows_it != cfg.end()) {
            try {
                s.live_rows = std::stoll(rows_it->second);
            } catch (...) {
            }
        }
        if (s.enabled)
            ++out.on;
        out.rows.push_back(std::move(s));
    }
    return out;
}

LiveDisks parse_disk(const std::string& output, std::vector<std::string>* skipped,
                     std::size_t* skipped_dropped) {
    LiveDisks out; // disk|<path>|<total_bytes>|<free_bytes>|<percent_used>
    for (const auto& l : split_lines(output)) {
        if (!l.starts_with("disk|")) {
            keep_skipped(skipped, skipped_dropped, l);
            continue;
        }
        auto f = pipe_fields(l, 5); // prefix, path, total, free, percent: no later field is read
        if (f.size() < 5) {
            keep_skipped(skipped, skipped_dropped, l);
            continue;
        }
        if (out.rows.size() >= kMaxLiveRows) {
            out.rows_capped = true;
            // The first cut: later non-data lines are not visited, so the skipped count is the
            // true total only up to here (the answer is truncated anyway).
            break;
        }
        LiveDiskVolume v;
        v.path = f[1];
        try {
            v.total = std::stoll(f[2]);
        } catch (...) {
        }
        try {
            v.free = std::stoll(f[3]);
        } catch (...) {
        }
        try {
            v.percent_used = std::stoi(f[4]);
        } catch (...) {
        }
        // Clamp the agent-supplied percent into range, and only let a MEASURED volume
        // (total > 0) drive the worst-used figure: a total of 0 (f_frsize==0 / a volume the
        // agent could not read) must not render as "100% free" off a forged or
        // indeterminate row.
        if (v.percent_used < 0)
            v.percent_used = 0;
        if (v.percent_used > 100)
            v.percent_used = 100;
        if (v.total > 0 && v.percent_used > out.worst_used)
            out.worst_used = v.percent_used;
        out.rows.push_back(std::move(v));
    }
    return out;
}

LiveGenericRows parse_generic_rows(const LiveKind& kind, const std::string& output) {
    LiveGenericRows out;
    // A line under any OTHER prefix (e.g. a plugin-emitted "warning|..." or "error|..."
    // diagnostic alongside its data rows) is preserved verbatim as an honest raw/diagnostic
    // row rather than silently dropped. Two checks, both against kMaxLiveRows: a raw line is
    // kept only while rows + raw_rows is below it, while a data row is kept until rows alone
    // reaches it (then parsing stops). So the combined total is NOT held to one cap: raw lines
    // first, then data rows, can reach 2 x kMaxLiveRows (rows and raw_rows each at the cap).
    const std::string prefix = kind.row_prefix + "|";
    // The prefix token plus the declared columns are the only cells kept, so the split stops there.
    const std::size_t kept_cells = kind.columns.size() + 1;
    for (const auto& l : split_lines(output)) {
        if (!l.starts_with(prefix)) {
            if (out.rows.size() + out.raw_rows.size() < kMaxLiveRows)
                out.raw_rows.push_back(l);
            else {
                out.raw_rows_capped = true;
                ++out.raw_rows_dropped;
            }
            continue;
        }
        // The absorb rule needs the whole row (a free-text cell can hold any number of pipes); only
        // a kind that declares one, for a row that is longer than its columns, pays for it.
        const bool absorb =
            kind.absorb_column != kNoAbsorb && !kind.escaped_rows &&
            kind.absorb_column + 1 + kind.absorb_tail <= kind.columns.size() &&
            static_cast<std::size_t>(std::count(l.begin(), l.end(), '|')) > kind.columns.size();
        auto f = absorb ? split_absorbing(l, kind) : split_cells(l, kind.escaped_rows, kept_cells);
        if (f.empty())
            continue;
        if (out.rows.size() >= kMaxLiveRows) {
            out.rows_capped = true; // a further data row exists: the cap cut something
            // The first cut: later non-data lines are not visited, so the counts are the true
            // totals only up to here (the answer is truncated anyway).
            break;
        }
        f.erase(f.begin());             // drop the prefix token itself
        f.resize(kind.columns.size());  // pad short / trim long rows to the declared width
        if (kind.unknown_speed_column < f.size() && f[kind.unknown_speed_column] == kUnknownLinkSpeedMbps)
            f[kind.unknown_speed_column] = "0"; // an adapter with no link, as Linux and macOS write it
        out.rows.push_back(std::move(f));
    }
    return out;
}

namespace {
/// A plausible source name: 1 to 32 characters of [a-z0-9_]. The agent's names are all of that shape;
/// anything else is untrusted text and is reported as a note instead of becoming a source.
bool plausible_source_name(std::string_view n) {
    if (n.empty() || n.size() > 32)
        return false;
    return std::all_of(n.begin(), n.end(), [](unsigned char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
    });
}
} // namespace

LiveCaptureStatus parse_capture_status(const std::string& output) {
    LiveCaptureStatus out;
    // `<name>_rows` values by name, read in one pass so the order of the two lines does not matter.
    std::unordered_map<std::string, long long> rows_by_name;
    std::vector<std::string> bad_rows; // names whose `_rows` value is not a number
    struct Pending {
        std::string name, enabled;
    };
    std::vector<Pending> pending;
    std::unordered_map<std::string, bool> seen;
    // Past kMaxLiveRows only the COUNT survives, and the answer is cut like a further data row
    // (`capped`), so a caller can tell a complete read from one the parser trimmed.
    const auto note = [&out](const std::string& line) {
        if (out.notes.size() < kMaxLiveRows) {
            out.notes.push_back(line);
        } else {
            out.capped = true;
            ++out.notes_dropped;
        }
    };
    for (const auto& l : split_lines(output)) {
        if (l.starts_with("config|")) {
            const auto f = pipe_fields(l, 3); // config|<key>|<value>
            if (f.size() < 3)
                continue;
            const std::string& key = f[1];
            const std::string& value = f[2];
            if (key == "warehouse_tables_ok") {
                if (value != "true")
                    note(l);
                continue;
            }
            constexpr std::string_view kEnabled = "_enabled";
            constexpr std::string_view kRows = "_rows";
            if (key.size() > kEnabled.size() && key.ends_with(kEnabled)) {
                const std::string name = key.substr(0, key.size() - kEnabled.size());
                if (!plausible_source_name(name)) {
                    note(l);
                } else if (value != "true" && value != "false" && value != "errored") {
                    note(l);
                } else if (pending.size() >= kMaxLiveRows) {
                    // Checked BEFORE `seen` grows, so a flood of unique names holds at most
                    // kMaxLiveRows entries in every side map (a repeat past the cap is the cap).
                    out.capped = true;
                } else if (!seen.emplace(name, true).second) {
                    note(l); // a repeated key: the first line wins
                } else {
                    pending.push_back({name, value});
                }
            } else if (key.size() > kRows.size() && key.ends_with(kRows)) {
                const std::string name = key.substr(0, key.size() - kRows.size());
                if (!plausible_source_name(name))
                    continue;
                try {
                    std::size_t used = 0;
                    const long long n = std::stoll(value, &used);
                    if (used == value.size() && n >= 0) {
                        if (rows_by_name.size() < kMaxLiveRows)
                            rows_by_name.emplace(name, n); // first wins, as for `_enabled`
                    } else if (bad_rows.size() < kMaxLiveRows) {
                        bad_rows.push_back(name);
                    }
                } catch (...) {
                    if (bad_rows.size() < kMaxLiveRows)
                        bad_rows.push_back(name);
                }
            }
            continue;
        }
        if (l.starts_with("storage_state|") && l != "storage_state|ok")
            note(l);
        else if (l.starts_with("db_health|") && !l.starts_with("db_health|ok|"))
            note(l);
    }
    for (const auto& p : pending) {
        LiveCaptureStatusSource s;
        s.name = p.name;
        s.enabled = p.enabled;
        if (const auto it = rows_by_name.find(p.name); it != rows_by_name.end())
            s.rows = it->second;
        out.sources.push_back(std::move(s));
    }
    // A `_rows` value that is not a number leaves that source's rows unknown (-1) and is said so.
    for (const auto& name : bad_rows)
        if (seen.count(name) != 0)
            note("config|" + name + "_rows: not a number; rows unknown");
    return out;
}

} // namespace yuzu::server::live
