#pragma once

/// @file live_model.hpp
/// PURE "live device read" model: the ONE kind table, the typed row models and the
/// plugin-output parsers behind the /device "Get live info" feature.
///
/// The feature has two surfaces: the dashboard HTML path (device_routes.cpp
/// render_live_result + the device_ui.cpp renderers) and the agentic-first REST JSON
/// path (live_result_json.cpp, shared with the MCP tool get_device_live). Both dispatch the SAME read-only
/// instructions and parse the SAME wire formats, so the kind->(plugin, action,
/// audit verb) table and every wire-format parser live here and nowhere else: a
/// wire-format change on the agent moves this unit, not two translation units in
/// lockstep (governance architect S2, #1649). This unit replaces the former
/// header-only live_kinds.hpp.
///
/// Purity: no store, httplib or HTML. Enrolled in the `device` seam-closure family
/// (scripts/ci/check-seam-closure.py), so a store include here fails CI.
///
/// ONE table, two views. All 22 kinds the dashboard offers are rows of the table; the
/// REST route and the MCP tool accept only the rows flagged `rest_v1` (all 22 today).
/// resolve_dashboard_kind() and resolve_rest_kind() are the only two ways to look a kind up, so
/// widening the REST surface never needs a second table. Serving a kind takes flipping `rest_v1`
/// on its row and, for a kind with a bespoke parser, teaching live_result_json
/// (live_result_json.cpp) to render it: a generic kind (non-empty `columns`) is rendered from its
/// row alone.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// ── Typed row models (shared with the device_ui.cpp renderers) ───────────────────
// All agent fields are untrusted bytes; HTML escaping happens at render, never here.
namespace yuzu::server {

/// One live process row: PID + name + the SHA-256 of its on-disk image + the
/// resolved executable path (hash/path empty when unresolved).
struct LiveProcess {
    int pid = 0;
    std::string name;
    std::string sha256; ///< lowercase hex; "" if unresolved / too large / gone
    std::string path;   ///< resolved exe path; "" if unresolved
};

/// One node of the live process tree (processes/list_tree → proc|pid|ppid|name|sha256|path).
struct LiveProcNode {
    std::uint32_t pid = 0;
    std::uint32_t ppid = 0;
    std::string name;
    std::string sha256; ///< lowercase hex; "" if unresolved
    std::string path;   ///< resolved exe path; "" if unresolved
};

/// One live TCP entry joined to a tree node by pid (network_diag/connections, Windows
/// emits the owning pid). `listening` rows have no remote endpoint.
struct LiveConn {
    std::uint32_t pid = 0;
    std::string remote_addr; ///< "" for a listener
    int remote_port = 0;
    int local_port = 0;
    bool listening = false;
};

struct LiveArpEntry { std::string iface, ip, mac, type; };
struct LiveDnsEntry { std::string name, record_type; };
struct LiveListen { std::string proto, ip; int port = 0; long long pid = 0; };
struct LiveConnRow { std::string proto, local, remote, state; };
struct LiveService { std::string name, display, status, startup; };
struct LiveUserRow { std::string user, host, logon_type, session; };
struct LiveNetAddr { std::string adapter, ip; int prefix = 0; std::string gateway; };
/// One volume's capacity reading (disk_space/free → disk|<path>|<total>|<free>|<percent_used>).
struct LiveDiskVolume { std::string path; long long total = 0, free = 0; int percent_used = 0; };
/// One Echo capture source's local state (echo/status → config|<src>_enabled / _rows).
/// `dollar`/`category` are server-side presentation metadata (the agent schema registry
/// is not linked into the server, so the source list is hand-held in live_model.cpp;
/// only sources the agent actually reports are returned).
struct LiveCaptureSource {
    std::string name, dollar, category;
    bool enabled = false;
    long long live_rows = -1; ///< -1 = unknown (no count reported)
};

} // namespace yuzu::server

namespace yuzu::server::live {

/// Bound on parsed rows per source: a forged or huge response can shrink the rendered
/// set but never blow up memory or produce an unrenderable card (SRE finding).
inline constexpr std::size_t kMaxLiveRows = 20000;

/// One test on a column of a generic row (columns are the kind's declared columns, 0-based). A
/// `LiveKind::status_rows` entry is a conjunction of these.
struct LiveFieldTest {
    std::size_t column{0};
    std::string value;
    bool equal{true}; ///< true: the column equals `value`; false: the column differs from it
};

/// `LiveKind::absorb_column` value meaning "this kind has no absorb rule".
inline constexpr std::size_t kNoAbsorb = static_cast<std::size_t>(-1);

/// One OS's row shape for a kind whose wire columns depend on the device OS (services). The device
/// OS is the closed vocabulary the agent registers with (`windows`, `linux`, `darwin`).
/// `absorb_column` and `absorb_tail` are the kind's absorb rule for this shape (see
/// `LiveKind::absorb_column`).
struct LiveOsShape {
    std::string os;
    std::vector<std::string> columns;
    std::size_t absorb_column{kNoAbsorb};
    std::size_t absorb_tail{0};
};

/// One "Get live info" panel = one real plugin instruction dispatched at the device
/// NOW. `kind` is an ALLOWLIST token; each kind carries its own audit verb so a
/// usage-class read (what processes a person runs) stays separately countable from a
/// machine-health read (uptime), the works-council access-audit posture.
///
/// Set new fields BY NAME (designated initialisers or an assignment after
/// construction), never positionally: a positional bool added after `columns` would
/// silently bind to `rest_v1` (the hazard raised in review of #8122, which appended a
/// positional `bool escaped_rows`). The `rest == {the served kinds}` and
/// `escaped == {hw_memory, hw_processors, thermal, smart, volumes, wifi, adapters, netconfig, arp,
/// dns_cache}` pins in
/// test_live_model.cpp are the tripwires for such a mis-port.
struct LiveKind {
    std::string plugin;
    std::string action;
    std::string label;
    std::string audit_action;
    /// Optional SECONDARY dispatch joined at render (process_tree dispatches
    /// network_diag/connections alongside processes/list_tree and joins by PID). Empty for kinds
    /// with no join. The dashboard dispatches both unconditionally. REST and MCP dispatch the second
    /// only where `plan_process_tree_connections` says the join key is a pid, and a secondary that
    /// fails, is denied or is late never fails the request (the connections are omitted).
    std::string plugin2;
    std::string action2;
    /// Generic pipe-row rendering (the ten physical-kit panels, plus every other flat-table kind
    /// the REST and MCP surfaces serve). A non-empty `columns` means the kind's output is a flat
    /// `<row_prefix>|field1|field2|...` table: parse_generic_rows() renders it for the JSON
    /// surfaces, and render_device_live_generic() renders it on the dashboard UNLESS the dashboard
    /// has its own typed renderer for the kind (device_routes.cpp tests the kind token first:
    /// users, netconfig, arp, dns_cache, listening and connections keep their bespoke cards). Both
    /// stay empty for a kind with no generic rendering (uptime, processes, disk, capture_sources,
    /// process_tree, and services, whose columns come from `os_shapes`).
    std::string row_prefix;
    std::vector<std::string> columns;
    /// True iff the REST route /api/v1/dex/devices/{id}/live and the MCP tool get_device_live
    /// accept this kind. Every rest_v1 kind must be one `live::live_result_json`
    /// (live_result_json.cpp) can render (a test pins it). The grant a caller needs for the kind's
    /// own pair (Inventory:Read, Infrastructure:Read or UserManagement:Read) is decided by the
    /// dispatch chokepoint from the capability catalogue, not by this table.
    bool rest_v1{false};
    /// True only for a kind whose producing action writes every free-text field of the row through
    /// yuzu::util::safe_output_field (a literal pipe becomes `\|`, a literal backslash is folded to
    /// `/`) or yuzu::shared::row_field (a literal pipe becomes `\|`, interior backslashes are kept
    /// and a trailing one is written as `/`, so a field never ends in a backslash); the remaining
    /// columns are numbers, a fixed enum, or pre-cleaned identity fields. parse_generic_rows() may
    /// then split it on an UNESCAPED pipe and unescape (#7040, #8152). Leave it false
    /// for any kind whose action writes raw text: a field ending in a backslash would then swallow
    /// the next separator. Set BY NAME beside each kind in the table. A kind whose producing action
    /// changes (hw_drivers moving to the `drivers_inventory` action, say) must flip this with it.
    bool escaped_rows{false};
    /// REST and MCP only (the dashboard ignores it). True when a device can legitimately answer
    /// with no data row: the answer is then 200 with `count` 0 (and `notes` when the plugin said
    /// why) instead of the `device_error` refusal a `false` kind gets for "nothing usable". Decide it
    /// per kind from the producing plugin; a kind whose every device has data (processors, memory)
    /// stays false, so an answer of only status lines is an error there.
    bool empty_is_normal{false};
    /// REST and MCP only; meaningful only with `empty_is_normal`. True for a kind whose plugin leg
    /// writes NO line at all on a healthy device that has nothing to report (users with nobody
    /// logged on, listening and connections with no socket, an empty ARP or address table): the
    /// answer is then 200 with `count` 0 instead of the `device_error` an empty output gets for
    /// every other kind (the "every leg writes at least one line" rule). RESIDUAL: a read that
    /// failed silently (a failed `GetExtendedTcpTable`, an unreadable `/proc/net/tcp`, a failed
    /// `who` run) also writes nothing and so also reads as 200 with `count` 0; a caller reads
    /// `result_status` and `notes` first, exactly as for hw_drivers and battery. Set it from the
    /// producing plugin's source, never by analogy.
    bool no_output_is_normal{false};
    /// Generic kinds only. Data-prefix rows that are status rows rather than data (a placeholder
    /// row, an "unavailable" marker); REST and MCP report them as `notes`, never as `rows`. The
    /// dashboard still renders them as rows. A row is a status row when ALL tests of any one entry
    /// hold (see `is_status_row`).
    std::vector<std::vector<LiveFieldTest>> status_rows;
    /// True for a kind whose plugin action can run longer than the 25 s poll (or has no deadline
    /// at all), so a retry is a fresh command that executes for real while the first may still be
    /// working. The retry hints (mcp_retry.hpp `live_kind_class`) price a slow kind at 120 s instead
    /// of the quick-kind price. Thirteen kinds are marked: `processes` and `process_tree` (both run under
    /// the processes plugin's own 120 s action budget) and, by owner decision of 2026-11-28, the
    /// eight hardware and disk kinds hw_disks, hw_memory, hw_processors, hw_drivers, battery,
    /// thermal, smart and volumes. For those eight the 120 s price is CONSERVATIVE, not measured:
    /// on Windows hw_disks, hw_memory, hw_processors and hw_drivers read through WMI and can take
    /// up to 60 s (the shared bounded-query helper's default whole-enumeration deadline,
    /// agents/shared/wmi_bounded.hpp), above the poll; smart and volumes (disk_actions) have NO
    /// deadline at all (DeviceIoControl and FindFirstVolumeW; see the banner in
    /// disk_actions_win.cpp), so no hint is fully honest for them (known limit); battery and
    /// thermal are fast on Windows (no WMI; see the banner in power_health_plugin.cpp) and are
    /// priced in the same class so one rule covers every hardware and disk read, conservatively.
    /// `wifi`, `dns_cache` and `services` are the other three (C2 default, not measured): the Linux
    /// Wi-Fi ladder is D-Bus, then nmcli, then iwconfig (up to about 40 s of tool deadlines), the Linux
    /// DNS cache leg runs two 15 s tools, both above the poll, and the Windows DNS cache read
    /// (`DnsGetCacheDataTable`) has no deadline; the macOS services leg runs two `launchctl` calls of
    /// up to 20 s each (about 40 s) and the Windows service-control walk has no deadline. Every other
    /// kind is quick. A measured budget for a
    /// kind is a one-line change here and every retry hint follows.
    bool slow{false};
    /// MCP only: the most `rows` (and `raw_rows`) one answer carries; more are cut and the answer
    /// is flagged `truncated`. The output schema's `maxItems` mirror these values (a test pins
    /// them). REST has no such cut: it refuses an answer past kMaxLiveRows rows.
    std::size_t mcp_max_rows{1000};
    /// Only for a kind whose wire columns depend on the device OS (services). Non-empty means the
    /// kind has NO columns of its own until `resolve_kind_for_os` picks the device's shape, and a
    /// render without a known OS fails closed (never a guessed shape). REST and MCP only: the
    /// dashboard keeps its own parser for the kind.
    std::vector<LiveOsShape> os_shapes;
    /// The absorb rule of a generic kind whose free-text cell can hold a literal pipe the agent does
    /// not escape (a Linux unit description, a Windows display name). A row with more cells than
    /// `columns` is NOT trimmed or shifted: the surplus cells are joined back, with their pipes, into
    /// the cell at `absorb_column`, and the `absorb_tail` cells after it are taken from the END of the
    /// row, so every cell after the free-text one keeps its column. The rule is for kinds that are
    /// NOT `escaped_rows` and applies only when the row has more cells than columns; a shorter row is
    /// padded as for every generic kind. `kNoAbsorb` (the default) leaves a long row trimmed.
    std::size_t absorb_column{kNoAbsorb};
    std::size_t absorb_tail{0};
    /// A column whose all-ones "speed unknown" sentinel is mapped to `0` before the row reaches the
    /// JSON (adapters, `speed_mbps`; `kNoAbsorb` means none). The Windows agent divides the API's
    /// all-ones link speed (no link) by 10^6 without a check, so such an adapter reads
    /// `kUnknownLinkSpeedMbps` megabits per second; Linux and macOS already write `0` for unknown.
    /// Only that exact value is mapped: any other number is the device's own and is kept.
    std::size_t unknown_speed_column{kNoAbsorb};
};

/// The `speed_mbps` the Windows agent writes for an adapter with no link: UINT64_MAX bits per second
/// (`IP_ADAPTER_ADDRESSES::TransmitLinkSpeed`, all ones when unknown) divided by 1000000 with integer
/// division (agents/plugins/network_config/src/network_config_parsers.hpp). Derived, never typed.
inline constexpr std::string_view kUnknownLinkSpeedMbps = "18446744073709";
static_assert(UINT64_MAX / 1'000'000ULL == 18446744073709ULL);

/// Any of the 22 dashboard kinds (the closed allowlist the dashboard routes accept).
///
/// Invariant (carried over from the deleted resolve_live_kind): the caller's `kind` string
/// is an ALLOWLIST token and must be resolved here (or by resolve_rest_kind) BEFORE it
/// drives any dispatch or reaches markup. device_routes.cpp's render_live_result
/// interpolates the raw `kind` into the markup id `ls-cnt-<kind>` for the generic
/// physical-kit kinds; that is safe only because its sole caller, the live result route,
/// answers 400 on an unresolved kind first (the live run route resolves first too, before
/// it dispatches). Never call it with an unresolved kind.
std::optional<LiveKind> resolve_dashboard_kind(const std::string& kind);

/// True when the table row of `token` is flagged `slow`. A token that is not a table row is not slow.
[[nodiscard]] bool kind_is_slow(std::string_view token);

/// One (securable, operation) pair a live kind dispatches. Both views point at static text.
struct LiveGrantPair {
    std::string_view securable;
    std::string_view operation;
    friend bool operator==(const LiveGrantPair&, const LiveGrantPair&) = default;
};

/// The grant pairs a kind's dispatches need, in dispatch order: the primary command's pair first,
/// then the secondary's (process_tree only: Inventory:Read for the tree, then Infrastructure:Read
/// for network_diag/connections). The dispatch chokepoint decides a caller's grant on each pair
/// from the capability catalogue; this table is the one place the SERVICE-TOKEN CEILING reads the
/// same pairs from (live_service_ceiling.hpp), so a service-scoped token is held to the
/// ITServiceOwner role on exactly what its kind dispatches. A test pins every pair to the
/// catalogue's own row. An empty answer (a token that is not a kind of the table) is never
/// admitted by a caller.
[[nodiscard]] std::vector<LiveGrantPair> kind_grant_pairs(std::string_view token);

/// The REST v1 subset: only rows flagged `rest_v1`.
std::optional<LiveKind> resolve_rest_kind(const std::string& kind);

/// True for a device OS this server renders per-OS shapes for: exactly `windows`, `linux` or
/// `darwin` (the agent's compile-time vocabulary). Anything else, including empty and `?`, is not.
[[nodiscard]] bool is_live_os(std::string_view os);

/// A kind with `os_shapes` resolved for the device OS: a copy whose `columns` and absorb rule are the
/// shape of `os`. A kind with no `os_shapes` is returned unchanged whatever `os` is. Returns nullopt
/// for a kind that needs an OS when `os` is not one of its shapes (never a guess).
[[nodiscard]] std::optional<LiveKind> resolve_kind_for_os(const LiveKind& kind, std::string_view os);

/// Every `rest_v1` token, in table order, and the same joined by `separator` (for the refusal text
/// of a surface, so the list is never typed by hand).
std::vector<std::string> rest_kind_tokens();
std::string rest_kind_list(std::string_view separator);

/// Every token of the table, in table order (the dashboard's historical order). The closed metric
/// label vocabulary in live_outcome.hpp is cross-checked against this list by a test.
std::vector<std::string> dashboard_kind_tokens();

/// True when `fields` (one parsed row of a generic kind, padded to its columns) is a status row of
/// `kind`: all tests of any one `status_rows` entry hold. A column past the row's end counts as "".
[[nodiscard]] bool is_status_row(const LiveKind& kind, const std::vector<std::string>& fields);

// ── Line / field helpers ─────────────────────────────────────────────────────────

/// Split newline-joined write_output() lines: tolerate a trailing '\r' and drop empty
/// lines (matches both legacy renderers). An INTERIOR '\r' is kept verbatim: this is NOT the
/// same splitter as `split_output_lines` (result_parsing.hpp, which deletes every '\r' because
/// its rows feed the SSE stream) nor `rs_matcher`'s (which keeps even a trailing '\r'; its
/// cells decide result-set MEMBERSHIP, so it must not change silently). The three divergences
/// are pinned by tests in test_result_set_matcher.cpp.
std::vector<std::string> split_lines(const std::string& output);

/// Split one pipe-delimited line into fields (empty trailing field preserved). A non-zero
/// `max_fields` stops the split once that many fields exist: the last one is then the text up to
/// its own pipe, not the rest of the line, and later fields are never built. A caller that reads
/// only its first N columns passes N, so a line that is mostly pipes cannot build one string per
/// pipe.
std::vector<std::string> pipe_fields(const std::string& line, std::size_t max_fields = 0);

// ── Typed parsers (bounds-safe on any input; a malformed line is skipped or yields a
// best-effort row, never an out-of-range access) ──────────────────────────────────

struct ProcRow {
    std::int64_t pid{0};
    std::string name;
    std::string sha256;
    std::string path;
};

/// Parse `proc|pid|name|sha256|path` rows (tolerate the shorter `proc|pid|name` and
/// `proc|pid|name|sha256` forms). There is no row cap here: the caller bounds the rows. When
/// `skipped` is non-null, every non-empty line that produced no row is appended to it, in order
/// (at most kMaxLiveRows lines are kept). When `skipped_dropped` is also non-null it receives the
/// COUNT of such lines that were not kept because the bound was reached, so a caller can report the
/// true total of non-data lines (up to the first cut: a parser that stops at its data-row cap never
/// visits the lines after it) and treat a non-zero count as a cut answer (same for the two
/// parsers below).
std::vector<ProcRow> parse_processes(const std::string& output,
                                     std::vector<std::string>* skipped = nullptr,
                                     std::size_t* skipped_dropped = nullptr);

struct Uptime {
    std::optional<std::string> display; // present iff an `uptime_display|` line existed
    std::optional<std::int64_t> seconds;
};

/// `skipped` as for parse_processes: the non-empty lines that set neither field.
Uptime parse_uptime(const std::string& output, std::vector<std::string>* skipped = nullptr,
                    std::size_t* skipped_dropped = nullptr);

/// processes/list_tree: `proc|pid|ppid|name|sha256|path`. A pid above UINT32_MAX drops the
/// row (it is a skipped line); a ppid above it (or unparseable) becomes 0 (root). At most
/// kMaxLiveRows rows are kept: a further data row stops the parse and sets `*rows_capped` (when
/// non-null), so a caller can tell a cut tree from a whole one. `skipped` and `skipped_dropped` are
/// as for parse_processes: every non-empty line that produced no row (a foreign prefix, a short or
/// unparseable row) is appended to `skipped` (at most kMaxLiveRows kept) and the rest are counted.
std::vector<LiveProcNode> parse_process_tree(const std::string& output,
                                             std::vector<std::string>* skipped = nullptr,
                                             std::size_t* skipped_dropped = nullptr,
                                             bool* rows_capped = nullptr);

/// network_diag/connections for the process_tree join: `conn|tcp|lip|lport|rip|rport|pid`
/// (Windows and macOS emit the pid; Linux emits the socket inode in that field, so it is never
/// joined: `plan_process_tree_connections`). A pid above UINT32_MAX drops the row. The three
/// out-parameters are as for parse_process_tree.
std::vector<LiveConn> parse_process_conns(const std::string& output,
                                          std::vector<std::string>* skipped = nullptr,
                                          std::size_t* skipped_dropped = nullptr,
                                          bool* rows_capped = nullptr);

/// The two closed reasons a kind's SECOND command is not dispatched (the rest of the vocabulary of
/// `connections_omitted_reason` is the LiveOutcome tokens, live_outcome.hpp `to_token`).
inline constexpr std::string_view kConnectionsNoPidAttribution = "no_pid_attribution";
inline constexpr std::string_view kConnectionsOsUnknown = "os_unknown";

/// Whether process_tree dispatches its second command (network_diag/connections) for a device whose
/// registered OS is `agent_os`, and why not. Windows and macOS: yes. Linux: no (`no_pid_attribution`:
/// the agent writes the socket inode where the join needs a pid). Anything else, empty and `?`
/// included: no (`os_unknown`; the tree is still served, never refused for want of the OS).
struct LiveConnectionsPlan {
    bool dispatch{false};
    /// Empty iff `dispatch`. Always one of the static `kConnections*` constants, so it never dangles
    /// and may outlive the `agent_os` argument it was computed from.
    std::string_view skip_reason;
};
[[nodiscard]] LiveConnectionsPlan plan_process_tree_connections(std::string_view agent_os);

/// The most connections one tree node carries in the JSON answer (the rest are counted in the node's
/// `connections_total`). One value for REST and MCP, so the two surfaces cannot drift.
inline constexpr std::size_t kLiveTreeMaxConnsPerNode = 16;

/// Byte bounds on the device's free text in a process_tree answer (cut on a character boundary after
/// invalid bytes are replaced; a cut field is counted in a note). An address is at most 45 bytes as an
/// IPv6 literal (64 leaves room for a zone id); a process name is at most 260 UTF-16 units on
/// Windows (1024 bytes covers any realistic one); a hex SHA-256 is 64; a path is PATH_MAX on Linux
/// and macOS (4096; a longer Windows extended path is cut).
inline constexpr std::size_t kLiveTreeMaxAddrBytes = 64;
inline constexpr std::size_t kLiveTreeMaxNameBytes = 1024;
inline constexpr std::size_t kLiveTreeMaxHashBytes = 128;
inline constexpr std::size_t kLiveTreeMaxPathBytes = 4096;

/// The most bytes the rendered `processes[]` of one answer may take (8 MiB, twice the 4 MiB REST
/// device-output cap: the JSON keys and the joined connections add to the device's own text, and
/// nothing legitimate comes near it). Past it the list is cut at a node boundary and the answer is
/// `truncated` (REST refuses it as `output_too_large`, MCP flags it). One value for both surfaces.
inline constexpr std::size_t kLiveTreeMaxBodyBytes = 8u * 1024u * 1024u;

struct LiveServices {
    std::vector<LiveService> rows;
    int running = 0; ///< rows whose status contains "run" (case-insensitive)
};

/// services/list. Windows `svc|name|display|status|startup`, Linux
/// `svc|name|status|desc`, macOS `svc|label|pid|status[|startup]`. `agent_os` is the
/// device record's OS (authoritative; "darwin"/"macos" selects the macOS shapes); empty
/// when the lookup was unavailable, in which case 4-field rows are content-sniffed and
/// 5-field rows default to the Windows shape.
LiveServices parse_services(const std::string& output, const std::string& agent_os);

std::vector<LiveUserRow> parse_users(const std::string& output);
std::vector<LiveNetAddr> parse_netconfig(const std::string& output);
std::vector<LiveArpEntry> parse_arp(const std::string& output);
std::vector<LiveDnsEntry> parse_dns_cache(const std::string& output);
std::vector<LiveListen> parse_listening(const std::string& output);
std::vector<LiveConnRow> parse_connections(const std::string& output);

struct LiveCaptureSources {
    std::vector<LiveCaptureSource> rows;
    int on = 0; ///< rows whose source is enabled
};

/// echo/status: `config|<src>_enabled|v`, `config|<src>_rows|N`. A row exists only for a
/// source the agent reported (its `<src>_enabled` key is present).
LiveCaptureSources parse_capture_sources(const std::string& output);

/// One Echo capture source of the JSON surfaces (echo/status). `enabled` is the agent's tri-state
/// token verbatim: `true`, `false` or `errored` (the stored value could not be read as either).
/// `rows` is the row count of the source's finest storage tier, not an event count; -1 = the agent
/// reported none or an unparseable one.
struct LiveCaptureStatusSource {
    std::string name;
    std::string enabled;
    long long rows = -1;
};

/// echo/status read for the JSON surfaces (REST and MCP): one entry per `config|<name>_enabled|<v>`
/// line the agent wrote, in the agent's order, NOT the dashboard's hand-held list of eleven (the
/// dashboard keeps `parse_capture_sources`). `notes` holds only the lines that qualify the read: an
/// `_enabled` line with a value other than true, false or errored (no source is built from it), a
/// repeated `_enabled` key (the first wins), an `_enabled` key whose name is not a plausible source
/// name, a `_rows` value that is not a number, a `storage_state|` line other than `ok`, a
/// `db_health|` line other than `ok` and a `config|warehouse_tables_ok|` line other than `true`. The other lines (capture methods, counters, storage figures) are
/// deliberately not served. `capped` is true when a further source existed past kMaxLiveRows or a
/// further qualifying line was dropped at that bound (`notes_dropped`, counted and never kept).
struct LiveCaptureStatus {
    std::vector<LiveCaptureStatusSource> sources;
    std::vector<std::string> notes;
    /// How many qualifying lines were dropped because `notes` already held kMaxLiveRows (0 iff no
    /// line was dropped for that reason).
    std::size_t notes_dropped = 0;
    bool capped = false;
};

LiveCaptureStatus parse_capture_status(const std::string& output);

struct LiveDisks {
    std::vector<LiveDiskVolume> rows;
    int worst_used = -1; ///< highest %-used over MEASURED (total > 0) volumes; -1 = none
    /// True only when a further parseable `disk|` row existed past kMaxLiveRows (exactly
    /// kMaxLiveRows rows is not a cap hit).
    bool rows_capped = false;
};

/// disk_space/free: `disk|<path>|<total>|<free>|<percent_used>`; percent clamped 0..100. `skipped`
/// as for parse_processes: the non-empty lines that produced no row.
LiveDisks parse_disk(const std::string& output, std::vector<std::string>* skipped = nullptr,
                     std::size_t* skipped_dropped = nullptr);

struct LiveGenericRows {
    std::vector<std::vector<std::string>> rows; ///< prefix token dropped, padded/trimmed to columns
    std::vector<std::string> raw_rows;          ///< non-matching lines, preserved verbatim
    /// True only when a further data row existed past kMaxLiveRows (exactly kMaxLiveRows rows is
    /// not a cap hit).
    bool rows_capped = false;
    /// True when a non-matching line was dropped because rows + raw_rows had reached
    /// kMaxLiveRows.
    bool raw_rows_capped = false;
    /// How many non-matching lines were dropped for that reason (0 iff `raw_rows_capped` is false).
    /// Counted so the note total a renderer reports includes them.
    std::size_t raw_rows_dropped = 0;
};

/// The generic kinds (every kind with `columns`: the physical-kit kinds, adapters, wifi and, for the
/// JSON surfaces, users, netconfig, arp, dns_cache, listening and connections, plus services once
/// resolve_kind_for_os has given it the device OS's columns and absorb rule): flat
/// `<row_prefix>|field...` rows per `kind.columns`. A line
/// under any other prefix is kept verbatim in `raw_rows`. Bounds: `rows` never exceeds
/// kMaxLiveRows (parsing stops at the first further data row, which sets `rows_capped`), and a raw
/// line is kept only while rows.size() + raw_rows.size() is still below kMaxLiveRows (a dropped
/// one sets `raw_rows_capped`). The two bounds are
/// therefore NOT one combined cap: raw lines arriving before the data rows can fill
/// raw_rows to kMaxLiveRows and rows can then still grow to kMaxLiveRows, so the
/// combined total can reach 2 x kMaxLiveRows.
/// A kind with an absorb rule (`LiveKind::absorb_column`) keeps a row that has more cells than columns:
/// the surplus joins the free-text cell instead of being trimmed (a pipe in a service description or a
/// Windows display name, which the agent does not escape, never moves a later cell).
LiveGenericRows parse_generic_rows(const LiveKind& kind, const std::string& output);

} // namespace yuzu::server::live
