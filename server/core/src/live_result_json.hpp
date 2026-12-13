#pragma once

/// @file live_result_json.hpp
/// The ONE JSON builder for a per-device live read's `data` object, shared by the REST route
/// (`POST /api/v1/dex/devices/{id}/live`) and the MCP tool `get_device_live`, so the two
/// surfaces cannot drift.
///
/// Shapes (`kind` and `result_status` first, `notes` and `count` last):
///   uptime    {kind, result_status, uptime_display?, uptime_seconds?, notes}
///   processes {kind, result_status, processes[{pid,name,sha256,path}], notes, count}
///   disk      {kind, result_status, filesystems[{path,total_bytes,free_bytes,percent_used}], notes, count}
///   generic   {kind, result_status, columns[], rows[[cell...]], raw_rows[], notes, count}
///   services  the generic shape with `os` (windows, linux or darwin) after `result_status`: the
///             columns depend on the device OS (windows name, display_name, status, startup; linux
///             name, status, description; darwin label, pid, last_exit_status, startup). A free-text
///             cell that holds a pipe is absorbed, never shifted (the agent writes it unescaped); the
///             darwin answer never states a run state, only `pid` and the launchctl last exit status
///   capture_sources  {kind, result_status, sources[{name, enabled, rows}], notes, count}: `enabled`
///             is the agent's tri-state `true`, `false` or `errored` and `rows` the row count of the
///             source's finest tier (null when not reported)
///   process_tree  {kind, result_status, processes[{pid, ppid, depth, name, sha256, path,
///             connections?[{local_port, remote_addr, remote_port}], connections_total?}],
///             connections_omitted, connections_omitted_reason?, connections_result_status?,
///             connections_unattributed?, notes, count}: a FLAT list in depth-first order (a parent
///             before its children, siblings by pid); `ppid` and `depth` carry the tree, so a client
///             rebuilds it without nesting. A ppid that names no listed process, 0 or the node's own
///             pid makes a root (depth 0); a node an ancestry cycle leaves unreachable is shown as a
///             root too, so no process vanishes. The connections are a SECOND command, joined by pid:
///             `connections_omitted` is false when they were read (a node with none simply has no
///             `connections`; `connections` holds at most kLiveTreeMaxConnsPerNode, and
///             `connections_total` carries the true count whenever the node has any), and true when
///             they were not, with `connections_omitted_reason` one closed token (`no_pid_attribution`
///             on Linux, `os_unknown`, or an outcome token such as `dispatch_denied`, `timeout`,
///             `incomplete`, `device_error`, `output_too_large`). An omission is never a failed
///             request. `connections_unattributed` counts the read connections whose pid is no
///             listed process. A pid that several nodes share lists its connections on the FIRST
///             of them only; the others carry `connections_total` alone (one note says so). Every
///             free-text field is cut to its kLiveTreeMax*Bytes bound, and the whole `processes`
///             list to kLiveTreeMaxBodyBytes (a cut list is `truncated`). A connection cut (a node over its cap, or more attached connections
///             than the node cap) is NOT `truncated`: it is `connections_total` above the length of
///             `connections` plus a note. `result_status` is the tree's; the connections' own grade
///             is `connections_result_status`.
/// `notes_omitted` follows `notes` only when notes were left out.
///
/// `result_status` is on EVERY kind: the typed status the plugin reported for its own answer, the
/// worst over the response rows read (live_outcome.hpp `LiveResultStatus`: undeclared, ok,
/// constrained, unavailable or permission_denied, least to most severe). It is the plugin's
/// grading, not an outcome: a read that answered stays a 200 whatever it says, and a caller that
/// treats an empty `rows` as "nothing there" must read it first (a `constrained`, `unavailable` or
/// `permission_denied` answer with no rows is "could not read", not "none"). `undeclared` means no row carried one. A generic kind is one whose
/// table row declares `columns` (the physical-kit kinds and the flat-table kinds); every cell is the device's text.
///
/// `notes` versus `raw_rows` (the rule):
///   - `notes` is the machine-attention channel, present on EVERY kind: the plugin lines that are
///     NOT data rows, so a caller can see why a kind has no data row (read them with `result_status`:
///     a failed read that still wrote a status line can answer count 0). A line is a note
///     when it is a non-empty output line that no data row was built from (a foreign prefix, an
///     `error|` line in the middle of the output, an unparseable `uptime_seconds|unknown`), or, for
///     a generic kind, a data-prefix row that the kind's `status_rows` name as a status row (a
///     placeholder row, `thermal|unavailable|...`, a battery that is not present). Such a status
///     row is rendered as the row prefix and its columns joined by `|` without trailing empty
///     columns. Notes are bounded: at most kLiveMaxNotes entries, each cut to kLiveNoteMaxBytes
///     bytes at a character boundary (invalid bytes are replaced first); `notes_omitted` counts the
///     ones left out, including non-data lines the parser dropped at its own kMaxLiveRows bound
///     (counted, not kept; such an answer is also `truncated`). A status row is moved out of `rows` and `count`.
///   - `raw_rows` exists on generic kinds only and is the verbatim list of lines that do not start
///     with the kind's row prefix (the dashboard's diagnostic rows). It is NOT cut to
///     kLiveNoteMaxBytes and is not limited to kLiveMaxNotes entries: it holds every such line the
///     parser kept (at most kMaxLiveRows), and `max_rows` cuts it like `rows`. Every raw line is
///     also a note (within the note bounds), so a caller that reads only `notes` misses nothing.
///
/// Counts and the cap-hit signal: `count` is the number of data rows emitted. `truncated` is true
/// when `max_rows` cut `rows`/`raw_rows` (or the processes list), or when the parser's own bound
/// kMaxLiveRows dropped a further row. Exactly kMaxLiveRows rows is not truncation. A truncated
/// answer is never a complete one: REST refuses it (`output_too_large`) and MCP flags it.
///
/// Empty: `empty` is true when the result has no usable content, and each kind decides that: a kind
/// whose table row has `empty_is_normal` is empty only when the device wrote NO output line at all
/// (every plugin leg writes at least one line, a data row or a status row, so a terminal success
/// with nothing written did not answer the question); with any line, no data row is a 200 with
/// `count` 0 and the notes saying why when the plugin did. A kind that ALSO has `no_output_is_normal`
/// (users, netconfig, arp, listening, connections: legs that write nothing on a healthy empty
/// device) is never empty for want of a line: no output at all is a 200 with `count` 0, at the cost
/// that a read which failed silently reads the same (callers read `result_status` and `notes`). Every other kind is empty when it has
/// no data row (`uptime`: neither field). Both surfaces answer an empty result as `device_error`.
///
/// Which kinds render: a kind this unit has a renderer for (uptime, processes, process_tree, disk,
/// capture_sources, services given a device OS, and every kind with `columns`, which includes users, netconfig, arp,
/// dns_cache, listening, connections, adapters and wifi beside the hardware kinds). Which kinds are SERVED is decided by the callers through `resolve_rest_kind`
/// (the `rest_v1` flag); a kind with no renderer returns `std::nullopt` here instead of being
/// rendered as another kind's shape.
///
/// Wire-format parsing stays in live_model.hpp; this unit only maps the parsed fields to JSON.
/// Pure: no store, httplib or HTML. Enrolled in the `device` seam-closure family.

#include "live_model.hpp"
#include "live_outcome.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server::live {

/// The detail text of the `device_error` outcome a surface answers when `LiveResultJson::empty` is
/// true: the device finished without error but returned nothing a caller can use.
inline constexpr std::string_view kLiveNoUsableDataDetail = "the device returned no usable live data";

/// The most `notes` one answer carries, and the byte bound of each (cut at a UTF-8 boundary).
inline constexpr std::size_t kLiveMaxNotes = 16;
inline constexpr std::size_t kLiveNoteMaxBytes = 256;

/// The second command of a two-command kind (process_tree's connections), as the caller reached it.
/// A closed reason, or the device's output.
struct LiveConnectionsRead {
    /// Non-empty: the connections were NOT read, and this is why. One closed token:
    /// `no_pid_attribution`, `os_unknown`, or a LiveOutcome token (`dispatch_denied`,
    /// `plugin_not_found`, `kill_switched_os`, `quarantined`, `timeout`, `incomplete`,
    /// `device_failed`, `device_error`, `output_too_large`, `store_degraded`, `shutting_down`, ...).
    /// Empty: `output` is the connections command's output and `result_status` its grade.
    std::string omitted_reason;
    std::string output;
    LiveResultStatus result_status = LiveResultStatus::kUndeclared;
};

/// What a render needs beyond the first command's output. Aggregate-initialise it by name:
/// `{.agent_os = "windows", .connections = LiveConnectionsRead{...}}`.
struct LiveRenderContext {
    /// The device's registered OS (`windows`, `linux` or `darwin`); only a kind with per-OS shapes
    /// (services) reads it. A borrowed view: the caller keeps the string alive for the duration of the
    /// `live_result_json` call, and nothing in the result refers to it afterwards.
    std::string_view agent_os;
    /// Only process_tree reads it. Absent is read as "the connections were not read":
    /// `connections_omitted` true with reason `unavailable`, never an assumption that there are none.
    std::optional<LiveConnectionsRead> connections;
};

/// One listed process in depth-first order. `depth` is 0 for a root.
struct OrderedNode {
    std::size_t index;
    std::size_t depth;
};

/// Work counters of one `order_process_tree` walk, for a test to pin its bound (the stack never
/// holds more entries than there are nodes, and the walk is linear in them).
struct ProcessTreeWalkStats {
    std::size_t max_stack{0};
    std::size_t pushes{0};
};

/// The process list as a depth-first order, a parent before its children and siblings by pid (then
/// by their order on the wire). Every node appears exactly once. A pid's child list is expanded once,
/// by the first node of that pid the walk reaches, so duplicate pids cost no extra stack. `stats`,
/// when not null, receives the walk's counters. Exported for the unit tests; the surfaces call it only
/// through `live_result_json`.
[[nodiscard]] std::vector<OrderedNode> order_process_tree(const std::vector<LiveProcNode>& nodes,
                                                          ProcessTreeWalkStats* stats);

struct LiveResultJson {
    /// The `data` object, serialised; no envelope fields.
    std::string body;
    /// process_tree only: the connections were not joined, and the closed reason (the same text as
    /// the body's `connections_omitted_reason`), so a caller can audit the omission without parsing
    /// its own body. False and empty for every other kind.
    bool connections_omitted = false;
    std::string connections_omitted_reason;
    /// True iff the answer was cut: `max_rows` cut the rows, or the parser's own row bound dropped
    /// a further row. Also true when the parser dropped a further non-data line at its own bound (uptime included).
    bool truncated = false;
    /// Data rows emitted into `body` (0 for `uptime`).
    std::size_t count = 0;
    /// True when the rendered result has no usable content (see the header comment). Both
    /// surfaces answer such a result as outcome `device_error` with `kLiveNoUsableDataDetail`,
    /// never as a success (a device that returned nothing, or only lines the parser could not read,
    /// did not answer the question).
    bool empty = false;
};

/// Render `output` (the device's plugin output) for `kind`.
///
/// `max_rows` bounds the data rows (and a generic kind's `raw_rows`) emitted; 0 means no bound in
/// THIS unit (a caller that serves an untrusted answer passes a bound: REST passes
/// `kLiveRestMaxRows` and refuses an answer it cut, MCP passes the kind's `mcp_max_rows`). When
/// there are more, only the first `max_rows` are emitted and `truncated` is set. `result_status`
/// is written as the `result_status` field of every kind. Strings are serialised with invalid UTF-8
/// replaced, so the body is always valid JSON.
///
/// `ctx.agent_os` is the device's registered OS (`windows`, `linux` or `darwin`); only a kind that
/// has per-OS shapes (services) reads it, every other kind ignores it. A kind that needs an OS
/// returns `std::nullopt` when it is not one of its shapes (including empty), so a caller that could
/// not resolve the OS never gets a guessed shape. `ctx.connections` is read by process_tree alone.
///
/// Returns `std::nullopt` for a kind this unit has no renderer for.
[[nodiscard]] std::optional<LiveResultJson> live_result_json(
    std::string_view kind, const std::string& output, std::size_t max_rows = 0,
    LiveResultStatus result_status = LiveResultStatus::kUndeclared,
    const LiveRenderContext& ctx = {});

} // namespace yuzu::server::live
