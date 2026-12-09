#pragma once

/// @file live_outcome.hpp
/// PURE closed vocabulary for the per-device live read (REST `POST /api/v1/dex/devices/{id}/live`
/// and MCP `get_device_live`): the outcome token, the two metric label sets and the typed result
/// status of the answer.
///
/// `yuzu_server_live_requests_total{surface, kind, outcome}` takes every label value from this
/// header, never from caller input, so its cardinality is bounded by construction:
///   - `surface` is `to_token(LiveSurface)`: rest | mcp;
///   - `kind` is `kind_label()`: one of the 22 live kind names or `unknown` (anything else collapses
///     to unknown, so a caller-supplied string is never a label value);
///   - `outcome` is `to_token(LiveOutcome)`.
///
/// Header-only, no includes beyond the standard library, enrolled in the `device` seam-closure
/// family. The `to_token` switches deliberately have NO `default:` so that a new enumerator is a
/// -Wswitch build failure until it is given a token.

#include <array>
#include <cstddef>
#include <functional>
#include <string_view>

namespace yuzu::server::live {

/// Which surface served the read. The metric label `surface`.
enum class LiveSurface {
    kRest,
    kMcp,
};

[[nodiscard]] constexpr std::string_view to_token(LiveSurface s) noexcept {
    switch (s) {
    case LiveSurface::kRest:
        return "rest";
    case LiveSurface::kMcp:
        return "mcp";
    }
    return "rest"; // unreachable for a valid enumerator; keeps the function total
}

/// The two metric names of the live read, in ONE place so the REST route, the MCP tool, the
/// quarantine release wait and the boot-time pre-seeding cannot spell them differently.
/// `kLiveRequestsMetric` is the counter `{surface, kind, outcome}`; `kLiveInFlightMetric` is the
/// gauge mirroring the `kLiveRead` lease count of the shared held-open budget.
inline constexpr char kLiveRequestsMetric[] = "yuzu_server_live_requests_total";
inline constexpr char kLiveInFlightMetric[] = "yuzu_server_live_in_flight";

/// The request counter of the two per-device DEX Echo reads (the canned performance and
/// per-application queries), `kDexEchoReadRequestsMetric{surface, read, outcome}`. It is a counter
/// of its own, not a kind of `kLiveRequestsMetric`, so the 22-kind vocabulary of that counter and
/// its series count do not move. `surface` is a `LiveSurface` token, `outcome` a `LiveOutcome`
/// token and `read` one entry of `kAllDexEchoReads`. The reads lease the same held-open
/// `kLiveRead` budget as the live reads, so `kLiveInFlightMetric` counts them too.
inline constexpr char kDexEchoReadRequestsMetric[] = "yuzu_server_dex_device_read_requests_total";
/// Every value of the `read` label of `kDexEchoReadRequestsMetric`, for the boot-time pre-seeding.
inline constexpr std::array<std::string_view, 2> kAllDexEchoReads = {"perf", "procperf"};

/// Two bounded observability counters of the dashboard live card and its sibling surfaces. Neither
/// carries a command id, device id or session label, and neither moves on a genuine miss.
///   `kLiveCeilingNoVerdictMetric{surface}`: the service-token ceiling reached NO verdict
///     (`LiveCeilingDecision::Result::kNoVerdict`: the ceiling function is unwired, or the kind has
///     no pair), so a service-scoped session was refused. On the dashboard nothing else records it; REST and MCP
///     also book it as `not_configured` in `kLiveRequestsMetric`, which has other causes.
///   `kLiveRecordLookupDegradedMetric{reason}`: the dashboard result poll's dispatch-record read
///     degraded (it fails closed and reads no stored row). A miss or a mismatch is NOT counted: a
///     counter of those would signal which command ids exist.
inline constexpr char kLiveCeilingNoVerdictMetric[] = "yuzu_server_live_ceiling_no_verdict_total";
inline constexpr char kLiveRecordLookupDegradedMetric[] =
    "yuzu_server_live_result_record_lookup_degraded_total";

/// The closed `surface` label set of `kLiveCeilingNoVerdictMetric` (the dashboard card is a third
/// surface beside `LiveSurface`, which labels `kLiveRequestsMetric` and stays two).
inline constexpr std::array<std::string_view, 3> kCeilingNoVerdictSurfaces = {"dashboard", "rest",
                                                                               "mcp"};

/// The closed `reason` label set of `kLiveRecordLookupDegradedMetric`; `other` is last.
inline constexpr std::array<std::string_view, 4> kRecordLookupDegradeReasons = {
    "pool_exhausted", "query_failed", "tracker_unavailable", "other"};
static_assert(kRecordLookupDegradeReasons.back() == std::string_view("other"),
              "`other` must be the last entry: record_lookup_degrade_label() stops one short");

/// The metric label for a degrade reason text: the matching entry (the label is that entry, never
/// the argument), else `other`, so an unexpected string is never a label value.
[[nodiscard]] constexpr std::string_view
record_lookup_degrade_label(std::string_view reason) noexcept {
    for (std::size_t i = 0; i + 1 < kRecordLookupDegradeReasons.size(); ++i)
        if (reason == kRecordLookupDegradeReasons[i])
            return kRecordLookupDegradeReasons[i];
    return "other";
}

/// The SECOND degraded-record-read counter, for the poll surfaces other than the device card (the
/// Echo tree, hardware CI and DEX perf/procperf polls): `kPollRecordLookupDegradedMetric
/// {surface, reason}`. Same rule as the first: it moves only on a real lookup degrade (the
/// `PollBindVerdict::degrade_reason` of `decide_poll_record_bind`), never on a miss, a mismatch or
/// an owner refusal, so it signals nothing about which command ids exist. It is a SEPARATE series
/// from `kLiveRecordLookupDegradedMetric` (whose alert is sized for the device card's poll volume)
/// and no alert is attached to it. `reason` is the SAME closed set as the first counter.
inline constexpr char kPollRecordLookupDegradedMetric[] =
    "yuzu_server_poll_record_lookup_degraded_total";

/// The closed `surface` label set of `kPollRecordLookupDegradedMetric`; `other` is last. Adding a
/// surface means inserting it before `other` and nothing else here changes.
inline constexpr std::array<std::string_view, 4> kPollRecordDegradeSurfaces = {
    "echo_tree", "hardware_ci", "dex_perf", "other"};
static_assert(kPollRecordDegradeSurfaces.back() == std::string_view("other"),
              "`other` must be the last entry: poll_record_degrade_surface_label() stops one short");

/// The metric label for a surface text: the matching entry (the label is that entry, never the
/// argument), else `other`, so an unexpected string is never a label value.
[[nodiscard]] constexpr std::string_view
poll_record_degrade_surface_label(std::string_view surface) noexcept {
    for (std::size_t i = 0; i + 1 < kPollRecordDegradeSurfaces.size(); ++i)
        if (surface == kPollRecordDegradeSurfaces[i])
            return kPollRecordDegradeSurfaces[i];
    return "other";
}

/// What a route that binds a poll to its dispatch record is handed to report a lookup degrade:
/// `(surface, reason)`, both raw text (the implementation collapses each onto its closed label
/// set). An empty function counts nothing. The route includes no metrics header: the server builds
/// it once from the registry (`make_poll_record_degrade_fn`, poll_record_degrade_metric.hpp).
using PollRecordDegradeFn = std::function<void(std::string_view surface, std::string_view reason)>;

/// Every value `kind_label` can return: the 22 live kind names (the rows of the kind table in
/// live_model.cpp, served or not) and `unknown`, so the boot-time pre-seeding walks the closed set.
/// The vocabulary is the whole table now so that serving another kind never changes the label set
/// or the series count; tests/unit/server/test_live_outcome.cpp cross-checks it against the table
/// in both directions. `unknown` is last.
inline constexpr std::array<std::string_view, 23> kAllKindLabels = {
    "uptime",     "processes", "process_tree",  "services",   "users",           "netconfig",
    "arp",        "dns_cache", "listening",     "connections", "capture_sources", "disk",
    "hw_disks",   "hw_memory", "hw_processors", "hw_drivers", "battery",         "thermal",
    "smart",      "volumes",   "adapters",      "wifi",       "unknown"};
/// `kind_label` reads every entry but the last as a kind name and returns the last (`unknown`) for
/// anything else, so `unknown` must stay last; a kind appended after it would never be a label.
static_assert(kAllKindLabels.back() == std::string_view("unknown"),
              "`unknown` must be the last entry of kAllKindLabels: kind_label() stops one short of it");
/// Every `LiveSurface`, for the same walk.
inline constexpr std::array<LiveSurface, 2> kAllLiveSurfaces = {LiveSurface::kRest, LiveSurface::kMcp};

/// The metric label `kind`: the matching entry of `kAllKindLabels` (the label is that entry, never
/// the argument), else `unknown`. A caller-supplied kind is therefore never used as a label value.
[[nodiscard]] constexpr std::string_view kind_label(std::string_view kind) noexcept {
    for (std::size_t i = 0; i + 1 < kAllKindLabels.size(); ++i)
        if (kind == kAllKindLabels[i])
            return kAllKindLabels[i];
    return "unknown";
}

/// How a live read ended. A CLOSED set: the metric label `outcome`.
enum class LiveOutcome {
    kOk,
    kNotConfigured,        ///< a required seam (response store, dispatch, caller) is not wired
    kGateRefused,          ///< a permission or scope gate refused the caller
    kBadKind,              ///< the kind is not one the surface serves
    kUnavailable,          ///< nothing was sent and no more specific cause applies (device offline, OS unreadable, or the permanent unsupported-OS refusal)
    kOverBudgetPrincipal,  ///< StreamBudget per-principal cap
    kOverBudgetSurface,    ///< StreamBudget surface cap
    kOverBudgetGlobal,     ///< StreamBudget global cap
    kAuditFailed,          ///< the `requested` audit row could not be written (fail closed)
    kPermissionRevoked,    ///< a grant was withdrawn between the first check and the re-decision
    kCallerUnresolved,     ///< the caller could not be re-derived at the re-decision
    kDispatchDenied,       ///< the dispatch chokepoint refused the (plugin, action) pair
    kInvalidScope,         ///< zero-reach cause
    kContainmentUnreadable, ///< zero-reach cause
    kRouteUnreadable,      ///< zero-reach cause
    kOsGateUnreadable,     ///< zero-reach cause
    kQuarantined,          ///< zero-reach cause
    kPluginNotFound,       ///< zero-reach cause
    kKillSwitchedOs,       ///< zero-reach cause
    kDeviceFailed,         ///< a terminal failure row came back from the device
    kDeviceError,          ///< the device answered with an `error|` line
    kOutputTooLarge,       ///< the device output exceeded the byte cap and the surface refuses
    kTimeout,              ///< nothing at all came back from the device inside the poll budget
    kStoreDegraded,        ///< every poll read of the response store degraded
    kInternal,             ///< an unexpected exception
    kTierRefused,          ///< the MCP tier does not allow the Execute pair
    kReadOnlyRefused,      ///< refused under --mcp-read-only
    kApprovalRefused,      ///< a token that requires approval for this tool
    kShuttingDown,         ///< the server is draining or stopping; the read was refused or abandoned
    kIncomplete,           ///< the device sent output but never a terminal row inside the budget
    kGateUnreadable,       ///< the permission store could not be read at the re-decision (not a revocation)
    kBadDeviceId,          ///< the REST device id (the path id) was over-long or carried a control byte: refused before any gate or audit row
    kTargetResolutionFailed, ///< zero-reach cause
    kNoTargets,              ///< zero-reach cause
};

[[nodiscard]] constexpr std::string_view to_token(LiveOutcome o) noexcept {
    switch (o) {
    case LiveOutcome::kOk:
        return "ok";
    case LiveOutcome::kNotConfigured:
        return "not_configured";
    case LiveOutcome::kGateRefused:
        return "gate_refused";
    case LiveOutcome::kBadKind:
        return "bad_kind";
    case LiveOutcome::kUnavailable:
        return "unavailable";
    case LiveOutcome::kOverBudgetPrincipal:
        return "over_budget_principal";
    case LiveOutcome::kOverBudgetSurface:
        return "over_budget_surface";
    case LiveOutcome::kOverBudgetGlobal:
        return "over_budget_global";
    case LiveOutcome::kAuditFailed:
        return "audit_failed";
    case LiveOutcome::kPermissionRevoked:
        return "permission_revoked";
    case LiveOutcome::kCallerUnresolved:
        return "caller_unresolved";
    case LiveOutcome::kDispatchDenied:
        return "dispatch_denied";
    case LiveOutcome::kInvalidScope:
        return "invalid_scope";
    case LiveOutcome::kContainmentUnreadable:
        return "containment_unreadable";
    case LiveOutcome::kRouteUnreadable:
        return "route_unreadable";
    case LiveOutcome::kOsGateUnreadable:
        return "os_gate_unreadable";
    case LiveOutcome::kQuarantined:
        return "quarantined";
    case LiveOutcome::kPluginNotFound:
        return "plugin_not_found";
    case LiveOutcome::kKillSwitchedOs:
        return "kill_switched_os";
    case LiveOutcome::kDeviceFailed:
        return "device_failed";
    case LiveOutcome::kDeviceError:
        return "device_error";
    case LiveOutcome::kOutputTooLarge:
        return "output_too_large";
    case LiveOutcome::kTimeout:
        return "timeout";
    case LiveOutcome::kStoreDegraded:
        return "store_degraded";
    case LiveOutcome::kInternal:
        return "internal";
    case LiveOutcome::kTierRefused:
        return "tier_refused";
    case LiveOutcome::kReadOnlyRefused:
        return "read_only_refused";
    case LiveOutcome::kApprovalRefused:
        return "approval_refused";
    case LiveOutcome::kShuttingDown:
        return "shutting_down";
    case LiveOutcome::kIncomplete:
        return "incomplete";
    case LiveOutcome::kGateUnreadable:
        return "gate_unreadable";
    case LiveOutcome::kBadDeviceId:
        return "bad_device_id";
    case LiveOutcome::kTargetResolutionFailed:
        return "target_resolution_failed";
    case LiveOutcome::kNoTargets:
        return "no_targets";
    }
    return "internal"; // unreachable for a valid enumerator; keeps the function total
}

/// Every enumerator, in declaration order, so a test (and any exporter that pre-registers label
/// values) can walk the closed set. The `static_assert` ties its length to the last enumerator:
/// a new enumerator appended after `kNoTargets` must update both, and the `to_token`
/// switch above refuses to compile until it has a token.
inline constexpr std::array<LiveOutcome, 34> kAllLiveOutcomes = {
    LiveOutcome::kOk,
    LiveOutcome::kNotConfigured,
    LiveOutcome::kGateRefused,
    LiveOutcome::kBadKind,
    LiveOutcome::kUnavailable,
    LiveOutcome::kOverBudgetPrincipal,
    LiveOutcome::kOverBudgetSurface,
    LiveOutcome::kOverBudgetGlobal,
    LiveOutcome::kAuditFailed,
    LiveOutcome::kPermissionRevoked,
    LiveOutcome::kCallerUnresolved,
    LiveOutcome::kDispatchDenied,
    LiveOutcome::kInvalidScope,
    LiveOutcome::kContainmentUnreadable,
    LiveOutcome::kRouteUnreadable,
    LiveOutcome::kOsGateUnreadable,
    LiveOutcome::kQuarantined,
    LiveOutcome::kPluginNotFound,
    LiveOutcome::kKillSwitchedOs,
    LiveOutcome::kDeviceFailed,
    LiveOutcome::kDeviceError,
    LiveOutcome::kOutputTooLarge,
    LiveOutcome::kTimeout,
    LiveOutcome::kStoreDegraded,
    LiveOutcome::kInternal,
    LiveOutcome::kTierRefused,
    LiveOutcome::kReadOnlyRefused,
    LiveOutcome::kApprovalRefused,
    LiveOutcome::kShuttingDown,
    LiveOutcome::kIncomplete,
    LiveOutcome::kGateUnreadable,
    LiveOutcome::kBadDeviceId,
    LiveOutcome::kTargetResolutionFailed,
    LiveOutcome::kNoTargets,
};
static_assert(kAllLiveOutcomes.size() ==
                  static_cast<std::size_t>(LiveOutcome::kNoTargets) + 1,
              "kAllLiveOutcomes must list every LiveOutcome enumerator");

// ── The typed result status a plugin reported for its answer ─────────────────────────────────

/// The plugin's own typed status for the answer (agent.proto `PluginResultStatus`, stored per
/// response row as `plugin_result_status`), as the `result_status` field of the live result body on
/// every kind and on both surfaces. It is NOT a metric label and NOT an outcome: a read whose
/// device answered stays `ok` however the plugin graded its own answer.
///
/// The enumerators are ordered from the least to the most severe, so the WORST of several rows is
/// the largest enumerator (`worse`). `kUndeclared` is the least: a response row that carries no
/// typed status (every chunk row but the terminal one on the direct path, and any plugin that never
/// reported one) must not hide a typed status on another row of the same answer. After it come
/// `kOk` (the plugin reported success), `kConstrained` (it examined only part of what was asked, so
/// the rows may be incomplete), `kUnavailable` (the source could not be read, so the rows say
/// nothing) and `kPermissionDenied` (the source refused the agent, so the cause is a privilege and
/// not a fault).
enum class LiveResultStatus : unsigned char {
    kUndeclared,
    kOk,
    kConstrained,
    kUnavailable,
    kPermissionDenied,
};

[[nodiscard]] constexpr std::string_view to_token(LiveResultStatus s) noexcept {
    switch (s) {
    case LiveResultStatus::kUndeclared:
        return "undeclared";
    case LiveResultStatus::kOk:
        return "ok";
    case LiveResultStatus::kConstrained:
        return "constrained";
    case LiveResultStatus::kUnavailable:
        return "unavailable";
    case LiveResultStatus::kPermissionDenied:
        return "permission_denied";
    }
    return "undeclared"; // unreachable for a valid enumerator; keeps the function total
}

/// The closed vocabulary of `result_status`, least to most severe: the OpenAPI and MCP schemas
/// declare exactly this enum, and a test pins them to it.
inline constexpr std::array<LiveResultStatus, 5> kAllLiveResultStatuses = {
    LiveResultStatus::kUndeclared, LiveResultStatus::kOk, LiveResultStatus::kConstrained,
    LiveResultStatus::kUnavailable, LiveResultStatus::kPermissionDenied};
static_assert(kAllLiveResultStatuses.size() ==
                  static_cast<std::size_t>(LiveResultStatus::kPermissionDenied) + 1,
              "kAllLiveResultStatuses must list every LiveResultStatus enumerator");

/// The stored wire value (agent.proto `PluginResultStatus`: 0 undeclared, 1 ok, 2 unavailable,
/// 3 permission_denied, 4 constrained) as this vocabulary. A value outside the declared range
/// (including a negative one, or a status a newer agent adds) is `kConstrained`, never kept raw
/// and never the least severe value: a status this server cannot read could not be graded
/// complete, and reading it as `kUndeclared` would let a possibly failed read look unremarkable.
/// Note that the wire order is NOT the severity order.
[[nodiscard]] constexpr LiveResultStatus live_result_status_from_wire(int wire) noexcept {
    switch (wire) {
    case 1:
        return LiveResultStatus::kOk;
    case 2:
        return LiveResultStatus::kUnavailable;
    case 3:
        return LiveResultStatus::kPermissionDenied;
    case 0:
        return LiveResultStatus::kUndeclared;
    case 4:
    default:
        return LiveResultStatus::kConstrained;
    }
}

/// The more severe of two statuses (the enumerator order above).
[[nodiscard]] constexpr LiveResultStatus worse(LiveResultStatus a, LiveResultStatus b) noexcept {
    return static_cast<unsigned char>(a) >= static_cast<unsigned char>(b) ? a : b;
}

} // namespace yuzu::server::live
