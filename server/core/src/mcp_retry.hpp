#pragma once

/// @file mcp_retry.hpp
/// Named `retry_after_ms` floors for the MCP tool-call surface (#3344, MCP 2g
/// PR 3 remainder / ADR-1005 Decision 16 invariant A5), plus the shared
/// `is_execution_terminal()` predicate the floors' consumers use to decide
/// when a poll hint applies.
///
/// Before this file, `retry_after_ms` was a bare literal (`5000`, `2000`, or
/// `-1`/`null`) repeated independently at ~60 call sites in `mcp_server.cpp` —
/// tuning meant finding and editing every occurrence, and none of it was
/// derived from anything. These constants replace those literals value-for-
/// value (behaviour-preserving) and each carries the mechanical derivation
/// rationale the exec plan asks for in place of a measured
/// dispatch-to-first-result latency histogram (`yuzu_command_duration_seconds`
/// measures full command completion, not first-result — that histogram does
/// not exist).
///
/// Several constants below share a numeric value with a neighbour. That is
/// coincidental historical pricing, not derivation — each comment says so
/// explicitly so a future re-tuning of one does not silently drag the other.
///
/// The live-read helpers below call `live::kind_is_slow`, so a target that
/// includes this header needs live_model.cpp at link time.

#include <cstdint>
#include <string_view>

#include "live_model.hpp" // live::kind_is_slow: the kind table's `slow` flag (pure, no store)

namespace yuzu::server::mcp {

/// `retry_after_ms` for a generic transient store fault on an ERROR-shaped
/// response (the ~39-site bare-`5000` family: response/execution-tracker
/// reads, license/quarantine/KEK/engine-principal/access-review store
/// errors). Mechanical: a degraded store clears on its next successful
/// reconnect/health pass, and the shortest interval this codebase already
/// treats as "a pass could plausibly have happened" is the 3 s stream-tick +
/// write-failure detection window that derived `kMcpStreamCapRetryAfterMs`
/// (`mcp_stream.hpp`) — rounded to the same 5 s this family has always used.
/// Also matches the REST twins' 503 posture at this call class. Preserves the
/// existing wire value; this is a rename, not a re-tuning.
inline constexpr std::int64_t kMcpStoreFaultRetryMs = 5000;

/// The remediation of a /crypto read refused because the Postgres pool is too small to spare it
/// (CryptoReadError::unavailable_until_restart): no retry hint, a retry fails identically.
/// Shared by mcp_tools_crypto.cpp and the `list_issued_certs` branch that stays in mcp_server.cpp.
inline constexpr std::string_view kCryptoPoolTooSmallRemedy =
    "restart the server with a larger --postgres-pool-size; a retry fails identically until then";

/// The remediation of a per-device Guardian read (device-compliance, all-guards; REST and MCP) whose
/// pending-evidence read hit its statement timeout (SQLSTATE 57014, #7217): no retry hint, a retry
/// usually fails identically until the cause clears. Shared by mcp_server.cpp and rest_api_v1.cpp
/// so the two transports cannot drift on the wording.
inline constexpr std::string_view kGuardianCensusDeviceTimeoutRemedy =
    "do not retry in a loop: a retry usually fails identically until the cause clears; "
    "ask an administrator to inspect max(yuzu_server_guardian_census_pending_events) and "
    "yuzu_server_guardian_read_degrade_total{source=\"guardian_census_device\","
    "reason=\"statement_timeout\"}";

/// The message paired with `kGuardianCensusDeviceTimeoutRemedy` on both transports. SQLSTATE 57014
/// is also reported for a lock wait, a loaded database and an administrator cancel, so the cause
/// is stated as the most likely one, not as the only one.
inline constexpr std::string_view kGuardianCensusDeviceTimeoutMessage =
    "the pending-evidence read for this device exceeded its time budget, most likely because of a "
    "large retained pending backlog (a lock wait or a loaded database can also cause it, and an "
    "administrator cancel is reported the same way)";

/// `retry_after_ms` for the plugin-config / API-token rotation family (the
/// ~20-site bare-`2000` family). Anchor: `rotate_api_token`'s existing
/// "mirrors the REST twin's 503 + Retry-After: 2 posture" — the REST 503
/// drill on the sibling `/api/v1/tokens` route already prices one server
/// round trip at 2 s, and this family is that same class of fault (a
/// transient store/secret-backend read, not a multi-second warmup). The 5 s
/// vs 2 s split against `kMcpStoreFaultRetryMs` is historical pricing,
/// preserved as-is — not re-harmonised by this change.
inline constexpr std::int64_t kMcpStoreFaultShortRetryMs = 2000;

/// `retry_after_ms` for a DEX/app-perf provider that has not finished
/// initializing yet (the `a4_data(5000, "retry after server warmup...")`
/// sites). Distinct symbol from `kMcpStoreFaultRetryMs` even though the
/// value is equal today: a warmup clears once, on server start, by a
/// different mechanism than a mid-run store fault recovering — the equal
/// value is coincidental, not a shared derivation, and the two must be free
/// to diverge later without a rename.
inline constexpr std::int64_t kMcpProviderWarmupRetryMs = 5000;

/// `retry_after_ms` for a SUCCESS-shaped result-not-ready poll — the three
/// poll tools (`get_execution_status`, `query_responses`,
/// `get_bundle_result`) when the awaited execution/bundle has not reached a
/// terminal state yet. Mechanical rationale (no dispatch-to-first-result
/// histogram exists to measure from): dispatch fans out over the live gRPC
/// subscribe stream, sub-second; the earliest a repeat poll can observe new
/// state is therefore one agent execute-and-report round trip, and this
/// codebase already prices one server round trip at 2 s (the same
/// Retry-After: 2 REST parity `kMcpStoreFaultShortRetryMs` cites). The equal
/// value to `kMcpStoreFaultShortRetryMs` is coincidental — this floor is
/// priced from round-trip latency, that one from REST 503 parity — kept as
/// distinct symbols so either can be re-tuned independently once
/// `yuzu_mcp_poll_total{result="not_ready"}` supplies real poll-rate data.
inline constexpr std::int64_t kMcpResultPollRetryMs = 2000;

/// `retry_after_ms` for an approval-ticket poll (`kApprovalRequired`
/// envelope). No machine-side mechanical floor exists here — the ticket
/// clears only when a human acts — so this borrows the anti-amplification
/// derivation that produced `kMcpStreamedPostRetryAfterMs`: a sub-30s poll
/// interval has a conforming client burn a full auth + rate-limit + routing
/// pass dozens of times before a human could plausibly have acted. Honest
/// rather than aspirational because a pre-approval re-call is idempotent —
/// approval minting is deduplicated by (principal, tool, canonical args), so
/// polling faster than this floor cannot mint a duplicate ticket, only waste
/// round trips. Bounded above by the ticket's own TTL (7 days).
inline constexpr std::int64_t kMcpApprovalPollRetryMs = 30000;

/// `retry_after_ms` for `get_device_live` refused at admission because the live-read lease cap
/// (per principal or across the server) is reached. Anchor: the REST twin's 429 answers
/// `Retry-After: 2` / `retry_after_ms: 2000` for the same condition, so the two surfaces tell a
/// worker the same thing. A held lease frees when a live read ends, which is bounded by the
/// 25 s poll deadline; 2 s is the cheapest interval at which a lease could plausibly have freed
/// and costs one admission pass to learn it has not. Equal in value to `kMcpStoreFaultShortRetryMs`
/// by REST parity, not by shared derivation: they are free to diverge.
inline constexpr std::int64_t kMcpLiveReadCapRetryMs = 2000;

/// `retry_after_ms` for a live read of a QUICK kind (any kind the table does not flag `slow`: `disk`,
/// `uptime`, `users`, `netconfig`, `arp`, `listening`, `connections`, `adapters` and `capture_sources` among the served kinds) when the device was reached but did not answer inside the poll
/// budget. Anchor: the REST twin's 504 `retry_after_ms: 3000`. A quick kind that has not answered
/// in 25 s is most plausibly not running at all, so the next attempt is worth making soon; 3 s is
/// the REST route's own pricing of that trade, kept identical so the two surfaces agree. That
/// premise holds for the quick kinds only: the thirteen slow kinds (`processes`, `process_tree`,
/// the eight hardware and disk kinds, `dns_cache`, `wifi` and `services`, named below; see `live_read_timeout_retry_ms`) can still be running, so they do not
/// get this hint.
inline constexpr std::int64_t kMcpLiveReadDeviceTimeoutRetryMs = 3000;

/// `retry_after_ms` for a SLOW live read that ended `timeout`. A `processes` run hashes every
/// executable image under the plugin's own 120 s action budget (`kActionBudget` in
/// agents/plugins/processes/src/processes_plugin.cpp), and a retry is a fresh `command_id` that
/// executes for real, so a retry inside the first run starts a second hash of every image on the
/// same device. The hint is that budget. The eight hardware and disk kinds marked slow by owner
/// decision (2026-11-28) (hw_disks, hw_memory, hw_processors, hw_drivers, battery, thermal, smart
/// and volumes) reuse the same figure as a CONSERVATIVE price, NOT a measured budget: hw_disks,
/// hw_memory, hw_processors and hw_drivers can take up to 60 s through WMI on Windows, smart and
/// volumes have no deadline at all there (so no hint is fully honest for those two, a known
/// limit), and battery and thermal are fast on Windows but are priced in the same class so one
/// rule covers every hardware and disk read. The two constants are not linked by a `static_assert`
/// (the plugin is a separate DSO); the pairing is pinned by tests/test_live_retry_budget_lexical.py, which reads both numbers.
inline constexpr std::int64_t kLiveReadProcessesTimeoutRetryMs = 120000;

/// The price class of a live read's retry hints. A SLOW kind runs a plugin action whose own budget
/// is longer than the 25 s poll (so its first run can still be working when a quick-kind retry
/// arrives, and a retry is a fresh `command_id` that executes for real); every other kind is QUICK.
enum class LiveKindClass : unsigned char { kQuick, kSlow };

/// The class of the allowlist-resolved kind token, read from the kind table's `slow` flag
/// (live_model.hpp `LiveKind::slow`): the table is the ONE place that names the slow kinds, and
/// every retry hint below follows it. Thirteen kinds are marked: `processes` and `process_tree` (budget
/// `kActionBudget`, pinned to `kLiveReadProcessesTimeoutRetryMs` by
/// tests/test_live_retry_budget_lexical.py; `process_tree` is a two-command read, and a late second command is an omission, not a retry), the eight hardware and
/// disk kinds hw_disks, hw_memory, hw_processors, hw_drivers, battery, thermal, smart and volumes
/// (a conservative price, see above), and `dns_cache`, `wifi` and `services` (tool ladders above the poll
/// or no deadline at all; the same conservative price). A token that is not a table row is QUICK.
[[nodiscard]] inline LiveKindClass live_kind_class(std::string_view kind) {
    return live::kind_is_slow(kind) ? LiveKindClass::kSlow : LiveKindClass::kQuick;
}

/// The `retry_after_ms` a live read answers when it ends `timeout`, by the allowlist-resolved kind
/// token. A slow kind (`live_kind_class`) gets the plugin-budget price; every other token gets the
/// quick-kind price. REST and MCP both call this, so the two cannot disagree.
[[nodiscard]] inline std::int64_t live_read_timeout_retry_ms(std::string_view kind) {
    return live_kind_class(kind) == LiveKindClass::kSlow ? kLiveReadProcessesTimeoutRetryMs
                                                         : kMcpLiveReadDeviceTimeoutRetryMs;
}

/// `retry_after_ms` for a live read that ended `incomplete` (REST and MCP alike): the device sent
/// output but never a terminal row inside the poll budget, so its first run may STILL be hashing
/// when the caller retries. A retry that lands inside that run only adds device load and starts a
/// second read of every executable image, so the hint is the poll's own wall deadline (the same
/// 25 s as `LivePollLimits::deadline`, pinned equal by a `static_assert` in live_read_poll.hpp):
/// by then a quick kind's first run has finished. This is the QUICK-KIND price: a slow kind (a
/// `processes` run has a 120 s budget; the hardware and disk kinds are priced conservatively the
/// same way), is answered `kLiveReadProcessesTimeoutRetryMs` by `live_read_incomplete_retry_ms`. Deliberately NOT the quick-kind timeout hint above, which fits a device that never answered at
/// all.
inline constexpr std::int64_t kLiveReadIncompleteRetryMs = 25000;

/// The `retry_after_ms` a live read answers when it ends `incomplete`, by the allowlist-resolved
/// kind token. A slow kind's first run may still be going when a 25 s retry arrives (a `processes`
/// run can hash for up to 120 s, and a retry would start a second hash of every image); a slow kind
/// gets the same price as its `timeout` hint. Every other token gets `kLiveReadIncompleteRetryMs`. REST and MCP
/// both call this, so the two cannot disagree.
[[nodiscard]] inline std::int64_t live_read_incomplete_retry_ms(std::string_view kind) {
    return live_kind_class(kind) == LiveKindClass::kSlow ? kLiveReadProcessesTimeoutRetryMs
                                                         : kLiveReadIncompleteRetryMs;
}

/// The `retry_after_ms` a live read answers when every read of the response store degraded
/// (`store_degraded`), by the allowlist-resolved kind token. The device may well have answered, so
/// a quick kind gets the short store-fault price (`kMcpStoreFaultShortRetryMs`, REST parity). A
/// slow read is different: its first run can still be going (a `processes` read hashes for up to
/// 120 s), and a retry is a fresh `command_id` that executes for real, so a slow kind gets the same
/// price as its `timeout` and `incomplete` hints. REST and MCP both call this, so the two cannot disagree.
[[nodiscard]] inline std::int64_t live_read_store_degraded_retry_ms(std::string_view kind) {
    return live_kind_class(kind) == LiveKindClass::kSlow ? kLiveReadProcessesTimeoutRetryMs
                                                         : kMcpStoreFaultShortRetryMs;
}

/// Metric-name symbol for the poll-rate counter (#3344), so the `describe`/
/// pre-seed site (`server.cpp`) and the increment site (`mcp_server.cpp`)
/// cannot silently diverge into a shadow series — same precedent as
/// `rotation_sweep_naming.hpp`'s `kApiTokenConfirmTotalMetric`.
inline constexpr const char* kMcpPollTotalMetric = "yuzu_mcp_poll_total";

/// Shared terminal-status predicate for `ExecutionTracker` rows (#3344 Gate 8
/// fold: `get_execution_status` and `query_responses`' poll-hint logic both
/// hand-rolled this exact three-value set independently — a future status
/// added to one and not the other would make the two poll tools silently
/// disagree about in-flight-ness for the same execution). Deliberately an
/// explicit allowlist rather than `execution_tracker.cpp`'s own
/// `NOT IN (pending, running)` idiom: that idiom's default is "an
/// unrecognized future status counts as terminal", which is the WRONG
/// default here — a status this predicate doesn't recognize must still read
/// as non-terminal (fail-safe: the caller keeps polling and self-corrects on
/// the next response) rather than silently going hint-less forever.
inline constexpr bool is_execution_terminal(std::string_view status) {
    return status == "succeeded" || status == "completed" || status == "cancelled";
}

}  // namespace yuzu::server::mcp
