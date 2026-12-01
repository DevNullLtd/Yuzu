#pragma once

/// @file device_removals_page_model.hpp
/// The ONE pure model behind the device removals feed: `GET /api/v1/inventory/removals` and its MCP
/// twin `list_device_removals`. One keyset page of the tombstones `DeviceInventoryStore::delete_agent`
/// appends (`agent_id` and `removed_at`, nothing else), ordered by the append-only `seq`. Parameter
/// parsing, the cursor codec, the refusal table, the audit text and the JSON shapes live here so REST
/// and MCP cannot drift. No httplib, no MCP, no libpq, no store type: the store is reached through
/// closures.
///
/// It is a SIBLING of `hardware_ci_page_model.hpp`, not an extension of it: the hardware-ci cursor
/// (`h1`), its fingerprint and its frozen keyset SQL are untouched. It reuses that header's
/// transport-neutral pieces (`Surface`, `ReadFailure`, `ArgError`, the busy and cursor remediation
/// text, the row budgets) so the two bulk reads answer a busy cap, a refused cursor and a failed read
/// in one voice.
///
/// SCOPE: global read only. A removed device has left every management group, so a scope cannot be
/// applied to its tombstone and a confined partial list would read as a complete one: a caller whose
/// read is confined (the gate's `VisibleSet` is a present set) is refused with a terminal
/// `kNeedsGlobalRead` (400 / -32602). That refusal is the FIRST statement of `read_page`, before the
/// cursor, the slot and any store read (argument parsing in the transport comes before `read_page`).
/// Nothing in a refusal or a page names a device outside any scope or carries a count.
///
/// NO COLLATION GATE. The device-CI collation gate protects ordered reads of the text key `agent_id`.
/// This read pages by the integer `seq` and filters by the integer `removed_at`; it never orders by,
/// compares or looks up `agent_id`, so a collation change cannot make it skip or duplicate a row. The
/// decision is recorded in `docs/security-reviews/device-removals-feed-2026-11.md` (design decision 5),
/// against the device-CI collation-gate routed-concern row, and `read_page` deliberately takes no gate.
///
/// Cursors are OPAQUE and not authenticated, like the software catalogue's: a hand-made well-formed
/// cursor is accepted, which is harmless because every page is gated, audited and bounded by
/// `removed_since`. A cursor carries the last served `seq` and the database epoch it was served under, and
/// is bound to `removed_since`.
///
/// EPOCH. Every page names the database epoch (`DeviceInventoryStore::database_epoch`: the cluster
/// identity, the WAL timeline and the removal table's identity). A consumer keeps it together with
/// `next_removed_since` and sends it back as `epoch` on every pull; a restore or failover changes it
/// and the pull is refused (`kEpochMismatch`) instead of silently reading a feed whose sequence and
/// watermark no longer describe the consumer's position. A cursor carries the epoch too, so a walk
/// that spans a restore is refused even when the consumer sends no `epoch`.

#include "authz_model.hpp"
#include "bulk_read_slots.hpp"
#include "device_inventory_types.hpp"
#include "hardware_ci_page_model.hpp"

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server::device_removals_page {

inline constexpr std::int64_t kDefaultLimit = 100;
inline constexpr std::int64_t kPageMax = 1000;
/// The MCP default page size, smaller than the REST default (each page lands in an agentic worker's
/// context).
inline constexpr std::int64_t kMcpDefaultLimit = 20;
/// Longest cursor accepted; a longer one is refused before it is decoded.
inline constexpr std::size_t kCursorMaxBytes = 2048;
/// How far past the replica's clock a `removed_since` may sit before it is refused as future-dated.
/// A client that keeps `next_removed_since` (database clock minus 300 s) is refused only when the
/// replica's clock runs more than 360 s behind the database's.
inline constexpr std::int64_t kRemovedSinceFutureSkewSecs = 60;

/// The transport-neutral pieces shared with the hardware CI bulk read.
using Surface = hardware_ci_page::Surface;
using ArgFault = hardware_ci_page::ArgFault;
using ArgError = hardware_ci_page::ArgError;
using Params = hardware_ci_page::Params;
using hardware_ci_page::kMcpRowBudgetBytes;
using hardware_ci_page::kRestRowBudgetBytes;

/// The 400 / -32602 messages of a refused `removed_since`, one spelling for REST and MCP. They name
/// the parameter and the rule, never the value.
inline constexpr std::string_view kRemovedSinceMissingMessage =
    "removed_since is required (epoch seconds as a non-negative integer)";
inline constexpr std::string_view kRemovedSinceInvalidMessage =
    "invalid removed_since (expected epoch seconds as a non-negative integer)";
inline constexpr std::string_view kRemovedSinceFutureMessage =
    "invalid removed_since (it is in the future, or this server's clock is behind the database "
    "clock)";
/// A `removed_since` older than `complete_since`: tombstones before it were pruned, so the feed
/// would silently lack removals. TERMINAL; the same text on REST and MCP.
/// The message ends with the ORDER that matters: take the fresh watermark BEFORE the walks, so a
/// removal that lands while the walks run is still delivered by the pull that follows them.
inline constexpr std::string_view kRemovedSinceTooOldPrefix =
    "removed_since is older than this server's removal history (complete_since=";
inline constexpr std::string_view kRemovedSinceTooOldSuffix =
    "): keep next_removed_since from a first page requested with removed_since set to the current "
    "time, then run a full walk of GET /api/v1/hardware-ci and of the installed-software inventory, "
    "reconcile, and continue from the kept value";
/// The full too-old message for a `complete_since` (epoch seconds): prefix + the number + suffix.
[[nodiscard]] std::string removed_since_too_old_message(std::int64_t complete_since);
inline constexpr std::string_view kRemovedSinceTooOldRemediation =
    "request a first page with removed_since set to the current time and keep its "
    "next_removed_since, then run full walks of the hardware CI and the installed software, "
    "reconcile your copy, and continue pulling removals from the kept value";
/// A request (or a cursor) whose epoch is not the database's current epoch: the database was restored
/// or failed over since the consumer's kept `(next_removed_since, epoch)` pair was issued, so a kept
/// watermark no longer describes this feed and the sequence numbers inside a cursor may have been
/// rewound. TERMINAL; the same text on REST and MCP, in the OpenAPI document and in the docs.
inline constexpr std::string_view kEpochMismatchMessage =
    "database epoch changed (restore or failover): request a first page with removed_since set to "
    "the current time and no epoch parameter, keep its next_removed_since and epoch, then run the "
    "full walks of GET /api/v1/hardware-ci and of the installed-software inventory, reconcile, and "
    "continue from the kept values";
inline constexpr std::string_view kEpochMismatchRemediation =
    "request a first page with removed_since set to the current time and no epoch parameter, keep "
    "its next_removed_since and epoch, then run full walks of the hardware CI and the installed "
    "software, reconcile your copy, and continue pulling removals from the kept values";
/// The remediation of the retryable `kClaimWarming` refusal (MCP hint; REST carries the same text).
inline constexpr std::string_view kClaimWarmingRemediation =
    "the completeness record of the feed was repaired a few minutes ago; retry after the hint (the "
    "first page is served again once the record is at least 300 seconds old); no other action is needed";
/// A supplied `epoch` that is not a token this feed issues (`e1:` and 16 lowercase hex digits).
inline constexpr std::string_view kEpochInvalidMessage =
    "invalid epoch (expected the epoch string a previous page returned: e1: and 16 lowercase hex "
    "digits)";
/// True for exactly the shape of an epoch token: `e1:` + 16 lowercase hex digits (19 bytes).
[[nodiscard]] bool is_epoch_token(std::string_view s);

/// The A4 `remediation` of a scope-confined caller, the same text on REST and MCP. It names the
/// credential the caller needs.
inline constexpr std::string_view kNeedsGlobalReadRemediation =
    "use a credential holding a fleet-wide Inventory:Read grant (a management-group or "
    "service-scoped token cannot): a removed device has left every group, so a scope cannot be "
    "applied to the feed";

struct Request {
    /// Only tombstones with `removed_at >= removed_since` (epoch seconds). REQUIRED.
    std::int64_t removed_since{0};
    std::string cursor; ///< empty = the first page
    int limit{static_cast<int>(kDefaultLimit)};
    /// The epoch the consumer kept with its watermark, checked on EVERY request (a cursor page too)
    /// against the database's current epoch. Absent = the consumer is not protected against a
    /// restore (the documented default). When present it is always a well-formed token
    /// (`is_epoch_token`): the parsers refuse any other spelling.
    std::optional<std::string> epoch;
};

/// REST parsing. Keys: `removed_since` (REQUIRED; decimal digits only, at most 64 bits, not more than
/// `kRemovedSinceFutureSkewSecs` past `now_secs`; an empty value counts as missing), `cursor`,
/// `limit`, `epoch` (optional; when the key is present its value must be a well-formed epoch token,
/// an empty or malformed one is refused with `kEpochInvalidMessage`, never read as absent). A
/// repeated key keeps its FIRST value and an unknown key is ignored. A `limit` that is not
/// a plain decimal integer (an optional leading `-` and digits) is refused ("invalid limit (expected
/// integer)"); any such integer outside [1, kPageMax] (zero, a negative, one above kPageMax, one too large
/// for 64 bits) is refused with "limit must be between 1 and 1000", the MCP twin's text; nothing is
/// clamped. An empty `limit=` is "not given". A cursor over `kCursorMaxBytes`
/// or not valid text is refused with the one cursor message. The error is the 400 message.
/// `now_secs` is injected so the future bound is testable to the second.
[[nodiscard]] std::expected<Request, std::string> parse_params(const Params& p,
                                                               std::int64_t now_secs);
[[nodiscard]] std::expected<Request, std::string> parse_params(const Params& p);

/// MCP's STRICT argument read (REST clamps, MCP refuses): `args` that is neither null nor an object,
/// a missing or wrongly typed `removed_since` (a JSON integer from 0 to `now_secs +
/// kRemovedSinceFutureSkewSecs`), a `limit` outside [1, kPageMax], an over-long or non-text cursor
/// are refused. An absent `limit` is `kMcpDefaultLimit`. An `epoch` that is present must be a JSON
/// string holding a well-formed epoch token (a null, a number or any other spelling is refused). Unknown
/// names are ignored.
[[nodiscard]] std::expected<Request, ArgError> request_from_args(const nlohmann::json& args,
                                                                 std::int64_t now_secs);
[[nodiscard]] std::expected<Request, ArgError> request_from_args(const nlohmann::json& args);

// -- Cursors ----------------------------------------------------------------

enum class CursorError { kMalformed, kFilterMismatch };

/// Wire message for a refused cursor: one text for both causes (the answer does not say which).
[[nodiscard]] std::string_view cursor_error_message(CursorError e);

/// A continuation position: the last `seq` the caller was served (0 = the head) and the database
/// epoch it was served under. The epoch is in the cursor so a consumer that sends no `epoch`
/// parameter is still refused (`kEpochMismatch`) when it carries a cursor across a restore: after a
/// restore the sequence numbers inside an old cursor may name different rows.
struct Position {
    std::int64_t after_seq{0};
    std::string epoch;
};

/// Binds a cursor to the request's `removed_since` (16 lowercase hex digits).
[[nodiscard]] std::string filter_fingerprint(const Request& rq);

/// `r1:<fp16>:<b64url(length-prefixed {after_seq, epoch})>`; the prefix is this feed's own, never
/// `h1`. The epoch field is a well-formed epoch token (`is_epoch_token`).
[[nodiscard]] std::string encode_cursor(const Position& at, std::string_view fp);
/// Refusal order: malformed (including a spelling `encode_cursor` would not produce and an epoch
/// field that is not a well-formed token) -> filter mismatch. The epoch is NOT compared here (the
/// decoder does not know the current one): `read_page` compares it after it has read the epoch. A
/// token is only minted after a served row, so `after_seq` is always positive.
[[nodiscard]] std::expected<Position, CursorError> decode_cursor(std::string_view token,
                                                                 std::string_view fp);

// -- One page ---------------------------------------------------------------

/// The keyset read: `DeviceInventoryStore::list_device_removals` in production (`nullopt` = a
/// failure, never an empty page).
using Reader = std::function<std::optional<std::vector<DeviceRemovalRow>>(const DeviceRemovalQuery&)>;
/// `DeviceInventoryStore::removals_complete_since`; empty = unwired, answered as `kDegraded`.
using CompleteSince = std::function<std::optional<std::int64_t>()>;
/// `DeviceInventoryStore::removals_watermark` (the database clock minus 300 s); empty = unwired,
/// answered as `kDegraded` on a first page.
using Watermark = std::function<std::optional<std::int64_t>()>;
/// `DeviceInventoryStore::database_epoch`: the token naming this database's identity and timeline
/// (`e1:` + 16 hex digits), read on EVERY request. Empty = unwired, and a failed read (`nullopt`) is
/// the same: both are answered as `kDegraded`, never a page without an epoch.
using EpochProvider = std::function<std::optional<std::string>()>;

struct Page {
    std::vector<DeviceRemovalRow> rows;
    /// Non-empty iff more rows exist (one row beyond the page was seen, or the byte budget left rows
    /// over): the cursor of the last SERVED row. A final page carries none.
    std::string next_cursor;
    /// The byte budget (not the row count) ended the page.
    bool byte_capped{false};
    /// The epoch second from which the feed is complete, read on this page AFTER its rows. Served on
    /// every page.
    std::int64_t complete_since{0};
    /// The bulk-read slot, still HELD when `read_page` returns a served page: the transport keeps it
    /// through the access-audit write and calls `release_slot()` right after (the same contract as
    /// `hardware_ci_page::Page::hold`). Dropping the `Page` releases it too. Move-only.
    std::optional<BulkReadSlots::Slot> hold;
    void release_slot() noexcept { hold.reset(); }
    /// The watermark a consumer keeps for its NEXT pull, set by `read_page` ONLY on a FIRST page (no
    /// cursor). A cursor page leaves it empty and `page_json` omits the key. It is the database clock
    /// minus 300 s and is NEVER below `complete_since`: a first page whose watermark would be below
    /// the claim is refused as `kClaimWarming` instead of being served with a shorter margin (the
    /// claim is the clock itself for the 300 s after a repair, so the 300 s late-commit margin would
    /// otherwise shrink to the time since the repair). Normally the claim is the seed (creation time
    /// minus 300 s) or a prune cutoff about 90 days back, far below the watermark.
    std::optional<std::int64_t> next_removed_since;
    /// The database epoch this page was read under, served on EVERY page (`data.epoch`) and bound
    /// into every cursor minted on it.
    std::string epoch;
};

/// Why a page could not be produced.
///  - `kDegraded`: a store read (the page, `complete_since` or the watermark) failed or its provider
///    is unwired: a 503 with a retry hint, never an empty page.
///  - `kCursorMalformed`, `kCursorFilterMismatch`: the cursor was refused (400 / -32602).
///  - `kBusy`: every bulk-read slot was taken for the whole bounded wait. A 503 with the busy hint
///    and a `Retry-After`; nothing was read or served, so NO audit row on either transport.
///  - `kNeedsGlobalRead`: TERMINAL (400 / -32602). The caller's read is confined to a scope. Decided
///    from the scope alone: the first statement of `read_page`, before the cursor, the slot and any
///    store read.
///  - `kTooOld`: TERMINAL (400 / -32602). `removed_since` is older than `complete_since`, read AFTER
///    the page rows: the rows already read are discarded, never served.
///  - `kEpochMismatch`: TERMINAL (400 / -32602). The request's `epoch` parameter, or the epoch inside
///    its cursor, differs from the database's current epoch (a restore or a failover happened since
///    it was issued). Decided from the epoch read, BEFORE any row is read: nothing is discarded.
///  - `kClaimWarming`: RETRYABLE (503 with Retry-After). A FIRST page whose watermark (database clock
///    minus 300 s) is below `complete_since`: the claim was repaired to the clock within the last 300 s
///    (or hand-set ahead). Judged AFTER the rows were read, which are discarded. Handing out the
///    claim as the watermark would shrink the late-commit margin below 300 s, so the consumer is
///    asked to retry once the claim is at least 300 s old; nothing else is wrong and no store read
///    failed. No domain audit row, like the too-old and busy refusals.
///  - `kCount`: NOT an error; a sentinel one past the last real enumerator (a test walks every value
///    and a `static_assert` ties a table to the count). A new enumerator goes BEFORE it.
enum class ReadError {
    kDegraded,
    kCursorMalformed,
    kCursorFilterMismatch,
    kBusy,
    kNeedsGlobalRead,
    kTooOld,
    kEpochMismatch,
    kClaimWarming,
    kCount
};

/// Why `read_page` failed: the `ReadError` plus, for `kTooOld` only, the `complete_since` the request
/// was older than (the message names it), and for `kClaimWarming` only, the seconds until a retry can
/// succeed (`wait_s`, the retry hint). Implicitly built from a bare `ReadError`; compares equal to a
/// `ReadError` by its kind.
struct ReadFault {
    ReadError kind{ReadError::kDegraded};
    std::int64_t complete_since{0};
    std::int64_t wait_s{0};
    // NOLINTNEXTLINE(google-explicit-constructor): a bare ReadError IS a fault with no detail.
    ReadFault(ReadError k, std::int64_t cs = 0, std::int64_t wait = 0)
        : kind(k), complete_since(cs), wait_s(wait) {}
    friend bool operator==(const ReadFault& f, ReadError e) { return f.kind == e; }
};

/// Wire message for a refused request. `kDegraded` has no caller-input message (it is a 503) and
/// yields the generic unavailable text. `complete_since` is read only for `kTooOld`.
[[nodiscard]] std::string read_error_message(ReadError e, std::int64_t complete_since = 0);

/// `hardware_ci_page::ReadFailure` with an OWNED message (the too-old text embeds a number). Same
/// field meanings.
struct ReadFailure {
    bool unavailable{false};
    std::string message;
    std::string_view remediation;
    std::int64_t retry_after_ms{-1};
    bool retry_after_header{false};
    bool domain_audit_row{false};
    std::string_view audit_outcome;
    std::string audit_detail;
};

/// Everything a transport needs to answer a failed `read_page`, decided in ONE place (a new
/// `ReadError` enumerator is a `-Wswitch` warning here and fails the every-enumerator test). See
/// `hardware_ci_page::ReadFailure` for the field meanings. `domain_audit_row` is true for `kDegraded`
/// (a failed store read writes an `inventory.devices.removals` failure row, best effort) and for
/// `kNeedsGlobalRead` (a `denied` row, best effort on REST, plus the generic row on MCP, as the
/// hardware CI delta's scope refusal does). Every other refusal that is decided after the read (a too-old removed_since, an
/// epoch mismatch) writes no domain row on either transport and on MCP only the generic `denied` row;
/// the retryable `kClaimWarming` refusal writes no domain row and on MCP only the generic row (outcome
/// `failure`; REST writes none); a busy refusal writes none at all (it holds no slot).
[[nodiscard]] ReadFailure describe_read_error(const ReadFault& fault, Surface surface);

/// One page: refuse a confined caller (the FIRST statement), decode the cursor, take a read slot,
/// read the database epoch and refuse a request or cursor issued under another one (`kEpochMismatch`,
/// before any row is read), read the page rows, then (on a FIRST page only, no cursor) the watermark, then LAST
/// `complete_since`; a `removed_since` older than that `complete_since` DISCARDS the rows already read
/// and answers `kTooOld`, so a prune that committed between the page read and the check can never
/// leave a 200 that silently lacks removals. Then cut to the count and to `row_budget_bytes`. `scope`
/// is the gate's `VisibleSet`: present means confined. `slots` is the shared bulk-read cap and has NO
/// default (null = no cap, tests only); the slot is held across every store read and handed to the
/// caller in `Page::hold`. An unwired or failed provider (`complete_since` always, `watermark` on a
/// first page) is `kDegraded`, never a guessed value. `Page::next_removed_since` is stamped HERE and
/// only here, and only on a first page: a cursor page never calls the watermark provider. Rows are
/// kept while the running sum of `row_wire_bytes` stays within the budget; the first row is always
/// kept. A `rq.limit` outside [1, kPageMax] is clamped (defence in depth only: both parsers refuse such a
/// value, so a hand-built Request is the only way to reach it). There is no collation gate parameter (see the
/// file comment).
[[nodiscard]] std::expected<Page, ReadFault>
read_page(const Reader& read, const CompleteSince& complete_since, const Watermark& watermark,
          const EpochProvider& epoch, const Request& rq, const authz::VisibleSet& scope, BulkReadSlots* slots,
          std::size_t row_budget_bytes);

/// The byte length of `row_json(row)` exactly as both surfaces serve it.
[[nodiscard]] std::size_t row_wire_bytes(const DeviceRemovalRow& row);

// -- JSON -------------------------------------------------------------------

/// `{"agent_id": ..., "removed_at": ...}`: the whole tombstone.
[[nodiscard]] nlohmann::json row_json(const DeviceRemovalRow& row);

/// `{"removals": [...], "next_cursor": <string or null>, "complete_since": <epoch seconds>}`, plus
/// `"epoch"` on every page, plus `"next_removed_since"` only on a first page (the key is ABSENT otherwise), plus
/// `"page_bytes_capped": true` only when the byte budget ended the page.
[[nodiscard]] nlohmann::json page_json(const Page& page);

// -- Audit text -------------------------------------------------------------

inline constexpr std::string_view kAuditTargetType = "Inventory";
inline constexpr std::string_view kAuditTargetId = "fleet";

/// `device removals (<surface>): rows=<n>[ page=continuation]`. `surface` is "REST" or "MCP". The
/// detail never lists device ids.
[[nodiscard]] std::string audit_detail(const Page& page, const Request& rq, std::string_view surface);

/// `device removals (<surface>) state=store unreadable`: the detail of the failure row.
[[nodiscard]] std::string audit_detail_store_unreadable(std::string_view surface);

} // namespace yuzu::server::device_removals_page
