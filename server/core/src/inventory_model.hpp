#pragma once

/// @file inventory_model.hpp
/// Pure, no-I/O, no-httplib, no-MCP-types model of the GENERIC inventory read (the blob store,
/// `InventoryStore`), shared by the REST v1 routes and the MCP tools. It hoists what each surface
/// used to hand-roll: request parsing, the agent-scope derivation, the row projection and the
/// paging arithmetic.
/// Surfaces keep only their own enveloping (REST `data` + `pagination`, the MCP
/// `structuredContent`) and their own failure mapping (a store degrade is a 503 on REST and -32603
/// on MCP; nothing here knows either). The legacy `/api/inventory/*` routes share only
/// `effective_agent_set` and `validate_request_ids`: they keep their own request parsing, their
/// own projection and their own response shape.
///
/// Request parsing is STRICT. A present argument of the wrong type is a `ParseError`, never
/// silently dropped (a dropped `agent_id` would widen the read to every device). `limit` below 1
/// or not an integer is an error; above the per-surface maximum it is clamped. `cursor` must be a
/// string issued by an earlier page of the SAME query (see below). An `agent_id` or `plugin`
/// carrying a NUL or another byte below 0x20 (and an `agent_id` over `auth::kMaxAgentIdLength`
/// bytes) is refused here, before any store call, with the same message on every surface.
///
/// Paging is KEYSET over the store's key, `(agent_id, plugin)` in byte order, with the agent
/// restriction applied in SQL, so a page is as full as the permitted rows allow. A page carries
/// `next_cursor`, an opaque token naming the last row the store PASSED (the last row returned, or,
/// when the page's first row alone exceeds the byte budget and nothing was returned, that row), or
/// null when the page ended the permitted rows (the one exception is on `Page::next_cursor`). A
/// client passes it back unchanged until it is null; an empty page can still carry a next cursor,
/// so a client must not stop on an empty page. The next page is the rows strictly after that key.
/// A row's key never changes, so no key is returned twice in one walk, and a row that matches the
/// filters for the whole walk is met: re-reports, a newer `collected_at`, deletes of other rows and
/// a delete and re-create of the row ahead of the position do not move it. There is NO snapshot: a
/// row is read as it is when its page is served, a row added behind the position is not seen by
/// that walk, and a row that stops matching before its page is read (deleted, out of the caller's
/// scope, or re-reported past an `until` bound) is not seen.
///
/// The cursor is `i1:<fingerprint>:<base64url payload>`. The payload is the last row's
/// `(agent_id, plugin)`; the fingerprint binds it to the request's
/// `agent_id`/`plugin`/`since`/`until`, and a cursor presented with different filters is refused.
/// It is NOT signed and needs no MAC: it only chooses a start position inside the set the caller
/// is already permitted to read (the caller's scope is re-applied in SQL on every page and is not
/// part of the token). A forged or edited cursor can name ANY key, but it only chooses where in
/// the caller's own ordered, scoped rows reading resumes, so at worst it skips or repeats rows the
/// caller may read anyway. The cursor itself never widens a page beyond the scope in effect when
/// that page is requested (a grant added mid-walk widens the next page because the scope is
/// re-derived, not because of the cursor). It may name ANY key the store can hold: ids need only be
/// non-empty, valid UTF-8 without a NUL (a control byte is allowed, the request filters are
/// stricter) and `agent_id` at most `auth::kMaxAgentIdLength` bytes; the ids reach the store only
/// as bind parameters and the cursor text is never logged. The token is bounded by
/// `kMaxCursorChars`: a key written since the ingest bound (`kMaxPluginBytes`) always fits it; a
/// row stored by an earlier build with a longer plugin name may not, and one with an `agent_id`
/// over `auth::kMaxAgentIdLength` is never named.
///
/// The stored blob. `data` is the STORED TEXT, spliced into the record untouched: no tree is built
/// from it, so a big integer, an exponent spelling or a repeated key reaches the client exactly as
/// stored. Before it is spliced a blob is (1) checked against the shared depth bound on the raw
/// text, and (2) validated by a SAX parse that builds nothing. A blob nested deeper than the bound
/// is excluded from a projection and counted (`excluded_by_poison`); the bound is the shared depth
/// bound the other readers of this blob apply. A blob that is not valid JSON text
/// (including invalid UTF-8) is served as a JSON string holding the stored text. Only ASCII JSON
/// whitespace around the stored text is trimmed; nothing inside it is touched.

#include "authz_model.hpp"
#include "inventory_store.hpp"

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace yuzu::server::inventory_read {

/// Page size used when a request names none.
inline constexpr int kDefaultLimit = 100;
/// Largest page `query_inventory` / `POST .../inventory/query` serve; a larger request is clamped.
inline constexpr int kMaxQueryLimit = 1000;
/// Largest page the single-device read serves (a device has few plugins; kept at the 1000 the
/// store's `get_agent_inventory` has always used). A larger request is clamped.
inline constexpr int kMaxGetAgentLimit = 1000;
/// The longest cursor accepted, in characters (the shared cursor bound, `keyset::kCursorMaxBytes`,
/// asserted equal in inventory_model.cpp). A token for a key within the ingest bounds
/// (`agent_id` at most 256 bytes, `plugin` at most `kMaxPluginBytes`) is under 600 characters; only
/// a plugin name stored before that bound existed can need more.
inline constexpr std::size_t kMaxCursorChars = 2048;
/// Rows an evaluation (`POST /api/v1/inventory/evaluate`) or a materialisation
/// (`from-inventory-query`, REST and MCP) reads from the generic store. The read asks for one row
/// MORE than this (`kEvalRowCap + 1`) so a result of exactly this size is not reported as cut.
inline constexpr int kEvalRowCap = 5000;

/// A request argument that was refused. `field` names the argument ("agent_id", "limit", ...),
/// or is "body" when the request itself is not a JSON object; `message` is the text a surface
/// puts in its 400 / -32602 envelope, identical on every surface.
struct ParseError {
    std::string field;
    std::string message;
};

/// The parsed generic-inventory query request.
struct QueryArgs {
    std::string agent_id; ///< empty = all agents (still confined by the caller's scope)
    std::string plugin;   ///< empty = all plugins
    std::optional<std::int64_t> since; ///< inclusive lower bound on `collected_at`, epoch seconds
    std::optional<std::int64_t> until; ///< inclusive upper bound on `collected_at`, epoch seconds
    int limit{kDefaultLimit};
    /// The keyset position decoded from `cursor`: the read starts strictly after this row.
    std::optional<InventoryRowKey> after;
    /// The fingerprint of this request's filters, bound into every cursor a page issues.
    std::string cursor_fp;
};

/// The parsed single-device read request (`get_agent_inventory`).
struct GetArgs {
    std::string agent_id; ///< required, non-empty
    std::string plugin;   ///< empty = every plugin the device reported
    int limit{kDefaultLimit};
    std::optional<InventoryRowKey> after; ///< see `QueryArgs::after`
    std::string cursor_fp;                ///< see `QueryArgs::cursor_fp`
};

/// Why a cursor was refused.
enum class CursorError {
    kMalformed,      ///< not a token this server issues (shape, length, encoding, ids)
    kFilterMismatch, ///< a well-formed token issued for a different set of filters
};

/// The fingerprint of the filters a cursor is bound to: 16 lowercase hex digits (FNV-1a over the
/// length-prefixed `agent_id` and `plugin` and the presence-tracked `since`/`until`). A binding,
/// not an authenticator.
[[nodiscard]] std::string cursor_fingerprint(const std::string& agent_id, const std::string& plugin,
                                             const std::optional<std::int64_t>& since,
                                             const std::optional<std::int64_t>& until);

/// Mint the cursor naming `key` for a request whose filters fingerprint to `fp`. `std::nullopt`
/// when the key could not be read back by `decode_cursor`: an empty id, an `agent_id` over
/// `auth::kMaxAgentIdLength`, an id that is not valid UTF-8 or holds a NUL, or a token over
/// `kMaxCursorChars` (a plugin name stored before the ingest bound). A control byte in an id and a
/// negative `collected_at` ARE named. The caller then has no resume position to name.
[[nodiscard]] std::optional<std::string> encode_cursor(const InventoryRowKey& key,
                                                       std::string_view fp);

/// Decode and verify a cursor against the request's filter fingerprint. Strict and canonical: it
/// accepts exactly what `encode_cursor` produces and refuses everything else.
[[nodiscard]] std::expected<InventoryRowKey, CursorError> decode_cursor(std::string_view token,
                                                                        std::string_view fp);

/// The message a surface puts in its 400 / -32602 envelope for a refused cursor.
[[nodiscard]] std::string_view cursor_error_message(CursorError e) noexcept;

/// Refuse an `agent_id` or `plugin` that carries a NUL or another byte below 0x20, or an
/// `agent_id` over `auth::kMaxAgentIdLength` bytes (the shared `auth::agent_id_is_audit_safe`
/// floor). Call it on every id taken from a URL path segment or a request argument BEFORE any
/// store call: the store cannot bind such a value. The parsers below call it; the route handlers
/// that read the ids from a path call it directly. The message is the same on every surface.
[[nodiscard]] std::optional<ParseError> validate_request_ids(const std::string& agent_id,
                                                             const std::string& plugin);

/// Parse a query request. `obj` must be a JSON object. Absent keys take their defaults; a present
/// key must have its documented type. Unknown keys are ignored.
[[nodiscard]] std::expected<QueryArgs, ParseError> parse_query_args(const nlohmann::json& obj);

/// Parse a single-device read request: `agent_id` is required.
[[nodiscard]] std::expected<GetArgs, ParseError> parse_get_args(const nlohmann::json& obj);

/// The agent set a read is confined to, derived from the gate's `VisibleSet` and the agent the
/// request names:
///   - unrestricted (`std::nullopt`) -> `std::nullopt` (the named agent, if any, is the store's
///     own `agent_id` filter);
///   - restricted, an agent named -> `{named}` when it is in scope, else the EMPTY set (deny-all),
///     so out of scope reads exactly like absent and the SQL carries one id, not the whole set;
///   - restricted, none named -> the whole set, sorted so the bound parameter is deterministic.
/// An empty restricted set stays empty (deny-all); it never turns into `std::nullopt`.
[[nodiscard]] InventoryAgentScope effective_agent_set(const authz::VisibleSet& visible,
                                                      const std::string& named_agent);

/// One page of projected records plus the paging facts every surface reports.
struct Page {
    /// JSON array TEXT of `{agent_id, plugin, data, collected_at}`, assembled per row. `data` is
    /// the stored text spliced verbatim when it is valid JSON within the depth bound, else the
    /// stored text as a JSON string.
    std::string records_json{"[]"};
    /// The number of rows in `records_json`: the rows kept after exclusions.
    std::size_t count{0};
    /// Rows left out because the stored blob nests deeper than the shared bound.
    std::size_t excluded_by_poison{0};
    /// Rows left out because one row alone exceeds the store's aggregate byte budget, so it can
    /// never be returned (0 or 1 per page: the page's first row). The page then advances past it.
    std::size_t excluded_by_size{0};
    /// More rows MAY exist past this page: the page hit its row limit, or the byte cap dropped
    /// rows from its tail. True is not a promise (a page of exactly `limit` rows reports it).
    bool truncated{false};
    /// The cursor of the next page: set when `truncated` and a resume position can be named.
    /// Absent with `truncated` false means this page ended the permitted rows. Absent with
    /// `truncated` true is only the case of a row whose key `encode_cursor` cannot name, stored
    /// before the ingest bounds: a plugin name over `kMaxPluginBytes` that is too long for a token,
    /// or an `agent_id` over `auth::kMaxAgentIdLength` (or an empty or non-UTF-8 id, which the
    /// store cannot hold). The walk cannot continue past it and a client must narrow the query (a
    /// `since`/`until` window, a plugin or an agent).
    std::optional<std::string> next_cursor;
};

/// Project a store page. `fp` is the request's filter fingerprint (`QueryArgs::cursor_fp`).
/// `next_cursor` names the last row the store PASSED: the last of `rows` (INCLUDING any the
/// projection then excludes as poisoned, because the store consumed them) or, when `rows` is empty
/// because the page's first row alone is over the byte budget, `info.first_candidate`
/// (`excluded_by_size` 1). So the cursor always advances and a paging client cannot loop.
[[nodiscard]] Page project_page(const std::vector<InventoryRecord>& rows,
                                const InventoryPageInfo& info, std::string_view fp);

/// Why an evaluation or materialisation read did not cover every permitted row.
enum class CapReason { kNone, kRowCap, kByteCap };

/// The wire word for a reason: "row_cap", "byte_cap", or empty for `kNone`.
[[nodiscard]] std::string_view cap_reason_text(CapReason r) noexcept;

/// The stable token that starts the refusal of a materialisation over a cut read
/// (`from-inventory-query` on REST, `create_result_set_from_inventory_query` on MCP), followed by
/// `cap_reason_text`: `INVENTORY_QUERY_TRUNCATED: row_cap` or `... byte_cap`.
inline constexpr std::string_view kQueryTruncatedToken = "INVENTORY_QUERY_TRUNCATED";

/// The message of that refusal for a cut read (`r` is not `kNone`): the token, the reason word and
/// the human text naming the cap. One text for both surfaces.
[[nodiscard]] std::string cap_refusal_message(CapReason r);

/// Classify a read made with `limit = row_cap + 1` (see `kEvalRowCap`). EXACT, not a "may exist":
/// `kByteCap` when the aggregate byte budget dropped a row from among the first `row_cap`;
/// otherwise `kRowCap` when more than `row_cap` rows were selected; otherwise `kNone`. A read of
/// exactly `row_cap` rows is `kNone`. When both limits bind, the byte cap is the one named.
[[nodiscard]] CapReason classify_cap(const InventoryPageInfo& info, int row_cap) noexcept;

/// How many of the devices a bulk read left out count against a set made from it (added to its
/// `agents_unanswered`; owner ruling 2026-12-13). With no parent (`parent_members` null): every
/// one. With a parent: only the left-out devices that are its members, when the id list is complete
/// (at most `kMaxExcludedAgentsListed`). A cut list cannot be intersected, so the full count
/// stands.
[[nodiscard]] std::int64_t
unjudged_count(const InventoryPageInfo& info,
               const std::unordered_set<std::string>* parent_members) noexcept;

/// Project one record to its JSON object text (the same bytes a page holds for the row), or
/// `std::nullopt` when its blob nests deeper than the shared bound (it reads as absent).
[[nodiscard]] std::optional<std::string> project_record(const InventoryRecord& row);

/// Project the table list: a JSON array of `{plugin, agent_count, last_collected}`.
[[nodiscard]] nlohmann::ordered_json project_tables(const std::vector<InventoryTable>& tables);

/// Serialise a table projection. Invalid UTF-8 in a stored string is replaced, never thrown (a
/// throwing dump would fail the whole page).
[[nodiscard]] std::string json_text(const nlohmann::ordered_json& j);

} // namespace yuzu::server::inventory_read
