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
/// or not an integer is an error; above the per-surface maximum it is clamped. `offset` must be
/// an integer in [0, kMaxOffset] and is never clamped, because a silently shortened offset would
/// re-serve rows. An `agent_id` or `plugin` carrying a NUL or another byte below 0x20 (and an
/// `agent_id` over `auth::kMaxAgentIdLength` bytes) is refused here, before any store call, with
/// the same message on every surface.
///
/// Paging. The store orders by the total order `collected_at DESC, agent_id, plugin` and applies
/// the agent restriction in SQL before LIMIT/OFFSET, so a page is as full as the permitted rows
/// allow. A page can still hold fewer rows than were selected (the store's aggregate byte cap),
/// and some returned rows can be excluded from the projection (a poisoned row). The next page
/// therefore starts at `offset + rows the store returned`, which is what `next_offset` carries,
/// computed here once so no client or surface computes it. Best effort under concurrent change:
/// a row written or removed between two page reads moves the boundary, so a client that must be
/// exhaustive re-reads from its last good offset, there is no snapshot.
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
#include <vector>

namespace yuzu::server::inventory_read {

/// Page size used when a request names none.
inline constexpr int kDefaultLimit = 100;
/// Largest page `query_inventory` / `POST .../inventory/query` serve; a larger request is clamped.
inline constexpr int kMaxQueryLimit = 1000;
/// Largest page the single-device read serves (a device has few plugins; kept at the 1000 the
/// store's `get_agent_inventory` has always used). A larger request is clamped.
inline constexpr int kMaxGetAgentLimit = 1000;
/// Largest accepted `offset`; above it is an error, never a clamp. It equals the store's own row
/// ceiling, so no offset names a position past the most rows a read can address.
inline constexpr int kMaxOffset = 100000;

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
    int offset{0};
};

/// The parsed single-device read request (`get_agent_inventory`).
struct GetArgs {
    std::string agent_id; ///< required, non-empty
    std::string plugin;   ///< empty = every plugin the device reported
    int limit{kDefaultLimit};
    int offset{0};
};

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
    /// The OFFSET of the next page: set when `truncated` and that offset is addressable (at most
    /// `kMaxOffset`). Absent with `truncated` false means this page ended the permitted rows;
    /// absent with `truncated` true means the paging ceiling was reached, and a client must
    /// narrow the query (a `since`/`until` window, a plugin or an agent) to see the rest.
    std::optional<std::int64_t> next_offset;
};

/// Project a store page. `offset` is the OFFSET the read used; `info` is the store's page facts.
/// `next_offset` = `offset + info.returned_rows`, when addressable (the rows the store returned,
/// INCLUDING any the projection then excludes as poisoned, because the store consumed them), and
/// always advances:
/// when the byte cap leaves a page with no returnable row, the unreturnable first row is skipped
/// (`excluded_by_size` 1, `next_offset` = `offset + 1`) so a paging client cannot loop.
[[nodiscard]] Page project_page(const std::vector<InventoryRecord>& rows,
                                const InventoryPageInfo& info, int offset);

/// Project one record to its JSON object text (the same bytes a page holds for the row), or
/// `std::nullopt` when its blob nests deeper than the shared bound (it reads as absent).
[[nodiscard]] std::optional<std::string> project_record(const InventoryRecord& row);

/// Project the table list: a JSON array of `{plugin, agent_count, last_collected}`.
[[nodiscard]] nlohmann::ordered_json project_tables(const std::vector<InventoryTable>& tables);

/// Serialise a table projection. Invalid UTF-8 in a stored string is replaced, never thrown (a
/// throwing dump would fail the whole page).
[[nodiscard]] std::string json_text(const nlohmann::ordered_json& j);

} // namespace yuzu::server::inventory_read
