#pragma once

/// @file inventory_model.hpp
/// Pure, no-I/O, no-httplib, no-MCP-types model of the GENERIC inventory read (the blob store,
/// `InventoryStore`), shared by every surface that reads it: the REST v1 routes, the legacy
/// `/api/inventory/*` routes and the MCP tools. It hoists what each surface used to hand-roll:
/// request parsing, the agent-scope derivation, the row projection and the paging arithmetic.
/// Surfaces keep only their own enveloping (REST `data` + `pagination`, the legacy
/// `results` + `count`, MCP `structuredContent`) and their own failure mapping (a store degrade
/// is a 503 on REST and -32603 on MCP; nothing here knows either).
///
/// Request parsing is STRICT. A present argument of the wrong type is a `ParseError`, never
/// silently dropped (a dropped `agent_id` would widen the read to every device). `limit` below 1
/// or not an integer is an error; above the per-surface maximum it is clamped. `offset` must be
/// an integer in [0, kMaxOffset] and is never clamped, because a silently shortened offset would
/// re-serve rows.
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
/// Poisoned rows. A stored blob nested deeper than the shared depth bound would make `dump()`
/// recurse without limit and take the process down, so it is excluded from a projection BEFORE
/// it is parsed and counted (`excluded_by_poison`); it never appears in `records`. A blob with any
/// object of more than `kMaxObjectKeys` keys is excluded the same way (parsing it into the
/// order-preserving `ordered_json` is quadratic in that count), after a cheap non-materialising
/// pre-pass that builds no tree. Both are blobs the projection cannot serve safely, so both count
/// in `excluded_by_poison` and advance `next_offset` like any other consumed row.

#include "authz_model.hpp"
#include "inventory_store.hpp"

#include <nlohmann/json.hpp> // Page holds an ordered_json by value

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
/// Most keys one JSON object in a stored blob may carry before the row is excluded from a
/// projection. `ordered_json` keeps an object as a vector of pairs and scans it on every insert, so
/// parsing one object of n distinct keys costs O(n^2): measured on this tree, a single 2.3 MB object
/// of 200,000 keys took 20.6 s to parse (the same text parsed into a plain `json` took 36 ms), and
/// objects of 2,000 keys filling an 8 MiB page (the store's read budget) took 0.84 s in total, against
/// 6.2 s at 10,000 keys. 2,000 is far above any real inventory object (a plugin report is a few
/// dozen keys per row; the widest map-like ones, such as environment or registry listings, are
/// hundreds) and keeps a hostile agent-supplied page at about a second of parse work.
inline constexpr std::size_t kMaxObjectKeys = 2000;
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

/// The parsed single-device read request (`get_agent_inventory`, and the single-record route).
struct GetArgs {
    std::string agent_id; ///< required, non-empty
    std::string plugin;   ///< empty = every plugin the device reported
    int limit{kDefaultLimit};
    int offset{0};
};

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
    /// JSON array of `{agent_id, plugin, data, collected_at}`. `data` is the stored blob as a
    /// JSON VALUE when it is valid JSON, else the stored text as a JSON string.
    nlohmann::ordered_json records;
    /// `records.size()`: the rows kept after exclusions.
    std::size_t count{0};
    /// Rows left out because the stored blob nests deeper than the shared bound or holds an object
    /// of more than `kMaxObjectKeys` keys.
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

/// Project one record, or `std::nullopt` when its blob is poisoned (it reads as absent).
[[nodiscard]] std::optional<nlohmann::ordered_json> project_record(const InventoryRecord& row);

/// Project the table list: a JSON array of `{plugin, agent_count, last_collected}`.
[[nodiscard]] nlohmann::ordered_json project_tables(const std::vector<InventoryTable>& tables);

/// Serialise a projection. Invalid UTF-8 in a stored string is replaced, never thrown (a throwing
/// dump would be a 500 for the whole page).
[[nodiscard]] std::string json_text(const nlohmann::ordered_json& j);

} // namespace yuzu::server::inventory_read
