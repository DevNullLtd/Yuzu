#pragma once

/// @file outbound_pack_admin.hpp
/// What the pack store shows to a person or an agent: the stored versions of request packs, one
/// version with its definitions, and the exact bytes of a version. The two reads of
/// OutboundPackStore are handed to the routes and the MCP tools as PackReads, and the JSON each
/// one answers with is made here, so that REST and MCP show the same fields.
///
/// A read changes nothing. The store holds only what it was given: this server records only
/// shipped packs, and the table's `source` column also allows `imported`, so a row of that source
/// shows as it is stored.
///
/// The REST view shows every field. The MCP view leaves out `recorded_by`, `source_ref` and the
/// path of each definition, and it names them in `omitted_fields`, so a reader does not take their
/// absence for an empty value. The stored bytes are not part of either view: REST has a route for
/// them and MCP has none.

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server::outbound {

/// The securable the pack reads are checked against, as `OutboundPack:Read`. The routes pass it to
/// the permission gate. An MCP read writes its audit row under the tool's name, not under this.
inline constexpr std::string_view kPackTargetType = "OutboundPack";
/// The most versions one list answers with.
inline constexpr std::size_t kMaxListedPacks = 1000;

/// One stored version, without its bytes.
struct StoredPackSummary {
    std::int64_t id;
    std::string source; // "shipped" or "imported"
    std::string name;
    std::int64_t version;
    std::int64_t pack_format;
    std::int64_t registry_version;
    std::string digest; // hex, as stored
    std::int64_t size_bytes;
    std::int64_t definition_count; // rows of the definition table
    std::string source_ref;
    std::string recorded_by;
    std::string recorded_build;
    std::string recorded_at; // UTC, "2026-12-30T21:04:05Z", formatted by the database
};
struct StoredPackList {
    std::vector<StoredPackSummary> packs; // newest first, at most kMaxListedPacks
    std::int64_t total;                   // every stored version
};
struct StoredDefinitionRow {
    std::string id;
    std::string effect;
    std::string guarantee_class;
};
struct StoredPack {
    StoredPackSummary summary;
    std::vector<StoredDefinitionRow> definitions; // in pack order
    std::string content; // the exact bytes; their SHA-256 is summary.digest
};

enum class PackReadError : std::uint8_t {
    NotFound, // no stored version has this id
    /// A stored version that does not agree with itself, which a retry cannot cure: the bytes do
    /// not match the stored digest; the name, version, pack format or registry version the pack
    /// declares differ from the stored columns; the definition rows differ from the pack's; or a
    /// row has a column that is not a value this table's writer makes.
    Damaged,
    /// Not open, no connection, a statement failed, an answer of the wrong shape, or the pack
    /// parser failed inside this server (an allocation or digest fault, not a property of the
    /// bytes).
    StoreUnavailable,
};
/// "not_found", "damaged", "store_unavailable".
[[nodiscard]] std::string_view pack_read_error_name(PackReadError) noexcept;

struct PackReadRefusal {
    int status;
    std::string_view message;
    bool caller_fault;
    bool retryable;
};
/// 404 (a caller fault), 500 (not retryable) or 503 (retryable).
[[nodiscard]] PackReadRefusal pack_read_refusal_of(PackReadError) noexcept;

/// The two reads of the store, shared by REST and MCP. An empty function is an unwired surface.
struct PackReads {
    std::function<std::expected<StoredPackList, PackReadError>()> list;
    std::function<std::expected<StoredPack, PackReadError>(std::int64_t id)> get;
};

/// Rest shows every field. Mcp leaves out `recorded_by`, `source_ref` and each definition's path.
enum class PackAudience : std::uint8_t { Rest, Mcp };

/// `{"packs":[...], "total":N, "truncated":bool}`; Mcp also names the fields it left out.
[[nodiscard]] nlohmann::json pack_list_view(const StoredPackList&, PackAudience);
/// One version: its fields, whether its bytes parse (`readable`), why not (`fault`) and its
/// definitions. Damaged when the bytes parse but the pack's name, version or registry version
/// differ from the stored columns, the stored pack format is not the one this server reads, or the
/// definition rows differ from the pack's (count, order, id, effect or class); the log then names
/// the stored id and the part that differs, never a value. StoreUnavailable when the parser failed
/// inside this server. A version whose bytes do not parse is shown with the rows alone.
[[nodiscard]] std::expected<nlohmann::json, PackReadError> pack_view(const StoredPack&,
                                                                     PackAudience);

} // namespace yuzu::server::outbound
