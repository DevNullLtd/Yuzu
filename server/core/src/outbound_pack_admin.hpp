#pragma once

/// @file outbound_pack_admin.hpp
/// What the pack store shows to a person or an agent, and what an import of a pack file checks.
///
/// SHOWING. The stored versions of request packs, one version with its definitions, and the exact
/// bytes of a version. The two reads of OutboundPackStore are handed to the routes and the MCP
/// tools as PackReads, and the JSON each one answers with is made here, so that REST and MCP show
/// the same fields. A read changes nothing. A version is `shipped` (recorded by this server from
/// the packs it ships) or `imported` (a file an administrator stored), and `source_note` says which
/// in words: an imported pack is not checked by Yuzu.
///
/// The REST view shows every field. The MCP view leaves out `recorded_by`, `source_ref` and the
/// path of each definition, and it names them in `omitted_fields`, so a reader does not take their
/// absence for an empty value. The stored bytes are not part of either view: REST has a route for
/// them and MCP has none.
///
/// IMPORTING. `POST /api/v1/outbound/packs` (outbound_pack_routes.hpp) takes a pack file as the
/// raw body. check_pack_import judges it without a database, in this order: the size, the form of
/// `sha256`, the form of `origin`, the SHA-256 of the body against `sha256`, the pack parser, and
/// the name prefix `custom_`. The digest is compared before the parser reads a byte. A refusal is a
/// PackImportError with its status, closed name and audit text. No audit text holds text of the
/// file except the pack's name, version and registry version, and a caller's text in an audit row
/// passes the log-safe filter. The store (outbound_pack_store.hpp) then stores the checked file
/// under one lock, or answers the file already stored, a clash, the count limit or a fault.
/// Storing a pack does not make it usable: requests and connections use only the packs that ship
/// with this server.

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "outbound_pack.hpp" // Pack

namespace yuzu::server::outbound {

/// The securable the pack reads are checked against, as `OutboundPack:Read`. The routes pass it to
/// the permission gate. An MCP read writes its audit row under the tool's name, not under this.
inline constexpr std::string_view kPackTargetType = "OutboundPack";
/// The most versions one list answers with.
inline constexpr std::size_t kMaxListedPacks = 1000;

/// The audit verb of an import.
inline constexpr std::string_view kPackImportAction = "outbound.pack.import";
/// The start every imported pack's name must have. No shipped pack's name may.
inline constexpr std::string_view kImportedNamePrefix = "custom_";
/// The most bytes of a pack file; the body cap table's row for the route says the same.
inline constexpr std::size_t kMaxImportBytes = 256U * 1024U;
/// The most structural JSON values of a pack file, counted before any parse (the same row).
inline constexpr std::size_t kMaxImportJsonValues = 20'000;
/// The longest `origin`, in bytes.
inline constexpr std::size_t kMaxOriginBytes = 200;
/// The most imported versions the store holds.
inline constexpr std::int64_t kMaxImportedPacks = 200;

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

/// Why an import was refused or not completed. The comment on each is its status and closed name.
/// CheckFailed and StoreUnavailable mean that this request stored nothing; an earlier request with
/// the same file may have stored it, so sending the same file again is the way to find out.
enum class PackImportError : std::uint8_t {
    TooLarge,             ///< 413 too_large
    UnsupportedMediaType, ///< 415 unsupported_media_type
    BadDigestParameter,   ///< 400 invalid_sha256: absent, given with different values or not 64 hex
                          ///< digits (either case is accepted and compared as lower case)
    BadOrigin,            ///< 400 invalid_origin: absent, given with different values, empty, over
                          ///< kMaxOriginBytes, or a byte outside 0x20-0x7E
    DigestMismatch,       ///< 400 digest_mismatch
    InvalidPack,          ///< 400 invalid_pack: the parser refused the bytes
    NameReserved,         ///< 400 name_reserved: the name does not start with kImportedNamePrefix
    VersionExists,        ///< 409 version_exists: the same name and version, other bytes
    PackLimit,            ///< 409 pack_limit: kMaxImportedPacks imported versions are stored
    CheckFailed,      ///< 503 check_failed, retryable: the digest or the parser failed inside this
                      ///< server; this request stored nothing
    Damaged,          ///< 500 damaged: the stored row does not agree with itself
    StoreUnavailable, ///< 503 store_unavailable, retryable: this request stored nothing
    OutcomeUnknown,   ///< 503 outcome_unknown, retryable: the commit's answer was lost; sending the
                      ///< same file again answers whether it was stored
};

/// A refusal and what it says. A field holds text only for the error it is named for; none holds
/// text of the file except the parser's code and place (`pack_fault`, `where`), which name a
/// format key or an index, never a value.
struct PackImportFault {
    PackImportError code;
    std::string stated_digest{}; ///< DigestMismatch: the caller's, in lower case
    std::string actual_digest{}; ///< DigestMismatch: of the body
    std::string stored_digest{}; ///< VersionExists: the stored version's
    std::string pack_fault{};    ///< InvalidPack: "code:json:definition", as pack_view shows it
    std::string where{};         ///< InvalidPack: the parser's place, never a value of the file
};

/// The closed name of an error, as in its comment above ("damaged" is the read error's name).
/// "unknown" for a value outside the enumeration.
[[nodiscard]] std::string_view pack_import_error_name(PackImportError) noexcept;

/// What every import answer that stored nothing says: the message names it, and the advice is what
/// to do when an earlier request with the same file had no clear answer.
inline constexpr std::string_view kStoredNothingNote = "this request stored nothing";
inline constexpr std::string_view kSendSameFileAgain =
    "if an earlier request with this file had no clear answer, it may have stored it: send the "
    "same file again";

/// What a refusal answers with. `caller_fault` decides the audit result: `denied` for a caller's
/// fault, `failure` otherwise.
struct PackImportRefusal {
    int status;
    std::string_view message;
    std::string_view remediation;
    bool caller_fault;
    bool retryable;
};
[[nodiscard]] PackImportRefusal pack_import_refusal_of(PackImportError) noexcept;

/// A body that passed every check that needs no database. `bytes` borrows from the request.
struct CheckedPackImport {
    Pack pack;
    std::string_view bytes;
    std::string origin;
};

/// Judges a pack file: its size, `sha256` (every value the query gave, one is required), `origin`
/// (the same), the digest, the parser, the name. The first failure is the answer.
[[nodiscard]] std::expected<CheckedPackImport, PackImportFault>
check_pack_import(std::string_view body, std::span<const std::string> sha256,
                  std::span<const std::string> origin);

struct PackImportResult {
    StoredPackSummary summary;
    /// The same bytes were imported before; `summary` is that version. The store compares the
    /// bytes, the digest, the name, version, pack format, registry version, size and the number of
    /// definition rows. It does not compare the definition rows one by one: `GET
    /// /api/v1/outbound/packs/{id}` does.
    bool already_stored;
};
/// Stores a checked file for `account`. The store's answer, or its fault.
using PackImportFn = std::function<std::expected<PackImportResult, PackImportFault>(
    const CheckedPackImport&, const std::string& account)>;

/// The REST view of the stored version, plus `already_stored`.
[[nodiscard]] nlohmann::json pack_import_view(const PackImportResult&);

/// The audit texts, one `key=value` field after another, with no text of the file except the
/// pack's name, version and registry version. The caller prepends the correlation id.
/// The attempt: the name, version, digest, size and registry version the file states, its
/// definition count, and the origin as the caller wrote it.
[[nodiscard]] std::string pack_import_attempt_detail(const CheckedPackImport&);
/// The success: the stored version's name, version, digest, size, registry version, definition
/// count and origin, and whether it was already stored.
[[nodiscard]] std::string pack_import_success_detail(const PackImportResult&);
/// A refusal: the reason, with both digests of a mismatch, the stored digest of a clash, or the
/// parser's code and place. An unknown outcome says so, and so does a refusal that stored nothing.
[[nodiscard]] std::string pack_import_refusal_detail(const PackImportFault&);

} // namespace yuzu::server::outbound
