#pragma once

/// @file outbound_pack_store.hpp
/// The Postgres store of outbound request packs: schema `outbound_pack_store`, tables `pack` (one
/// row per stored version, with the exact bytes) and `definition` (one row per definition of a
/// stored version). It follows the server store contract (ADR-0012); its own decisions are in
/// docs/adr/0082-outbound-pack-store.md.
///
/// What it is for: a record of every shipped pack version this database has seen and of every pack
/// an administrator imported, each with its digest and where it came from. An imported pack is what
/// the importer said it is: the server checks its shape, not who wrote it or whether it is true.
/// Nothing sends from any stored pack: the sender, the connection checks and the replay preview
/// use the packs in the server (DefinitionCatalogue). It can be read: list() and get() show the
/// stored versions (outbound_pack_admin.hpp), and change nothing.
///
/// Never changed: triggers refuse UPDATE, DELETE and TRUNCATE on both tables, and a CHECK ties the
/// digest to the bytes. This stops mistakes and ordinary SQL. It does not stop the role that owns
/// the tables, which can switch a trigger off.
///
/// Posture: authoritative. The constructor fails closed (is_open() false) when:
///  - the schema cannot be migrated;
///  - a table, column, key, check or trigger is missing;
///  - a trigger is switched off, limited to some columns, or is not the migration's;
///  - one of the four internal triggers of the foreign key is missing, switched off or another
///    function;
///  - `pack.id` is not an identity column, `recorded_at` lacks its default, or another column has
///    an identity or a default.
/// Every database error is reported as an error, never as "not stored". A stored version whose
/// contents differ from the server's is reported, not refused: see record_shipped_packs.

#include <cstdint>
#include <expected>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include "outbound_pack.hpp"
#include "outbound_pack_admin.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::pg {
class PgPool;
}

namespace yuzu::server::outbound {

/// Gauge: how many shipped packs have no stored version equal to the server's copy, as found when
/// this process started. 0 when every one matches.
inline constexpr const char* kStoredPackMismatchMetric =
    "yuzu_server_outbound_stored_pack_mismatch";

/// Why a pack was not recorded.
enum class PackRecordFault : std::uint8_t {
    InvalidPack, ///< parse_pack refused the bytes (or failed inside); nothing was written
    /// The store is not open, there is no connection, a statement or the commit failed or answered
    /// in an unexpected shape, the row just written does not read back equal, or no row holds the
    /// version or the bytes after the insert stored none.
    Database,
};

/// What the store holds for a shipped pack after record_shipped.
enum class PackRecordState : std::uint8_t {
    Added,         ///< this call stored it
    AlreadyStored, ///< the stored row equals the server's copy
    Mismatch,      ///< the version is stored with other contents, or the bytes under another entry
};

struct PackRecord {
    PackRecordState state;
    std::string name;
    std::uint32_t version;
    std::string shipped_digest; ///< hex, of the server's bytes
    /// Hex, as stored; empty when no shipped row of this name and version exists.
    std::string stored_digest;
};

class OutboundPackStore {
public:
    /// Migrates the schema and checks it. `pool` must outlive this object.
    explicit OutboundPackStore(pg::PgPool& pool);

    OutboundPackStore(const OutboundPackStore&) = delete;
    OutboundPackStore& operator=(const OutboundPackStore&) = delete;

    [[nodiscard]] bool is_open() const noexcept { return open_; }

    /// Parses `bytes`, then in one READ COMMITTED transaction looks up, in one statement, the
    /// shipped row of that name and version and any row that holds the digest. Only when neither
    /// exists does it insert the pack and its definitions, and it then looks again. A call that
    /// finds the pack stored writes nothing, takes no row or insert lock and uses no id. The stored
    /// bytes and digest are compared with `bytes`. `file` is the content file name and `build` the
    /// server version; both are recorded with a new row only. Two servers may call it at once: one
    /// adds the row, the other waits for it and compares. A Database fault is also returned when
    /// the insert stored no row and no row holds the version or the bytes, which means the id
    /// sequence is behind the stored ids.
    [[nodiscard]] std::expected<PackRecord, PackRecordFault>
    record_shipped(std::string_view file, std::string_view bytes, std::string_view build);

    /// The stored versions, newest first, at most kMaxListedPacks, with the number stored. One
    /// statement, so the rows and the total agree; the bytes are not read. An empty table is an
    /// empty list with a total of 0. Damaged when a row has a column that is not a value this
    /// table's writer makes (the log names the row's id and the column's name, no other value); one
    /// such row refuses the whole list. StoreUnavailable when the store is not open, no connection
    /// is free within 4 seconds (the pool cuts the wait to its fast-fail limit, 500 ms by default,
    /// when every connection is already in use), a statement fails or an answer has the wrong shape
    /// (logged once).
    [[nodiscard]] std::expected<StoredPackList, PackReadError> list() const;

    /// One stored version with its bytes and its definition rows in position order, read in one
    /// snapshot. The SHA-256 of the bytes read is compared with the stored digest: a difference is
    /// Damaged and the log names the id and both digests, never the bytes. Damaged also when the
    /// row has a column that is not a value this table's writer makes, as for list(). NotFound when
    /// no version has this id; StoreUnavailable as for list().
    [[nodiscard]] std::expected<StoredPack, PackReadError> get(std::int64_t id) const;

    /// Stores an imported pack for good, in one READ COMMITTED transaction that takes a
    /// database-wide advisory lock first, so imports take turns and each later statement sees the
    /// import before it. Imports on one object take turns too, before a connection is taken: a call
    /// that gets no turn within 4 seconds is StoreUnavailable, so one server holds at most one
    /// connection of its pool for imports. The wait for the advisory lock, which other servers
    /// may hold, ends after 3 seconds (`lock_timeout`, set for the transaction) as
    /// StoreUnavailable. The same bytes already imported answer the stored row with already_stored
    /// and write nothing, so the first importer, time and origin stay. The same name and version
    /// with other bytes is VersionExists with the stored digest. At kMaxImportedPacks imported
    /// versions a new pack is PackLimit (after the two answers above). A name that does not start
    /// with kImportedNamePrefix is NameReserved before any connection is taken. Damaged when the
    /// rows found do not agree with each other or with the pack, or the row read back after the
    /// insert is not the one written (nothing is stored). StoreUnavailable when this call stored
    /// nothing: the store is not open, `account` is empty, no turn or connection is free within 4
    /// seconds, a statement fails (the 3 second wait for the lock is one), or an answer has the
    /// wrong shape; an earlier call with the same file may have stored it. OutcomeUnknown when the
    /// commit failed, or anything was thrown after it was sent: the pack may or may not be stored,
    /// and sending the same file again says which. At 160 or more imported versions a call that
    /// adds one logs a warning with the count. `account`, the import's origin and
    /// `build` (the server version) are recorded with a new row only. No byte of the file is
    /// logged.
    [[nodiscard]] std::expected<PackImportResult, PackImportFault>
    import_pack(const CheckedPackImport& checked, const std::string& account,
                std::string_view build);

private:
    pg::PgPool& pool_;
    bool open_{false};
    std::timed_mutex import_turn_; ///< imports on this object take turns, before a connection
};

/// Records every shipped pack (kBundledOutboundPacks) and sets kStoredPackMismatchMetric. A pack
/// that matches is logged at info with its name, version and digest. A mismatch is logged as an
/// error that names the pack, the version and both digests, and the start goes on: sends use the
/// server's copy. Returns false, logged, when a pack could not be recorded or looked up: the
/// caller refuses the start.
[[nodiscard]] bool
record_shipped_packs(OutboundPackStore& store,
                     std::span<const std::pair<std::string, std::string>> embedded,
                     std::string_view build, yuzu::MetricsRegistry& metrics);

} // namespace yuzu::server::outbound
