#pragma once

/// @file outbound_pack_store.hpp
/// The Postgres store of outbound request packs: schema `outbound_pack_store`, tables `pack` (one
/// row per stored version, with the exact bytes) and `definition` (one row per definition of a
/// stored version). It follows the server store contract (ADR-0012); its own decisions are in
/// docs/adr/0080-outbound-pack-store.md.
///
/// What it is for: a record of every shipped pack version this database has seen, with its digest
/// and where it came from. Nothing sends from it: the sender, the connection checks and the replay
/// preview use the packs in the program (DefinitionCatalogue).
///
/// Never changed: triggers refuse UPDATE, DELETE and TRUNCATE on both tables, and a CHECK ties the
/// digest to the bytes. This stops mistakes and ordinary SQL. It does not stop the role that owns
/// the tables, which can switch a trigger off.
///
/// Posture: the constructor fails closed (is_open() false) when the schema cannot be migrated, or
/// when a table, column, key, check or trigger is missing or switched off. A stored version whose
/// contents differ from the program's is reported, not refused: see record_shipped_packs.

#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include "outbound_pack.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::pg {
class PgPool;
}

namespace yuzu::server::outbound {

/// Gauge: how many shipped packs have no stored version equal to the program's copy, as found when
/// this process started. 0 when every one matches.
inline constexpr const char* kStoredPackMismatchMetric =
    "yuzu_server_outbound_stored_pack_mismatch";

/// Why a pack was not recorded.
enum class PackRecordFault : std::uint8_t {
    InvalidPack, ///< parse_pack refused the bytes; nothing was written
    Database,    ///< no connection, or a statement or the commit failed
};

/// What the store holds for a shipped pack after record_shipped.
enum class PackRecordState : std::uint8_t {
    Added,         ///< this call stored it
    AlreadyStored, ///< the stored row equals the program's copy
    Mismatch,      ///< the version is stored with other contents, or the bytes under another entry
};

struct PackRecord {
    PackRecordState state;
    std::string name;
    std::uint32_t version;
    std::string shipped_digest; ///< hex, of the program's bytes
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

    /// Parses `bytes`, stores the pack and its definitions in one transaction when that shipped
    /// name and version is absent, then reads the row back and compares its bytes and digest with
    /// `bytes`. `file` is the content file name and `build` the server version; both are recorded
    /// with a new row only. Two servers may call it at once: one adds the row, the other compares.
    [[nodiscard]] std::expected<PackRecord, PackRecordFault>
    record_shipped(std::string_view file, std::string_view bytes, std::string_view build);

private:
    pg::PgPool& pool_;
    bool open_{false};
};

/// Records every shipped pack (kBundledOutboundPacks) and sets kStoredPackMismatchMetric. A
/// mismatch is logged as an error that names the pack, the version and both digests, and the start
/// goes on: sends use the program's copy. Returns false, logged, when a pack could not be recorded
/// or read back: the caller refuses the start.
[[nodiscard]] bool
record_shipped_packs(OutboundPackStore& store,
                     std::span<const std::pair<std::string, std::string>> embedded,
                     std::string_view build, yuzu::MetricsRegistry& metrics);

} // namespace yuzu::server::outbound
