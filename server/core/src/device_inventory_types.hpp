#pragma once

/// @file device_inventory_types.hpp
/// Plain value types for the device-CI record (`DeviceCiRecord`, `CiReadError`), split
/// out of `device_inventory_store.hpp` so the hardware read model and the MCP registry
/// lane can name a record without including a store header (ADR-0031 seam closure,
/// #6558).
/// `device_inventory_store.hpp` re-includes this header, so existing includers are unaffected. No
/// behaviour lives here — the store keeps its class and every query.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server {

/// One v2 section: the agent's status for a kind plus (for list kinds) its rows.
/// `rows[i]` holds the kind's declared column values in wire order. Status-only
/// sections (chassis, baseboard, machine_id) carry no rows.
struct DeviceCiSection {
    std::string kind;
    std::string level;  ///< agent-reported level, or "constrained" after a server cap
    std::string reason; ///< agent-reported reason; ";server_cap:<n>" appended on truncation
    std::vector<std::vector<std::string>> rows;
    /// READ SIDE ONLY (never set by the parser; the writer derives it from the rows it actually
    /// inserts): the child-row count persisted with the section's status row, so an out-of-band
    /// loss of child rows is detectable. nullopt = a status-only kind, or a row written before
    /// migration v3 - not verifiable, and read exactly as before. See `verify_section_row_count`
    /// (hardware_list_model.hpp), the count half of the decision `verify_section_content` serves.
    std::optional<int> row_count;
    /// READ SIDE ONLY (the writer derives it from the rows it inserts, never from the agent): the
    /// `v1:` + SHA-256 of the canonical serialization of the section's child rows
    /// (`section_content_digest`, device_ci_section_digest.hpp), persisted with the status row so an
    /// out-of-band edit, restore or swap of child rows - including one that keeps the row count -
    /// is detectable. nullopt = a status-only kind, or a row written before migration v3: not
    /// verifiable, read exactly as before; so is a well-formed digest of a different layout version
    /// (`v2:...`). Any other non-NULL value that is not the current `v1:` form is a mismatch. An
    /// integrity check against accident and non-malicious drift, NOT tamper resistance. See
    /// `verify_section_content` (hardware_list_model.hpp).
    std::optional<std::string> content_digest;
};

/// One device-CI record — the typed projection of the `device_ci` canonical wire
/// blob. All collected fields are carried as strings (the exact wire bytes, so
/// `canonical_hash` reproduces the agent's hash); the numeric fields are
/// ADDITIONALLY persisted to BIGINT columns (`apply` parses them). Field order here
/// IS the canonical-blob order (see the agent's `CiRecord` /
/// `device_ci_ingestion.cpp`) — adding/reordering is a coordinated cross-side change.
/// Wire positions 0-21 (manufacturer..arch) are frozen; v2 blobs append positions 22-42
/// (the chassis/board/machine-id, OS and posture scalars below); list-kind rows follow as separate
/// records (see `DeviceCiSection`, `device_ci_kinds.hpp`).
///
/// PERSONAL DATA: `chassis_serial`, `board_serial` and the DIMM `serial` column join
/// `serial`/`system_uuid`/MACs in the behavioural-PII tier covered by the audited read
/// `inventory.device.ci` (ADR-0016). Any read route over them must sit behind that
/// fail-closed audit.
struct DeviceCiRecord {
    std::string agent_id; ///< not in the blob; set by the ingest seam / read
    std::string manufacturer;
    std::string model;
    std::string serial;
    std::string system_uuid;
    std::string hostname;
    std::string domain;
    std::string ou;
    std::string bios_vendor;
    std::string bios_version;
    std::string bios_date;
    std::string cpu_model;
    std::string cpu_cores;   ///< decimal string (also persisted to BIGINT)
    std::string cpu_threads; ///< decimal string (also persisted to BIGINT)
    std::string ram_bytes;   ///< decimal string (also persisted to BIGINT)
    std::string disks_summary;
    std::string primary_mac;
    std::string macs_summary;
    std::string nic_count; ///< decimal string (also persisted to BIGINT)
    std::string os_name;
    std::string os_version;
    std::string os_build;
    std::string arch;
    std::int64_t first_seen{0}; ///< server receipt time (epoch seconds)
    std::int64_t last_seen{0};  ///< server receipt time (epoch seconds)
    // ── v2 additions (appended AFTER last_seen so existing designated initialisers
    //    keep compiling). Blank on a v1 record. ──
    int blob_version{1};       ///< 1 = positional 22-field blob, 2 = versioned blob
    /// The stored `content_hash` column, which the keyset read (`list_device_ci_after`) fills and
    /// the other reads leave empty. v2: the sha256 of the received blob (set by the parser). v1:
    /// the sha256 of the positional 22-field join, computed by the store at ingest, so a v1 row
    /// carries a hash too.
    std::string content_hash;
    std::string chassis_type;  ///< wire position 22
    std::string chassis_serial;
    std::string chassis_asset_tag;
    std::string chassis_source;
    std::string board_vendor;
    std::string board_product;
    std::string board_serial;
    std::string board_source;
    std::string machine_id_hash;
    std::string machine_id_algorithm;
    std::string machine_id_source; ///< wire position 32
    // OS and posture values, wire positions 33-42. Blank = the agent sent no value.
    std::string os_display_version;
    std::string timezone;
    std::string last_boot;       ///< decimal unix seconds, floored to a whole minute
    std::string os_install_date; ///< decimal unix seconds
    std::string directory_site;
    std::string encryption_summary; ///< "full" | "partial" | "none"
    std::string mdm_enrolled;       ///< "true" | "false"
    std::string mdm_provider;
    std::string vm_flag; ///< "yes" | "no"
    std::string hypervisor;
    /// v2 only: per-section statuses + list rows, in `kDeviceCiSections` order (only
    /// sections the blob mentioned). Empty on v1. Not populated by `get_device_ci`; populated
    /// by `get_device_ci_with_sections` (one snapshot with the scalars) and readable alone via
    /// `get_device_ci_sections`.
    std::vector<DeviceCiSection> sections;
    /// Epoch SECONDS (the unit of `first_seen`/`last_seen`) at which this row's CONTENT last
    /// changed, authored by the PostgreSQL clock (never a replica's `system_clock`): the insert time
    /// on a first store, moved forward only when a full replace carries a DIFFERENT `content_hash`.
    /// A hash-skip touch and a full re-send of unchanged content leave it alone, so unlike
    /// `last_seen` it marks change. Filled by the keyset read and the single/keyed record reads;
    /// 0 on a parsed (not yet stored) record. Appended last so existing designated initialisers
    /// keep compiling.
    std::int64_t changed_at{0};
};

/// Error type for the device-CI reads. The single-record read's success type is
/// `std::optional<DeviceCiRecord>`: a value == found, `std::nullopt` == absent
/// (read succeeded, no CI record for this agent yet). `std::unexpected(kDegraded)`
/// == store/pool/query failure (the caller shows an error banner vs a "not yet
/// synced" note). Out-params are forbidden in new code (docs/cpp-conventions.md) -
/// hence `std::expected` rather than an enum + out-param.
///
/// `kStatementTimeout` is produced ONLY by the bulk keyset read
/// (`DeviceInventoryStore::list_device_ci_after`): the page's SELECT was cancelled by its
/// `statement_timeout` (SQLSTATE 57014). It is the one failure that is deterministic for a given
/// request, so a surface must not advise repeating it. The per-id reads (`get_device_ci*`)
/// never produce it.
enum class CiReadError { kDegraded, kStatementTimeout };

/// PURE: the `CiReadError` for a failed statement's SQLSTATE. 57014 (query_canceled, which is what
/// the statement timeout raises) is `kStatementTimeout`; any other state, empty or null is
/// `kDegraded`. Never matches message text. 57014 is also what `pg_cancel_backend` raises, so an
/// operator cancelling the page's backend reads as a timeout: an accepted ambiguity. A lock stall
/// longer than the keyset statement timeout also surfaces as 57014 and is classified the same way
/// (the 55P03 lock-timeout branch maps to `kDegraded`).
[[nodiscard]] inline CiReadError ci_read_error_from_sqlstate(const char* sqlstate) noexcept {
    return sqlstate != nullptr && std::string_view(sqlstate) == "57014" ? CiReadError::kStatementTimeout
                                                                       : CiReadError::kDegraded;
}

/// Result of `DeviceInventoryStore::get_device_ci_with_sections`: the record and its v2
/// sections read in ONE snapshot, so the scalars and the section rows are always the same
/// replace generation. `record == nullopt` is "no CI record" (a successful read). A record
/// WITH `sections_failed == true` means the record read succeeded but a section statement
/// failed: `record->sections` is then empty and must not be read as "the device has none".
struct DeviceCiWithSections {
    std::optional<DeviceCiRecord> record;
    bool sections_failed{false};
};

/// One keyset page of the stored device-CI rows, ordered by the BYTE value of `agent_id`
/// ascending (`agent_id COLLATE "C"`, not the database collation;
/// `DeviceInventoryStore::list_device_ci_after`). Scalar columns only: no v2 sections.
struct DeviceCiKeysetQuery {
    /// Exclusive lower bound on `agent_id` in byte order; empty = from the first row.
    std::string after;
    /// Rows wanted. A value `<= 0`, or above the store's row ceiling, reads the ceiling (never
    /// zero rows); the bulk read's `read_page` always passes `[2, kPageMax + 1]`.
    int limit{100};
    /// Only this agent's row, when set.
    std::optional<std::string> agent_id;
    /// Only these agents' rows, when set. Present-and-empty means "none": the store answers
    /// an empty page without running SQL, which is how a deny-all scope reads.
    std::optional<std::vector<std::string>> agent_ids;
    /// Only rows whose `changed_at >= *changed_since` (epoch seconds, inclusive: at-least-once
    /// delivery), when set. Unset adds no clause: the statement text and parameters are the
    /// unfiltered ones. Combines (AND) with every other narrowing and with `after`.
    std::optional<std::int64_t> changed_since;
};

/// One keyset page request of the device removal feed (`DeviceInventoryStore::list_device_removals`).
struct DeviceRemovalQuery {
    /// Only rows whose `removed_at >= removed_since` (epoch seconds, inclusive: at-least-once
    /// delivery). Combines (AND) with `after_seq`.
    std::int64_t removed_since{0};
    /// Exclusive lower bound on `seq`; 0 = from the first row.
    std::int64_t after_seq{0};
    /// Rows wanted. A value `<= 0`, or above the store's row ceiling, reads the ceiling (never
    /// zero rows).
    int limit{100};
};

/// One tombstone of the removal feed: WHICH device was removed and WHEN, nothing else (no serial,
/// MAC, UUID or hostname: a removed device's identifying data is erased, not retained here).
struct DeviceRemovalRow {
    /// Monotonic append position (the keyset column); assigned by the database.
    std::int64_t seq{0};
    std::string agent_id;
    /// Epoch seconds, authored by the PostgreSQL clock when the removal was recorded.
    std::int64_t removed_at{0};
};

/// Why `DeviceInventoryStore::bump_removals_epoch` did not bump. `kNotOpen`: the store is closed.
/// `kPoolTimeout`: no connection in time, or BEGIN failed (nothing was written). `kRolledBack`: a
/// statement failed inside the transaction (an upsert error, a lock or statement timeout, an epoch that
/// could not be read or had a bad shape), which rolled back: the nonce is unchanged. `kFailed`: the
/// COMMIT did not confirm, so the nonce may or may not have changed and the caller reads the epoch to
/// find out.
enum class EpochBumpError { kNotOpen, kPoolTimeout, kRolledBack, kFailed };

/// A successful bump: `epoch` is the new database epoch (`e1:` and 16 lowercase hex digits) and
/// `previous_epoch` the one it replaced. Both are read in the SAME transaction that wrote the nonce,
/// after a transaction-scoped lock that serialises bumps, so `previous_epoch` is exactly the epoch the
/// previous committed bump (or the unbumped state) left, even under concurrent bumps.
struct RemovalsEpochBump {
    std::string epoch;
    std::string previous_epoch;
};

} // namespace yuzu::server
