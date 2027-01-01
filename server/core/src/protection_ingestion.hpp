#pragma once

/// @file protection_ingestion.hpp
/// The `protection` daily-sync source on the server (ADR-0016): the trust-boundary parser for the
/// report an agent sends and the shared ingest seam both entry points call (the direct
/// `ReportInventory` and the gateway `ProxyInventory`), so the two persist identically.
///
/// The report is untrusted external input. Its wire form is the agent's
/// (agents/core/src/sync_source_protection.hpp, row schema v2 in
/// agents/shared/protection_row_schema.hpp): a `cfg` record, then four `st` status records in a
/// fixed order, each followed by its rows at level `ok` only; 0x1F between fields and 0x1E after
/// each record. The server does not include the agent's headers, so the caps, vocabularies and
/// grammars below are mirrored from them and a test pins one byte literal on both sides.
///
/// A report that breaks any rule is refused WHOLE: nothing of it is stored, and the agent is told
/// to resend. A section is never partly stored.
///
/// RAW-BYTE HASH: the stored content hash is the SHA-256 of the bytes received, taken here before
/// parsing; the agent's claimed hash is only compared on the hash-only leg.

#include "collection_settings_resolve.hpp" // service_name_ok and the watch-list caps

#include <array>
#include <cstddef>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::agent::v1 {
class InventoryReport;
class InventoryAck;
} // namespace yuzu::agent::v1

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server {

class ProtectionStore;

/// The row schema version a report's `cfg` record must carry; MUST equal the agent's
/// kProtectionSchemaVersion.
inline constexpr int kProtectionSchemaVersion = 2;

/// The report's four sections, in the order the blob carries them.
inline constexpr std::array<std::string_view, 4> kProtectionSectionNames = {
    "av_product", "av_status", "encryption", "service"};

/// MUST equal the agent's kProtectionMaxBlobBytes. The same bound holds here: the worst case the
/// row caps allow stays within 80 % of the cap, so a report the agent can build is never refused
/// for size.
inline constexpr std::size_t kProtectionMaxBlobBytes = 16u * 1024;
inline constexpr std::size_t kProtectionMaxAvProducts = 16;
inline constexpr std::size_t kProtectionMaxVolumes = 64;
inline constexpr std::size_t kProtectionMaxNameBytes = 128;
inline constexpr std::size_t kProtectionMaxVolumeBytes = 64;
inline constexpr std::size_t kProtectionMaxMethodBytes = 32;
inline constexpr std::size_t kProtectionMaxReasonBytes = 64;
/// cfg + four status records + every row at its cap.
inline constexpr std::size_t kProtectionMaxRecords = 1 + 4 + kProtectionMaxAvProducts + 1 +
                                                     kProtectionMaxVolumes +
                                                     collection_settings::kMaxWatchedServices;
static_assert(((3 + 1 + 6 + 1 + 1 + 1) +
               4 * (2 + 1 + 10 + 1 + 17 + 1 + kProtectionMaxReasonBytes + 1) +
               kProtectionMaxAvProducts * (10 + 1 + kProtectionMaxNameBytes + 1 + 9 + 1) +
               (9 + 1 + 8 + 1 + 10 + 1) +
               kProtectionMaxVolumes * (10 + 1 + kProtectionMaxVolumeBytes + 1 + 13 + 1 +
                                        kProtectionMaxMethodBytes + 1) +
               collection_settings::kMaxWatchedServices *
                   (7 + 1 + collection_settings::kMaxServiceNameBytes + 1 + 9 + 1)) *
                      10 <=
                  kProtectionMaxBlobBytes * 8,
              "the schema's worst-case report must stay within 80 % of the blob cap");

struct ProtectionSectionStatus {
    std::string level;  ///< ok, constrained, unsupported, unavailable, permission_denied, disabled
    std::string reason; ///< empty when the wire carried `-`
};
struct ProtectionAvProduct {
    std::string name;
    std::string state;
};
struct ProtectionAvStatus {
    std::string realtime;
    std::string definitions_date; ///< YYYY-MM-DD, empty when the wire carried `-`
};
struct ProtectionVolume {
    std::string volume;
    std::string state;
    std::string method; ///< empty when the wire carried `-`
};

struct ProtectionService {
    std::string name;  ///< as the admin's watch list wrote it
    std::string state; ///< running, stopped or not_found
};

/// One parsed report. A section's rows are present only when its level is `ok`.
struct ProtectionReport {
    std::array<ProtectionSectionStatus, 4> sections;
    std::vector<ProtectionAvProduct> av_products;
    std::optional<ProtectionAvStatus> av_status;
    std::vector<ProtectionVolume> volumes;
    std::vector<ProtectionService> services;
};

/// Parse a received blob. The error is a closed refusal token (`blob_cap`, `record_cap`,
/// `empty_record`, `bad_cfg`, `bad_version`, `bad_status`, `status_order`, `bad_level`,
/// `bad_reason`, `rows_under_non_ok`, `bad_row`, `duplicate_row`, `row_cap`): the whole report is
/// refused, never partly read. Product names are UTF-8 scrubbed, then clamped, before they are
/// compared or stored. Pure.
[[nodiscard]] std::expected<ProtectionReport, std::string>
parse_protection_blob(std::string_view blob);

/// SHA-256 hex over the raw received bytes: THE content hash this source stores. Empty only when
/// the digest provider fails.
[[nodiscard]] std::string protection_raw_hash(std::string_view blob);

/// Ingest the `protection` source of `report` for `agent_id` into `store`; appends to
/// `ack.need_full` when the server needs a full resend (no stored record, a different hash, a
/// refused or oversized report, a store error). Does NOT set `ack.received`. No-op when
/// `agent_id` is empty or the source is not present. A hash-only report is one
/// `touch_if_current`; a full report is size-checked, hashed over its raw bytes, parsed whole and
/// replaced in one transaction, and a report that fails any step stores nothing.
/// `metrics` (nullable) receives `yuzu_inventory_ingest_total{source="protection",outcome}` and
/// `yuzu_inventory_ingest_duration_seconds{source="protection",phase}` per call.
void ingest_protection_report(ProtectionStore& store, const std::string& agent_id,
                              const ::yuzu::agent::v1::InventoryReport& report,
                              ::yuzu::agent::v1::InventoryAck& ack,
                              ::yuzu::MetricsRegistry* metrics = nullptr);

} // namespace yuzu::server
