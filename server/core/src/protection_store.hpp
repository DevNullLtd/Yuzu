#pragma once

/// @file protection_store.hpp
/// Born-on-Postgres store for the `protection` daily-sync source (ADR-0016; schema
/// `protection_store`): per agent, the last protection report the server accepted — a header, the
/// status of each of the four sections (av_product, av_status, encryption, service) and the rows of
/// the sections that were read in full.
///
/// A SECTION IS REPLACED ONLY WHEN IT IS `ok`. A report that could not read a section sends its
/// status alone, so the rows already stored stay and the section's level and reason move: the
/// stored rows are then older than the status says, which is what `confirmed_at` records — the
/// server time the section's rows were last confirmed (replaced by an `ok` report, or kept by a
/// hash-only report that arrived while the section was still `ok`). Nothing here reads an agent
/// clock: every timestamp is the database's `now()`.
///
/// HASH-SKIP OVER RAW BYTES: `content_hash` is the SHA-256 of the raw received report, taken by the
/// ingest seam (protection_ingestion.cpp) and stored verbatim. A hash-only report is
/// `touch_if_current`: ONE statement that moves `last_seen` and the `confirmed_at` of the `ok`
/// sections only if the stored hash equals the claim, so a concurrent replace can never be touched
/// as if it were the report the agent meant.
///
/// Substrate contract (ADR-0008/0012): holds a `pg::PgPool&`, migrates at construction on a pinned
/// lease, schema-qualifies every runtime statement, bounded leases on every method. Ingest is
/// fail-soft (false / `degraded`; the seam nacks and the agent resends next cycle).

#include "protection_ingestion.hpp" // ProtectionReport and its row types

#include <array>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::pg {
class PgPool;
}

namespace yuzu::server {

/// What a hash-only report did to the stored report.
enum class ProtectionTouch {
    touched,  ///< the stored hash matched: `last_seen` and the `ok` sections' `confirmed_at` moved
    no_match, ///< no stored report, or a different hash: nothing changed, the agent resends in full
    degraded, ///< the store or the statement failed: nothing is known
};

/// A read that did not produce a record: `kNotFound` = the agent has never stored a report (a
/// normal answer), `kDegraded` = the store could not answer (an outage; never an empty record).
enum class ProtectionReadError { kNotFound, kDegraded };

/// One agent's stored protection record, read in one REPEATABLE READ transaction. Times are server
/// receipt time in epoch milliseconds, never an agent clock.
struct ProtectionSnapshot {
    std::string content_hash;
    std::int64_t first_seen_ms{0};
    std::int64_t last_seen_ms{0};
    /// Per section, in `kProtectionSectionNames` order: when its rows were last confirmed, nullopt
    /// when they never were (the section has never been read in full).
    std::array<std::optional<std::int64_t>, 4> confirmed_at_ms;
    /// The stored levels, reasons and rows. A section's rows are whatever was last stored for it,
    /// whatever its level says now: read the level with `confirmed_at_ms`.
    ProtectionReport report;
};

class ProtectionStore {
public:
    /// Borrows the shared pool and runs the `protection_store` migration on a pinned lease.
    /// `is_open()` is false if the lease was empty or the migration failed (the server fails closed
    /// before reaching here).
    explicit ProtectionStore(pg::PgPool& pool);

    ProtectionStore(const ProtectionStore&) = delete;
    ProtectionStore& operator=(const ProtectionStore&) = delete;

    [[nodiscard]] bool is_open() const noexcept { return open_; }

    /// Wire a metrics registry for the read-degrade counter
    /// (`yuzu_inventory_read_degrade_total{source="protection"}`). Optional; null = no counter.
    void set_metrics(yuzu::MetricsRegistry* m) noexcept { metrics_ = m; }

    /// Store one accepted report for `agent_id` in ONE transaction under the agent's advisory
    /// lock: upsert the header (hash verbatim, `first_seen` kept, `last_seen` = now), upsert each
    /// section's level and reason, and for every section at level `ok` replace its rows (an `ok`
    /// section with no rows clears them) and stamp `confirmed_at`. A section at any other level
    /// keeps its rows and its `confirmed_at`. False on a closed store, an empty id, a lease
    /// timeout or a SQL failure; the transaction then rolls back whole.
    [[nodiscard]] bool replace_report(std::string_view agent_id, std::string_view content_hash,
                                      const ProtectionReport& report);

    /// A hash-only report: if the stored hash equals `content_hash`, move the header's `last_seen`
    /// and the `confirmed_at` of every `ok` section, all in one statement.
    [[nodiscard]] ProtectionTouch touch_if_current(std::string_view agent_id,
                                                   std::string_view content_hash);

    /// The agent's stored record. `kNotFound` when it has none, `kDegraded` on a closed store, an
    /// empty id's lookup failure, a lease timeout or a SQL failure.
    [[nodiscard]] std::expected<ProtectionSnapshot, ProtectionReadError>
    snapshot(std::string_view agent_id);

    /// Decommission erasure: the header and, by cascade, every section and row of the agent, in
    /// one transaction under the same advisory lock the writes take. False on an empty id, a
    /// closed store or a failed commit (the cascade records that as a failed erasure).
    [[nodiscard]] bool delete_agent(std::string_view agent_id);

    /// Agents whose `last_seen` is older than `stale_before_secs` (epoch seconds), for the
    /// staleness gauge. Short lease and a per-statement cap so a metrics sweep never stalls on
    /// it; nullopt on any failure.
    [[nodiscard]] std::optional<std::int64_t> count_stale_agents(std::int64_t stale_before_secs);

private:
    pg::PgPool& pool_;
    yuzu::MetricsRegistry* metrics_{nullptr};
    bool open_{false};
};

} // namespace yuzu::server
