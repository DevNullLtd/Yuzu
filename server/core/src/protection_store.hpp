#pragma once

/// @file protection_store.hpp
/// Born-on-Postgres store for the `protection` daily-sync source (ADR-0016; schema
/// `protection_store`): per agent, the last protection report the server accepted — a header, the
/// status of each of the three sections (av_product, av_status, encryption) and the rows of the
/// sections that were read in full.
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

#include <string_view>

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

class ProtectionStore {
public:
    /// Borrows the shared pool and runs the `protection_store` migration on a pinned lease.
    /// `is_open()` is false if the lease was empty or the migration failed (the server fails closed
    /// before reaching here).
    explicit ProtectionStore(pg::PgPool& pool);

    ProtectionStore(const ProtectionStore&) = delete;
    ProtectionStore& operator=(const ProtectionStore&) = delete;

    [[nodiscard]] bool is_open() const noexcept { return open_; }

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

private:
    pg::PgPool& pool_;
    bool open_{false};
};

} // namespace yuzu::server
