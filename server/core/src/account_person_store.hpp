#pragma once

/// @file account_person_store.hpp
/// Four-eyes P3 (ruling D4 A, ruling (d)): the governed account-to-person mapping, with
/// versions, and THE resolver every approval decision asks (human_root.hpp).
///
/// SCHEMA `account_person_store` (born on Postgres, ADR-0006; fail-closed construction,
/// ADR-0012):
///   - `principal_version`: one row per principal any source has ever recorded. It holds the
///     HAND-SET person id (`person_id`, NULL when none: never set, or cleared), the hand-set
///     high-water (`manual_version`, `manual_changed_at`, `manual_changed_by`) and the SCIM
///     link high-water (`link_version`, `link_changed_at`). A row is never deleted: a clear
///     writes NULL with a new version (a tombstone), and a link delete bumps `link_version`.
///   - `link_change_history`: the durable record of every change a SCIM link makes to a
///     principal's link person: `id` (bigserial), `principal`, `op` (insert, update or
///     delete), `old_scim_id` and `new_scim_id` (NULL where the identity had no link before or
///     has none after), `version` (the same value the principal's `link_version` took in that
///     change) and `changed_at` (the database clock at the start of the writer's transaction).
///     Written by the row trigger in the link writer's own statement, so no writer can change a
///     link without it (a TRUNCATE of a link table is refused, below). A
///     link that existed when the store was created is recorded as an `insert` at its backfill
///     version. APPEND-ONLY by design: the server has no UPDATE or DELETE path on it and there is
///     NO prune (one row per link change, so it grows with link churn, never with logins); a
///     prune would be a separate clock-guarded-retention decision. "Which link person did this
///     principal have on date D" is the `new_scim_id` of its last history row at or before D
///     (NULL or no row: no link). The hand-set person on date D is read from the
///     `account_person.set` and `account_person.cleared` audit rows, whose detail records the
///     person and the previous one.
///   - `mapping_version_seq`: the ONE sequence every version is drawn from (never reused, no
///     cycle), so any effective change strictly raises the effective version. THE RULE: a stored
///     version is never lower than an earlier committed one for the same principal. The link
///     trigger draws in the `SET` of its `ON CONFLICT DO UPDATE`, which runs after the row lock,
///     and the hand-set writer draws in an UPDATE after `SELECT ... FOR UPDATE`. A number drawn
///     before a wait and not redrawn would let a writer that waited behind a later-drawn,
///     earlier-committed change overwrite it with a LOWER one, and a reader that had seen the
///     higher one would then see no change.
///     (Across DIFFERENT principals the order of versions carries no meaning.)
///   - the link triggers: migration v1 creates the trigger functions and attaches them to
///     `scim_store.identity_links` and `scim_store.saml_identity_links` (owner ruling
///     2026-12-25: this store owns them; the SCIM store's code and migrations are unchanged), and
///     marks them ENABLE ALWAYS so a restore or a logical apply cannot skip them. A
///     row trigger bumps `link_version` of the identity a link row names on INSERT, on DELETE,
///     and on an UPDATE that changes the identity or its `scim_id` (the `ON CONFLICT ... DO
///     UPDATE` of `ScimStore::upsert_link` and `upsert_saml_link` re-runs at every login with
///     the same resource: that is not a change and does not bump, so a re-login never moves a
///     version). A BEFORE TRUNCATE statement trigger refuses a TRUNCATE of either table: a
///     TRUNCATE names no rows, and a statement trigger reading under the truncating
///     transaction's snapshot could miss a link committed after it. Because the row trigger runs
///     inside the writer's own statement and a TRUNCATE is refused, no writer, present or future,
///     can change a link without the bump while the triggers are in place. The SCIM store never
///     deletes a link row today, and a SCIM resource delete does not cascade to its links (no
///     foreign key): the resolver reads the link rows only, never the resource, so a resource
///     delete or an active-state change does not change a resolution and is not a source.
///     A link write that CHANGES a link updates the version row of the identity it names
///     (an `INSERT ... ON CONFLICT DO UPDATE` inside the trigger, so it takes that row's lock),
///     and so it WAITS behind a mapping writer or a
///     held-transaction reader holding that row. The wait is bounded by the pool's `lock_timeout`
///     (10 s unless the operator set one), after which the link write fails and the SCIM link
///     code (`oidc_scim_link.cpp`, `saml_scim_link.cpp`) logs it, counts it and lets the login
///     proceed unlinked, as it does for any link write failure. A re-login that changes nothing
///     writes nothing and takes no version lock. This is a bounded, accepted cost of owning the
///     triggers without changing the SCIM store; it is not removed by this store.
///
/// CONSTRUCTION fails closed (`is_open() == false`, `open_error()` says why) when the schema
/// cannot be migrated or when the link machinery is not whole (`missing_link_machinery`): the
/// three tables and the sequence, both trigger functions, and all four link triggers present AND
/// ENABLE ALWAYS (`tgenabled = 'A'`; 'O', 'R' and 'D' are refused). A later SCIM migration that
/// recreated a link table would drop the triggers silently, and the versions and the history
/// would then miss every link change. The server refuses to start in either case, and constructs
/// this store AFTER the SCIM store (the migration attaches to the SCIM tables).
///
/// RESOLUTION (`resolve`, `read_versions_in_txn`): human_root.hpp's rules. For an `oidc:`
/// principal the link is the `identity_links` row whose `oidc_principal_id(iss, sub)` equals
/// the principal (every split of the name at a `#` is a candidate; two rows spelling one name
/// with different resources are ambiguous, so unresolved); `saml:` likewise against
/// `saml_identity_links`; a local account has no link. A root keeps BOTH the link person and the
/// hand-set person (the comparison uses both; the link is the displayed person). An unresolved
/// root carries its cause (a failed read is transient; an ambiguous link, too many '#' splits
/// and an invalid name are permanent). The effective version is GREATEST(manual_version,
/// link_version) of the principal's row.
///
/// TWO READ FORMS:
///   - `resolve` (the `HumanRootResolver` override): request-time checks. Takes one bounded
///     lease and reads in one REPEATABLE READ READ ONLY transaction, so the person and the
///     version come from one snapshot.
///   - `read_versions_in_txn(PGconn*, ...)`: for a caller that already holds a transaction (the
///     ADR-0012 section 3 query-owner seam). Takes NO lease. It first makes sure each
///     person-capable principal has a `principal_version` row (an insert that does nothing when
///     the row exists), then locks the rows `FOR SHARE` in ascending principal order, then reads
///     the links. A mapping writer locks the same row `FOR UPDATE` (the hand-set writers
///     below, and the trigger's upsert), so a concurrent change either committed first and is
///     seen, or waits until the caller commits. The lock order of every caller is: its own row
///     (an approval row) first, then these rows ascending. A mapping writer never touches an
///     approval row.
///
/// WRITES (`set_person`, `clear_person`): administrator-only at the route and tool (this
/// class does not decide who may call it). One transaction: lock_timeout and statement_timeout,
/// upsert the row (which locks it), write the audit row on the same connection
/// (`AuditStore::log_in_txn`), commit. A failed audit row rolls the change back
/// (`kAuditFailed`: certain, nothing changed, because no COMMIT was sent). Any other failure is
/// `kStoreUnavailableNoChange` when no COMMIT was asked for (no connection, a BEGIN or a statement
/// failed: the transaction was rolled back, so nothing was changed and the caller is told to
/// retry), and `kStoreUnavailable` when every statement succeeded and the pool then did not
/// report a commit. That one's outcome is UNKNOWN: `PgPool::with_txn_for` answers false for a
/// COMMIT whose answer was lost as it does for a rollback, and a lost COMMIT may have taken
/// effect, so no surface says "nothing was changed" for it; each tells the caller to read the
/// list before repeating. (The store tells the two apart by whether the callback reached its
/// `return true`, not by anything the pool reports.) A repeat is safe: setting the person a principal already
/// has, or clearing a principal with no hand-set person, changes nothing and writes no version
/// and no audit row (`changed == false`), so a change that did land is not written twice.
///
/// AUDIT DETAIL of the two rows (`account_person.set`, `account_person.cleared`), written only
/// when a change was made: single-space-separated `key=value` tokens, in this order, each value
/// passed through `log_token` (an empty value reads as an empty string after the `=`):
/// `person=` (the hand-set person after the call, empty for a clear), `previous=` (the hand-set
/// person before it, empty when there was none), `manual_version=` (the new hand-set version),
/// `effective_person=` (the displayed person after the call, empty when the principal has none),
/// `effective_source=` (`none`, `oidc_link`, `saml_link` or `hand_set`) and
/// `effective_version=` (the effective mapping version). The row's target is the principal
/// (`rbac_audit_target`), its target type `AccountPerson`, its principal the administrator.

#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <libpq-fe.h>

#include "audit_store.hpp" // AuditEvent
#include "account_person_types.hpp"
#include "human_root.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server {

namespace pg {
class PgPool;
}

class AccountPersonStore final : public HumanRootResolver {
public:
    /// `audit` may be null: then every write fails closed (`kAuditFailed`), because a mapping
    /// change must not happen without its audit row.
    AccountPersonStore(pg::PgPool& pool, AuditStore* audit);
    ~AccountPersonStore() override = default;
    AccountPersonStore(const AccountPersonStore&) = delete;
    AccountPersonStore& operator=(const AccountPersonStore&) = delete;

    [[nodiscard]] bool is_open() const noexcept { return open_; }
    /// Why construction failed ("" when open).
    [[nodiscard]] const std::string& open_error() const noexcept { return open_error_; }

    /// Wire the metrics registry and pre-seed both families below to 0. Set ONCE during
    /// single-threaded startup; null (the default) disables emission. Both label sets are CLOSED:
    ///  - `kUnresolvedMetric{reason}`: one per root a resolve answered unresolved, by
    ///    `unresolved_cause_name` (`read_failed`: a failed read; `ambiguous_link`,
    ///    `too_many_splits`, `name_invalid`: permanent causes);
    ///  - `kWriteMetric{op,result}`: one per set or clear call, `op` set or clear, `result`
    ///    changed, unchanged, or the `mapping_write_error_name` of the refusal.
    void set_metrics(yuzu::MetricsRegistry* metrics);
    static constexpr const char* kUnresolvedMetric = "yuzu_server_account_person_unresolved_total";
    static constexpr const char* kWriteMetric = "yuzu_server_account_person_write_total";

    /// The pooled read (see the file comment). Never throws.
    [[nodiscard]] std::vector<HumanRoot>
    resolve(std::span<const std::string> principals) const override;

    /// `read_versions_in_txn` on `held` (its rows locked FOR SHARE until the caller's
    /// transaction ends), or the pooled read when `held` is null. A failed read is unresolved
    /// for every name that can have a person.
    [[nodiscard]] std::vector<HumanRoot>
    resolve_on(pg_conn* held, std::span<const std::string> principals) const override;

    /// The connection-taking read (see the file comment). An error (the statement that failed,
    /// one line) leaves the caller's transaction aborted: the caller must roll back.
    [[nodiscard]] std::expected<std::vector<HumanRoot>, std::string>
    read_versions_in_txn(PGconn* conn, std::span<const std::string> principals) const;

    /// Set the hand-set person of `principal`. `audit_template` carries the identity fields of
    /// the row (principal, role, source address, ...); this fills action, result, target and
    /// detail.
    [[nodiscard]] std::expected<MappingWriteOutcome, MappingWriteError>
    set_person(const std::string& principal, const std::string& person_id,
               const AuditEvent& audit_template);

    /// Clear the hand-set person of `principal` (a tombstone with a new version).
    [[nodiscard]] std::expected<MappingWriteOutcome, MappingWriteError>
    clear_person(const std::string& principal, const AuditEvent& audit_template);

    /// Every principal with an effective person or a hand-set person, ascending, at most `limit`
    /// (clamped to 1..kAccountPersonListMaxLimit). nullopt on a failed read (never "empty").
    [[nodiscard]] std::optional<AccountPersonList>
    list(std::size_t limit = kAccountPersonListDefaultLimit) const;

    /// The boot check, exposed for tests: nullopt when the tables, the sequence and both trigger
    /// functions exist and all four link triggers exist and are ENABLE ALWAYS, else what is
    /// missing or not enabled (or the query error).
    [[nodiscard]] static std::optional<std::string> missing_link_machinery(PGconn* conn);

    /// Audit action names of the two writes.
    static constexpr const char* kSetAction = "account_person.set";
    static constexpr const char* kClearAction = "account_person.cleared";
    static constexpr const char* kAuditTargetType = "AccountPerson";

private:
    [[nodiscard]] std::expected<MappingWriteOutcome, MappingWriteError>
    write_person(const std::string& principal, const std::optional<std::string>& person_id,
                 const AuditEvent& audit_template);

    void count_unresolved(const std::vector<HumanRoot>& roots) const;
    void count_write(std::string_view op,
                     const std::expected<MappingWriteOutcome, MappingWriteError>& result) const;

    pg::PgPool& pool_;
    AuditStore* audit_;
    yuzu::MetricsRegistry* metrics_{nullptr}; // borrowed; set_metrics, startup only
    bool open_{false};
    std::string open_error_;
};

} // namespace yuzu::server
