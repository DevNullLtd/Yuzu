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
///   - `mapping_version_seq`: the ONE sequence every version is drawn from (never reused, no
///     cycle), so any effective change strictly raises the effective version.
///   - the link triggers: migration v1 creates the trigger functions and attaches them to
///     `scim_store.identity_links` and `scim_store.saml_identity_links` (owner ruling
///     2026-12-25: this store owns them; the SCIM store's code and migrations are unchanged). A
///     row trigger bumps `link_version` of the identity a link row names on INSERT, on DELETE,
///     and on an UPDATE that changes the identity or its `scim_id` (the `ON CONFLICT ... DO
///     UPDATE` of `ScimStore::upsert_link` and `upsert_saml_link` re-runs at every login with
///     the same resource: that is not a change and does not bump, so a re-login never moves a
///     version). A statement trigger on TRUNCATE bumps every principal that ever had a link.
///     Because the triggers run inside the writer's own statement, no writer, present or future,
///     can change a link without the bump. The SCIM store never deletes a link row today, and
///     a SCIM resource delete does not cascade to its links (no foreign key): the resolver reads
///     the link rows only, never the resource, so a resource delete or an active-state change
///     does not change a resolution and is not a source.
///
/// CONSTRUCTION fails closed (`is_open() == false`, `open_error()` says why) when the schema
/// cannot be migrated or when any of the four link triggers is missing or disabled: a later
/// SCIM migration that recreated a link table would drop them silently, and the versions would
/// then miss every link change. The server refuses to start in either case, and constructs this
/// store AFTER the SCIM store (the migration attaches to the SCIM tables).
///
/// RESOLUTION (`resolve`, `read_versions_in_txn`): human_root.hpp's rules. For an `oidc:`
/// principal the link is the `identity_links` row whose `oidc_principal_id(iss, sub)` equals
/// the principal (every split of the name at a `#` is a candidate; two rows spelling one name
/// with different resources are ambiguous, so unresolved); `saml:` likewise against
/// `saml_identity_links`; a local account has no link. The effective version is
/// GREATEST(manual_version, link_version) of the principal's row.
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
/// (`AuditStore::log_in_txn`), commit. A failed audit row rolls the change back. Setting the
/// person a principal already has, or clearing a principal with no hand-set person, changes
/// nothing and writes no version and no audit row (`changed == false`).

#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <libpq-fe.h>

#include "audit_store.hpp" // AuditEvent
#include "human_root.hpp"

namespace yuzu::server {

namespace pg {
class PgPool;
}

/// Longest person id, in bytes. Person ids are `[A-Za-z0-9._@+:-]`, 1 to this many bytes.
inline constexpr std::size_t kMaxPersonIdBytes = 128;

/// Whether `person_id` is a valid hand-set person id (see `kMaxPersonIdBytes`). A SCIM link's
/// person id (`scim:<scim_id>`) is valid by this rule, so a local account can be mapped to the
/// same person as a linked SSO identity.
[[nodiscard]] bool is_valid_person_id(std::string_view person_id) noexcept;

/// Whether `principal` may carry a hand-set person: exactly the A2 assignable principals
/// (rbac_assignable_principal.hpp: a strict local username, or an exact lower-case `oidc:` or
/// `saml:` id), so `engine:`, `ad:` and case variants are refused.
[[nodiscard]] bool is_mappable_principal(const std::string& principal);

enum class MappingWriteError : std::uint8_t {
    kInvalidPrincipal,
    kInvalidPerson,
    kStoreUnavailable, ///< closed store, no connection, a statement failed or timed out
    kAuditFailed,      ///< the audit row could not be written: nothing changed
};

[[nodiscard]] constexpr std::string_view mapping_write_error_name(MappingWriteError e) noexcept {
    switch (e) {
    case MappingWriteError::kInvalidPrincipal:
        return "invalid_principal";
    case MappingWriteError::kInvalidPerson:
        return "invalid_person";
    case MappingWriteError::kStoreUnavailable:
        return "store_unavailable";
    case MappingWriteError::kAuditFailed:
        return "audit_failed";
    }
    return "store_unavailable";
}

struct MappingWriteOutcome {
    bool changed{false};
    std::string previous_person; ///< the hand-set person before the call ("" when none)
    std::string person;          ///< the hand-set person after the call ("" when none)
    /// The hand-set high-water after the call (unchanged when `changed` is false).
    std::int64_t manual_version{0};
    /// The principal's root after the call, read in the same transaction (a live link still wins
    /// over the hand-set row, so this can differ from `person`).
    HumanRoot root;
};

/// One row of the list read.
struct AccountPersonEntry {
    HumanRoot root;               ///< the effective root (a live link wins)
    std::string hand_set_person;  ///< the hand-set person, "" when none
    std::string hand_set_by;      ///< who last set or cleared it, "" when never
};

struct AccountPersonList {
    std::vector<AccountPersonEntry> entries;
    bool truncated{false}; ///< more principals exist past `limit`
};

inline constexpr std::size_t kAccountPersonListDefaultLimit = 500;
inline constexpr std::size_t kAccountPersonListMaxLimit = 1000;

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

    /// Every principal with an effective person or a hand-set row, ascending, at most `limit`
    /// (clamped to 1..kAccountPersonListMaxLimit). nullopt on a failed read (never "empty").
    [[nodiscard]] std::optional<AccountPersonList>
    list(std::size_t limit = kAccountPersonListDefaultLimit) const;

    /// The boot check, exposed for tests: nullopt when all four link triggers exist and are
    /// enabled, else what is missing (or the query error).
    [[nodiscard]] static std::optional<std::string> missing_link_triggers(PGconn* conn);

    /// Audit action names of the two writes.
    static constexpr const char* kSetAction = "account_person.set";
    static constexpr const char* kClearAction = "account_person.cleared";
    static constexpr const char* kAuditTargetType = "AccountPerson";

private:
    [[nodiscard]] std::expected<MappingWriteOutcome, MappingWriteError>
    write_person(const std::string& principal, const std::optional<std::string>& person_id,
                 const AuditEvent& audit_template);

    pg::PgPool& pool_;
    AuditStore* audit_;
    bool open_{false};
    std::string open_error_;
};

} // namespace yuzu::server
