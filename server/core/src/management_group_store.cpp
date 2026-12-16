#include "management_group_store.hpp"
#include "mgmt_group_limits.hpp" // kMgmtGroupRoleFieldsInvalidText, mgmt_group_role_fields_ok

#include "pg/pg_exec.hpp"
#include "pg/pg_migration_runner.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "rbac_store.hpp" // RbacStore::validate_assignment — shared engine-principal assignment guard
#include "utf8_sanitize.hpp"

#include <yuzu/log_token.hpp> // log_id_token, log_key_token
#include <yuzu/metrics.hpp>

#include <libpq-fe.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <functional>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace yuzu::server {

namespace {

constexpr const char* kStoreName = "management_group_store";

// Bounded acquires (ADR-0012 §2(a)). Confinement reads are on the interactive
// REST/dashboard/MCP list-gate path; writes get a slightly wider budget.
constexpr std::chrono::milliseconds kReadTimeout{2000};
constexpr std::chrono::milliseconds kWriteTimeout{4000};

// Hierarchy traversal bound (ADR-0042 / ADR-0017 INV-7). A corrupt parent
// cycle must TERMINATE, not spin; the ancestor-ward and descendant-ward walks
// share this cap so admit and visible-set agree on an over-deep/corrupt tree.
// Validated trees never approach it (`create_group` caps hierarchy at 5).
constexpr int kMaxHierarchyDepth = 10;

// Roles `assign_role` refuses at management-group scope: every built-in role that rbac_store.cpp
// seeds except Operator and Viewer (owner ruling, #7858). A new seeded role is added here unless it
// is meant to be held on a group; test_group_role_authority_filter.cpp fails until one of the two
// is decided. This is NOT the delegation allowlist: any other role name, a custom role included,
// still stores, so a caller that must restrict which roles it hands out (the REST and MCP routes
// allow only Operator and Viewer) applies its own check first. The match is on the name. EXACT byte
// match only: no case folding, no trimming. Every consumer of a stored role name matches it
// exactly, and `sanitize_pg_text` only SUBSTITUTES bad bytes (it never deletes one), so a stored
// value equals a name here only if the input did; a variant ("itserviceowner", a trailing space, an
// embedded NUL) is an ordinary custom role, not the built-in one. A row of a listed role that is
// already stored grants nothing, but a deny on its role still applies, and the row stays listed and
// removable: see authority_role_filter_sql below and role_refused_at_group_scope().
constexpr std::array<std::string_view, 6> kRefusedGroupScopedRoles = {
    "Administrator",  "PlatformEngineer", "ApiTokenManager",
    "ITServiceOwner", "Reviewer",         "ForensicsAnalyst"};

// A refused role's name is embedded in SQL as a literal by authority_role_filter_sql below, so every
// entry must be a bare identifier ([A-Za-z0-9_]): no quote, no backslash, nothing to escape. Adding
// a name outside that alphabet to the list is a BUILD error, not a quoting bug.
constexpr bool all_sql_safe_role_names(const auto& names) {
    for (const std::string_view name : names) {
        if (name.empty())
            return false;
        for (const char c : name) {
            const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                            (c >= '0' && c <= '9') || c == '_';
            if (!ok)
                return false;
        }
    }
    return true;
}
static_assert(all_sql_safe_role_names(kRefusedGroupScopedRoles),
              "every kRefusedGroupScopedRoles entry must match [A-Za-z0-9_]: it is embedded in SQL "
              "as a literal");

// Group role rows that GRANT nothing: a row whose role `assign_role` refuses (#7858). The one
// allow-only read of management_group_roles (get_visible_agents, the visibility join) appends this
// to its WHERE. The scoped resolver's input (get_assignments_for_principal) must NOT append it:
// that read carries denies too, and a deny on a refused role still applies, so it returns every row
// and RbacStore::resolve_perm_groups asks role_refused_at_group_scope() before it counts an allow.
// The LISTING reads (get_group_roles_checked, the group delete's grant read, the access review
// export) and the writes never filter, so a leftover row stays visible and removable. The filter
// and the predicate are both built from kRefusedGroupScopedRoles: there is no second list, and a
// role added to it is refused and grants nothing in the same change. `column` is a fixed column
// name from this file (never caller data). COLLATE "C" makes the comparison byte for byte whatever
// the database collation is, matching assign_role's exact `==`: a variant ("itserviceowner", a
// trailing space) is an ordinary custom role in both. role_name is part of the primary key and
// never NULL; were it NULL, `<> ALL` is unknown and the row is dropped, the closed direction.
// tests/test_group_role_authority_filter_lexical.py pins the one call site and the resolver's use
// of the predicate.
std::string authority_role_filter_sql(std::string_view column) {
    std::string sql = " AND ";
    sql += column;
    sql += " COLLATE \"C\" <> ALL (ARRAY[";
    bool first = true;
    for (const std::string_view role : kRefusedGroupScopedRoles) {
        if (!first)
            sql += ',';
        first = false;
        sql += '\'';
        sql += role;
        sql += '\'';
    }
    sql += "]::text[])";
    return sql;
}

// Read-degrade reason labels (ADR-0037 convention).
constexpr const char* kReasonStoreClosed = "store_not_open";
constexpr const char* kReasonPoolTimeout = "pool_acquire_timeout";
constexpr const char* kReasonQueryError = "query_error";
constexpr std::uint64_t kReadDegradeLogSample = 100;
constexpr std::int64_t kDegradeEpisodeGapSecs = 60;

std::int64_t now_secs() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

std::string text_col(PGresult* res, int row, int col) {
    if (PQgetisnull(res, row, col))
        return {};
    return std::string(PQgetvalue(res, row, col),
                       static_cast<std::size_t>(PQgetlength(res, row, col)));
}

std::int64_t to_i64(const char* s) {
    if (s == nullptr || s[0] == '\0')
        return 0;
    return static_cast<std::int64_t>(std::strtoll(s, nullptr, 10));
}

// sanitize_utf8_strict scrubs invalid UTF-8 to U+FFFD but keeps embedded NUL (a
// valid ASCII byte). PostgreSQL TEXT cannot store a NUL and libpq's text-format
// bind C-string-truncates at the first one. So after the UTF-8 scrub, replace
// every NUL with U+FFFD too. Ported verbatim from rbac_store.cpp (ADR-0041) —
// applied to every free-text column, INCLUDING the backfill path (a bad byte
// at-rest in a legacy management-groups.db must not brick the MANDATORY
// backfill).
std::string sanitize_pg_text(std::string_view s) {
    std::string out = sanitize_utf8_strict(s);
    std::size_t pos = 0;
    while ((pos = out.find('\0', pos)) != std::string::npos) {
        out.replace(pos, 1, "\xEF\xBF\xBD");
        pos += 3;
    }
    return out;
}

// ── Read-degrade observability (mirrors RbacStore/AuditStore) ────────────────
struct DegradeSampler {
    std::atomic<std::uint64_t> count{0};
    std::atomic<std::int64_t> last_ts{0};
};

bool note_read_degrade(yuzu::MetricsRegistry* metrics, const char* reason, DegradeSampler& s) {
    if (metrics)
        metrics->counter("yuzu_server_mgmt_group_read_degrade_total", {{"reason", reason}})
            .increment();
    const std::int64_t now = now_secs();
    const std::int64_t prev = s.last_ts.exchange(now, std::memory_order_relaxed);
    const std::uint64_t n = s.count.fetch_add(1, std::memory_order_relaxed) + 1;
    const bool new_episode = prev == 0 || (now - prev) > kDegradeEpisodeGapSecs;
    return new_episode || (n % kReadDegradeLogSample) == 0;
}

// ── PostgreSQL schema (ADR-0042): the SQLite store's two migrations collapsed
// into one v1. Unqualified DDL — the runner sets search_path to
// `management_group_store`; runtime statements below schema-qualify explicitly.
// created_at/updated_at are BIGINT (were INTEGER epoch in SQLite). The self-
// referential parent_id FK is DEFERRABLE INITIALLY DEFERRED so the MANDATORY
// backfill can bulk-insert groups in arbitrary order within one txn (a child
// before its parent) and the tree integrity is verified at COMMIT.
const std::vector<pg::PgMigration>& migrations() {
    static const std::vector<pg::PgMigration> kMigrations = {
        {1, R"(
            CREATE TABLE management_groups (
                id               TEXT PRIMARY KEY,
                name             TEXT NOT NULL UNIQUE,
                description      TEXT NOT NULL DEFAULT '',
                parent_id        TEXT REFERENCES management_groups(id) ON DELETE CASCADE
                                     DEFERRABLE INITIALLY DEFERRED,
                membership_type  TEXT NOT NULL DEFAULT 'static',
                scope_expression TEXT,
                created_by       TEXT,
                created_at       BIGINT NOT NULL DEFAULT 0,
                updated_at       BIGINT NOT NULL DEFAULT 0
            );

            CREATE TABLE management_group_members (
                group_id  TEXT NOT NULL REFERENCES management_groups(id) ON DELETE CASCADE,
                agent_id  TEXT NOT NULL,
                source    TEXT NOT NULL DEFAULT 'static',
                added_at  BIGINT NOT NULL DEFAULT 0,
                PRIMARY KEY (group_id, agent_id)
            );

            CREATE TABLE management_group_roles (
                group_id       TEXT NOT NULL REFERENCES management_groups(id) ON DELETE CASCADE,
                principal_type TEXT NOT NULL,
                principal_id   TEXT NOT NULL,
                role_name      TEXT NOT NULL,
                PRIMARY KEY (group_id, principal_type, principal_id, role_name)
            );

            CREATE INDEX idx_mgmt_members_agent
                ON management_group_members(agent_id);
            CREATE INDEX idx_mgmt_groups_parent
                ON management_groups(parent_id);
            -- ADR-0017 perf F3: (principal_type, principal_id) lookup on the
            -- per-agent-check hot path via resolve_perm_groups.
            CREATE INDEX idx_mgmt_roles_principal
                ON management_group_roles(principal_type, principal_id);

            -- Durable one-time backfill marker (ADR-0042). Marker-only; the sole
            -- writer (migrate_from_sqlite) was retired (#3623, ADR-0042 Update).
            CREATE TABLE mgmt_group_meta (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
        )"},
        // migrate_from_sqlite() retired (#3623, ADR-0042 Update) — mgmt_group_meta was its
        // sole idempotency marker. Appended at the next free slot, never renumbering v1
        // (PgMigrationRunner applies only version > current — renumbering an already-shipped
        // version re-applies it against a database that already ran it).
        {2, "DROP TABLE IF EXISTS mgmt_group_meta;"},
    };
    return kMigrations;
}

ManagementGroup read_group(PGresult* res, int row) {
    ManagementGroup g;
    g.id = text_col(res, row, 0);
    g.name = text_col(res, row, 1);
    g.description = text_col(res, row, 2);
    g.parent_id = text_col(res, row, 3);
    g.membership_type = text_col(res, row, 4);
    g.scope_expression = text_col(res, row, 5);
    g.created_by = text_col(res, row, 6);
    g.created_at = to_i64(PQgetvalue(res, row, 7));
    g.updated_at = to_i64(PQgetvalue(res, row, 8));
    return g;
}

constexpr const char* kGroupCols =
    "id, name, description, parent_id, membership_type, scope_expression, "
    "created_by, created_at, updated_at";


/// True when the failed statement broke the UNIQUE constraint on the group name (SQLSTATE 23505
/// naming `management_groups_name_key`, the name Postgres gives `name TEXT NOT NULL UNIQUE`).
/// That is the caller's conflict, not a store fault. A hit on any other constraint (the generated
/// id, say) is not matched: retrying mints a new id, so it stays a store fault.
bool is_group_name_conflict(const PGresult* r) {
    const char* state = PQresultErrorField(r, PG_DIAG_SQLSTATE);
    const char* constraint = PQresultErrorField(r, PG_DIAG_CONSTRAINT_NAME);
    return state != nullptr && constraint != nullptr && std::string_view(state) == "23505" &&
           std::string_view(constraint) == "management_groups_name_key";
}

// ── Membership-delete transactions (`delete_agent`, `remove_member`) ─────────

// Index into ManagementGroupStore::kMemberFaultReasons; `kNone` is not a reason.
enum class MemberFault : std::size_t {
    kLockTimeout,
    kDeadlock,
    kQueryCanceled,
    kOther,
    kNoConnection,
    kCommitUnconfirmed,
    kNone,
};

static_assert(ManagementGroupStore::kMemberFaultReasons[static_cast<std::size_t>(
                  MemberFault::kLockTimeout)] == "lock_timeout");
static_assert(ManagementGroupStore::kMemberFaultReasons[static_cast<std::size_t>(
                  MemberFault::kDeadlock)] == "deadlock");
static_assert(ManagementGroupStore::kMemberFaultReasons[static_cast<std::size_t>(
                  MemberFault::kQueryCanceled)] == "query_canceled");
static_assert(ManagementGroupStore::kMemberFaultReasons[static_cast<std::size_t>(
                  MemberFault::kOther)] == "other");
static_assert(ManagementGroupStore::kMemberFaultReasons[static_cast<std::size_t>(
                  MemberFault::kNoConnection)] == "no_connection");
static_assert(ManagementGroupStore::kMemberFaultReasons[static_cast<std::size_t>(
                  MemberFault::kCommitUnconfirmed)] == "commit_unconfirmed");
static_assert(static_cast<std::size_t>(MemberFault::kNone) ==
              ManagementGroupStore::kMemberFaultReasons.size());

std::string_view member_fault_label(MemberFault f) noexcept {
    const auto i = static_cast<std::size_t>(f);
    return i < ManagementGroupStore::kMemberFaultReasons.size()
               ? ManagementGroupStore::kMemberFaultReasons[i]
               : std::string_view{"other"};
}

// SQLSTATE -> reason. A null or unrecognised state (a lost connection has none) is `other`.
MemberFault classify_member_sqlstate(const char* state) noexcept {
    if (state == nullptr)
        return MemberFault::kOther;
    const std::string_view s{state};
    if (s == "55P03")
        return MemberFault::kLockTimeout;
    if (s == "40P01")
        return MemberFault::kDeadlock;
    if (s == "57014")
        return MemberFault::kQueryCanceled;
    return MemberFault::kOther;
}

// What one membership-delete transaction did, written from INSIDE the transaction callback so a
// fault is classified from the failing statement's own result while it is alive. `entered` is
// set first, `body_done` last (after every statement succeeded, just before the callback asks to
// commit), so a false return from `with_txn_for` is read as: not entered -> `no_connection`; a
// recorded fault -> that fault; body done -> the COMMIT was not acknowledged.
struct MemberWriteTrace {
    bool entered{false};
    bool body_done{false};
    MemberFault fault{MemberFault::kNone};
    std::string sqlstate; // validated to [0-9A-Z]{5} or "-"
    std::string error;    // PQerrorMessage of the failing statement (logged via log_key_token only)
};

// Record the first failing statement: classify from its SQLSTATE while the result is alive.
void note_member_failure(MemberWriteTrace& t, PGconn* c, const pg::PgResult& r) {
    if (t.fault != MemberFault::kNone)
        return;
    const char* st = r.get() ? PQresultErrorField(r.get(), PG_DIAG_SQLSTATE) : nullptr;
    t.fault = classify_member_sqlstate(st);
    bool valid = st != nullptr && std::string_view(st).size() == 5;
    if (valid)
        for (const char ch : std::string_view(st))
            if (!((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z')))
                valid = false;
    t.sqlstate = valid ? std::string(st) : std::string("-");
    t.error = PQerrorMessage(c);
}

// Quote a text[] literal for a bound parameter: {"a","b"} with `\` and `"` escaped. A NUL is
// already refused by pg::exec_params.
std::string text_array_literal(const std::vector<std::string>& v) {
    std::string out = "{";
    bool first = true;
    for (const auto& e : v) {
        if (!first)
            out += ',';
        first = false;
        out += '"';
        for (const char ch : e) {
            if (ch == '\\' || ch == '"')
                out += '\\';
            out += ch;
        }
        out += '"';
    }
    out += '}';
    return out;
}

// Run `body` in ONE transaction under the membership bounds. The first statement of the
// transaction sets the lock and statement timeouts and the idle-in-transaction bound
// transaction-locally (`set_config(..., true)`: reset at COMMIT or ROLLBACK, so nothing leaks to
// the pooled connection). The idle-in-transaction bound is what ends a zombie holder: a client
// that vanished between this transaction's round trips (a network partition, a frozen process)
// leaves its backend idle in transaction holding `FOR KEY SHARE` on every group the agent is in,
// which blocks the group delete's subtree `FOR UPDATE` until the backend dies. A lock WAIT is not
// idle time (the backend is executing a statement), so a waiter is unaffected. The server then
// terminates the connection ("terminating connection due to idle-in-transaction timeout"), which
// a live client sees as a failed statement with no SQLSTATE: usually reason `other` (a cut first
// met at the COMMIT reads as `commit_unconfirmed`), never a hang. Unlike
// the precedent (`rbac_admin_authority_owner.cpp`, `ca_store.cpp`), this statement does NOT raise
// a stricter operator-set value: a lower non-zero current setting is kept. Returns true only for an ACKNOWLEDGED
// COMMIT; on false `t.fault` says why. `inject` is the test-only commit fault (see
// `ManagementGroupStore::CommitFaultForTest`): the three it honours here are
// `kThrowAfterDelete` (a throw after the body), `kRollBackAfterDelete` (the callback asks for a
// rollback after the body) and `kReportUnconfirmedAfterCommit` (really commit, report false).
bool run_member_write(pg::PgPool& pool, std::int64_t lock_ms, std::int64_t statement_ms,
                      std::int64_t idle_ms, ManagementGroupStore::CommitFaultForTest inject,
                      MemberWriteTrace& t,
                      const std::function<bool(PGconn*, MemberWriteTrace&)>& body) {
    using Inject = ManagementGroupStore::CommitFaultForTest;
    bool committed = false;
    try {
        committed = pool.with_txn_for(kWriteTimeout, [&](PGconn* c) -> bool {
            t.entered = true;
            pg::PgResult cfg = pg::exec_params(
                c,
                "SELECT set_config('lock_timeout', $1, true), "
                "set_config('statement_timeout', $2, true), "
                "set_config('idle_in_transaction_session_timeout', "
                "(CASE WHEN cur.v > 0 AND cur.v < $3::bigint THEN cur.v ELSE $3::bigint END)"
                "::text || 'ms', true) "
                "FROM (SELECT setting::bigint AS v FROM pg_settings "
                "WHERE name = 'idle_in_transaction_session_timeout') cur",
                std::vector<std::string>{std::to_string(lock_ms) + "ms",
                                         std::to_string(statement_ms) + "ms",
                                         std::to_string(idle_ms)});
            if (cfg.status() != PGRES_TUPLES_OK || PQntuples(cfg.get()) != 1) {
                note_member_failure(t, c, cfg);
                return false;
            }
            if (!body(c, t))
                return false;
            if (inject == Inject::kThrowAfterDelete)
                throw std::runtime_error("test fault: thrown inside the membership transaction");
            t.body_done = true; // last: every statement succeeded, the callback asks to commit
            return inject != Inject::kRollBackAfterDelete;
        });
    } catch (...) {
        // The transaction object rolled back while unwinding. A throw before `body_done` is a
        // plain fault; one after it is the COMMIT itself, read below as unconfirmed.
        committed = false;
        if (t.fault == MemberFault::kNone && !t.body_done) {
            t.fault = MemberFault::kOther;
            t.sqlstate = "-";
            t.error = "an exception was thrown inside the membership transaction";
        }
    }
    if (committed && inject == Inject::kReportUnconfirmedAfterCommit)
        committed = false; // test-only: the rows ARE gone; report the acknowledgement as lost
    if (committed)
        return true;
    if (t.fault == MemberFault::kNone)
        t.fault = !t.entered      ? MemberFault::kNoConnection
                  : t.body_done   ? MemberFault::kCommitUnconfirmed
                                  : MemberFault::kOther;
    return false;
}

// Count and log one membership-write fault. Never throws: a metrics or logging fault must not
// change the answer the caller returns. `subject` is the caller's already-neutralised tokens.
void report_member_fault(yuzu::MetricsRegistry* metrics, std::string_view method,
                         const std::string& subject, const MemberWriteTrace& t,
                         pg::PgPool& pool) noexcept {
    try {
        if (metrics)
            metrics
                ->counter("yuzu_server_mgmt_group_member_write_fault_total",
                          {{"method", std::string(method)},
                           {"reason", std::string(member_fault_label(t.fault))}})
                .increment();
    } catch (...) {
    }
    try {
        // `pool.last_error()` copies a string: evaluated here, inside the guard, so an allocation
        // failure cannot escape this noexcept function.
        const std::string pool_error =
            t.fault == MemberFault::kNoConnection ? pool.last_error() : std::string();
        const std::string detail =
            t.fault == MemberFault::kNoConnection
                ? (pool_error.empty() ? std::string() : ": " + ::yuzu::log_key_token(pool_error))
                : (t.error.empty() ? std::string() : ": " + ::yuzu::log_key_token(t.error));
        spdlog::warn("ManagementGroupStore::{}: write fault for {}: reason={} sqlstate={}{}", method,
                     subject, member_fault_label(t.fault), t.sqlstate.empty() ? "-" : t.sqlstate,
                     detail);
    } catch (...) {
    }
}

} // namespace

// ── Construction / teardown ──────────────────────────────────────────────────

ManagementGroupStore::ManagementGroupStore(pg::PgPool& pool) : pool_(pool) {
    auto lease = pool_.acquire();
    if (!lease) {
        spdlog::error("ManagementGroupStore: no database connection at construction ({}) — "
                      "confinement substrate disabled (fail-closed: every confinement read DENIES)",
                      pool_.last_error());
        return;
    }
    if (!pg::PgMigrationRunner::run(lease.get(), kStoreName, migrations())) {
        spdlog::error("ManagementGroupStore: schema migration failed — confinement substrate "
                      "disabled (fail-closed)");
        return;
    }
    open_ = true;
    spdlog::info("ManagementGroupStore initialized (schema {})", kStoreName);
}

ManagementGroupStore::~ManagementGroupStore() = default;

std::string ManagementGroupStore::generate_id() const {
    static thread_local std::mt19937_64 rng{std::random_device{}()};
    static constexpr char chars[] = "0123456789abcdef";
    std::string id;
    id.reserve(12);
    std::uniform_int_distribution<int> dist(0, 15);
    for (int i = 0; i < 12; ++i)
        id += chars[dist(rng)];
    return id;
}

void ManagementGroupStore::set_rbac_enabled_probe(std::function<bool()> probe) {
    rbac_enabled_probe_ = std::move(probe);
}

// ── Group CRUD ───────────────────────────────────────────────────────────────

std::expected<void, std::string>
ManagementGroupStore::validate_new_group(const ManagementGroup& group) const {
    if (!open_)
        return std::unexpected("database not open");
    if (group.name.empty())
        return std::unexpected("group name cannot be empty");

    // Validate no circular parent reference + depth cap.
    if (!group.parent_id.empty()) {
        if (!group.id.empty() && group.parent_id == group.id)
            return std::unexpected("group cannot be its own parent");
        // A parent read that FAILED is not "the parent is absent": only an authoritative miss is
        // "parent group not found"; a degraded read takes the same answer as a degraded ancestor
        // read below (one store-fault message, so it is classified as a store fault).
        auto parent = get_group_checked(group.parent_id);
        if (parent && !parent->has_value())
            return std::unexpected("parent group not found");
        std::optional<std::vector<std::string>> ancestors;
        if (parent)
            ancestors = get_ancestor_ids(group.parent_id);
        if (!ancestors) // confinement/hierarchy read degraded — refuse rather than mis-validate
            return std::unexpected("failed to resolve ancestor chain (store degraded)");
        // `ancestors` excludes the parent itself, so the chain from the top group down to the new
        // child is `ancestors->size() + 2` groups long. A chain is at most 5 groups (the top group
        // and 4 below it): refused from `ancestors->size() >= 4`, the same limit re-parenting
        // enforces (`chain_size + 1 >= 5`, where `chain_size` also excludes the parent).
        if (ancestors->size() >= 4)
            return std::unexpected("maximum hierarchy depth (5) exceeded");
    }
    return {};
}

std::expected<std::string, std::string>
ManagementGroupStore::create_group(const ManagementGroup& group) {
    // The single copy of the pre-insert checks. A caller that already ran
    // `validate_new_group` is re-validated here: create_group is the authority.
    if (auto valid = validate_new_group(group); !valid)
        return std::unexpected(std::move(valid.error()));

    auto id = group.id.empty() ? generate_id() : group.id;
    auto now = now_secs();

    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected("pool acquire timed out");
    std::vector<std::optional<std::string>> params{
        sanitize_pg_text(id),
        sanitize_pg_text(group.name),
        sanitize_pg_text(group.description),
        group.parent_id.empty() ? std::nullopt
                                : std::optional<std::string>(sanitize_pg_text(group.parent_id)),
        sanitize_pg_text(group.membership_type),
        group.scope_expression.empty()
            ? std::nullopt
            : std::optional<std::string>(sanitize_pg_text(group.scope_expression)),
        sanitize_pg_text(group.created_by),
        std::to_string(now),
        std::to_string(now)};
    pg::PgResult r = pg::exec_params(
        lease.get(),
        "INSERT INTO management_group_store.management_groups "
        "(id, name, description, parent_id, membership_type, scope_expression, "
        "created_by, created_at, updated_at) "
        "VALUES ($1, $2, $3, $4, $5, $6, $7, $8::bigint, $9::bigint) RETURNING id",
        params);
    if (r.status() != PGRES_TUPLES_OK || PQntuples(r.get()) != 1) {
        if (is_group_name_conflict(r.get()))
            return std::unexpected("a group with that name already exists");
        return std::unexpected(std::string("failed to create group: ") +
                               PQerrorMessage(lease.get()));
    }
    return text_col(r.get(), 0, 0);
}

std::optional<ManagementGroup> ManagementGroupStore::get_group(const std::string& id) const {
    return get_group_checked(id).value_or(std::nullopt);
}

std::expected<std::optional<ManagementGroup>, std::string>
ManagementGroupStore::get_group_checked(const std::string& id) const {
    if (!open_) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonStoreClosed, sampler))
            spdlog::warn("ManagementGroupStore::get_group_checked: store not open — DEGRADED");
        return std::unexpected("database not open");
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, sampler))
            spdlog::warn(
                "ManagementGroupStore::get_group_checked: pool acquire timed out — DEGRADED");
        return std::unexpected("pool acquire timed out");
    }
    pg::PgResult r = pg::exec_params(
        lease.get(),
        (std::string("SELECT ") + kGroupCols +
         " FROM management_group_store.management_groups WHERE id = $1")
            .c_str(),
        std::vector<std::string>{id});
    if (r.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonQueryError, sampler))
            spdlog::warn("ManagementGroupStore::get_group_checked: query failed: {} — DEGRADED",
                         PQerrorMessage(lease.get()));
        return std::unexpected(std::string("query failed: ") + PQerrorMessage(lease.get()));
    }
    if (PQntuples(r.get()) == 0)
        return std::optional<ManagementGroup>{std::nullopt};
    return std::optional<ManagementGroup>{read_group(r.get(), 0)};
}

std::optional<ManagementGroup>
ManagementGroupStore::find_group_by_name(const std::string& name) const {
    if (!open_)
        return std::nullopt;
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::nullopt;
    pg::PgResult r = pg::exec_params(
        lease.get(),
        (std::string("SELECT ") + kGroupCols +
         " FROM management_group_store.management_groups WHERE name = $1 LIMIT 1")
            .c_str(),
        std::vector<std::string>{name});
    if (r.status() != PGRES_TUPLES_OK || PQntuples(r.get()) == 0)
        return std::nullopt;
    return read_group(r.get(), 0);
}

std::vector<ManagementGroup> ManagementGroupStore::list_groups() const {
    return list_groups_checked().value_or(std::vector<ManagementGroup>{});
}

std::optional<std::vector<ManagementGroup>> ManagementGroupStore::list_groups_checked() const {
    if (!open_) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonStoreClosed, sampler))
            spdlog::warn("ManagementGroupStore::list_groups_checked: store not open");
        return std::nullopt;
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, sampler))
            spdlog::warn("ManagementGroupStore::list_groups_checked: pool acquire timed out");
        return std::nullopt;
    }
    pg::PgResult r = pg::exec_params(
        lease.get(),
        (std::string("SELECT ") + kGroupCols +
         " FROM management_group_store.management_groups ORDER BY name")
            .c_str(),
        std::vector<std::string>{});
    if (r.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonQueryError, sampler))
            spdlog::warn("ManagementGroupStore::list_groups_checked: query failed: {}",
                         PQerrorMessage(lease.get()));
        return std::nullopt;
    }
    std::vector<ManagementGroup> result;
    for (int i = 0; i < PQntuples(r.get()); ++i)
        result.push_back(read_group(r.get(), i));
    return result;
}

std::vector<ManagementGroup>
ManagementGroupStore::get_children(const std::string& parent_id) const {
    std::vector<ManagementGroup> result;
    if (!open_)
        return result;
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return result;
    pg::PgResult r = pg::exec_params(
        lease.get(),
        (std::string("SELECT ") + kGroupCols +
         " FROM management_group_store.management_groups WHERE parent_id = $1 ORDER BY name")
            .c_str(),
        std::vector<std::string>{parent_id});
    if (r.status() != PGRES_TUPLES_OK)
        return result;
    for (int i = 0; i < PQntuples(r.get()); ++i)
        result.push_back(read_group(r.get(), i));
    return result;
}

std::expected<void, std::string>
ManagementGroupStore::update_group(const ManagementGroup& group, const ManagementGroup* expected) {
    if (!open_)
        return std::unexpected("database not open");
    if (!group.parent_id.empty() && group.parent_id == group.id)
        return std::unexpected("group cannot be its own parent");

    std::vector<std::optional<std::string>> params{
        sanitize_pg_text(group.name),
        sanitize_pg_text(group.description),
        group.parent_id.empty() ? std::nullopt
                                : std::optional<std::string>(sanitize_pg_text(group.parent_id)),
        sanitize_pg_text(group.membership_type),
        group.scope_expression.empty()
            ? std::nullopt
            : std::optional<std::string>(sanitize_pg_text(group.scope_expression)),
        std::to_string(now_secs()),
        sanitize_pg_text(group.id)};
    std::string update_sql =
        "UPDATE management_group_store.management_groups SET name = $1, description = $2, "
        "parent_id = $3, membership_type = $4, scope_expression = $5, updated_at = $6::bigint "
        "WHERE id = $7";
    if (expected != nullptr) {
        // Compare-and-set on the values the caller read (no version column exists; adding one is a
        // schema migration in a contested file). The stored parent and scope are NULL when empty,
        // so those two comparisons are NULL-safe. An unchanged row, or one that changed and
        // changed back, passes: the comparison is on content, which is what a stale read loses.
        update_sql += " AND name = $8 AND description = $9 AND parent_id IS NOT DISTINCT FROM "
                      "$10::text AND membership_type = $11 AND scope_expression IS NOT DISTINCT "
                      "FROM $12::text";
        params.emplace_back(sanitize_pg_text(expected->name));
        params.emplace_back(sanitize_pg_text(expected->description));
        params.emplace_back(
            expected->parent_id.empty()
                ? std::nullopt
                : std::optional<std::string>(sanitize_pg_text(expected->parent_id)));
        params.emplace_back(sanitize_pg_text(expected->membership_type));
        params.emplace_back(expected->scope_expression.empty()
                                ? std::nullopt
                                : std::optional<std::string>(
                                      sanitize_pg_text(expected->scope_expression)));
    }
    const char* const update_sql_cstr = update_sql.c_str();
    // The UPDATE and its answers, on the connection `c` (a lease or a transaction): the existing
    // error texts, unchanged.
    const auto run_update = [&](PGconn* c) -> std::expected<void, std::string> {
        pg::PgResult r = pg::exec_params(c, update_sql_cstr, params);
        if (r.status() != PGRES_COMMAND_OK) {
            if (is_group_name_conflict(r.get()))
                return std::unexpected("a group with that name already exists");
            return std::unexpected(std::string("update failed: ") + PQerrorMessage(c));
        }
        if (std::string_view(PQcmdTuples(r.get())) == "0") {
            if (expected != nullptr) {
                // Zero rows is a missing group or a changed one; tell them apart on the same
                // connection (inside the re-parent transaction the row is locked, so the answer
                // is the one the UPDATE saw).
                pg::PgResult exists = pg::exec_params(
                    c, "SELECT 1 FROM management_group_store.management_groups WHERE id = $1",
                    std::vector<std::string>{sanitize_pg_text(group.id)});
                if (exists.status() != PGRES_TUPLES_OK)
                    return std::unexpected(std::string("update failed: ") + PQerrorMessage(c));
                if (PQntuples(exists.get()) > 0)
                    return std::unexpected(
                        "group changed since it was read; read it again and retry");
            }
            return std::unexpected("group not found");
        }
        return {};
    };

    if (group.parent_id.empty()) {
        // No new parent: nothing to check for a cycle, one statement.
        auto lease = pool_.try_acquire_for(kWriteTimeout);
        if (!lease)
            return std::unexpected("pool acquire timed out");
        return run_update(lease.get());
    }

    // A new parent: the cycle and depth checks and the UPDATE run in ONE transaction that holds
    // row locks on the group and on the new parent's ancestor chain (the parent included). Another
    // re-parent changes a parent pointer only while holding that row's lock, so the chain read
    // after the locks are taken is the chain the UPDATE lands on: two concurrent re-parents that
    // would form a cycle together queue on the shared rows, and the second one then sees the
    // first one's pointer and is refused.
    //
    // The lock is FOR NO KEY UPDATE, not FOR UPDATE: it conflicts with another re-parent's
    // UPDATE (also a NO KEY UPDATE while no unique-key column changes) and with the delete's FOR
    // UPDATE, but NOT with the FOR KEY SHARE a foreign-key check takes, so an `add_member` on the
    // root group (every agent registration), a group created under an ancestor or a grant
    // inserted on one is not stalled for the length of a re-parent. The ancestor chain reaches the
    // root group when the tree is under it. One exception: `name` is UNIQUE, so a re-parent whose
    // UPDATE also changes the name takes FOR UPDATE on the MOVED group's own row at the UPDATE,
    // which briefly blocks an `add_member`, a grant or a child create on THAT group (not on the
    // ancestors or the new parent) until the transaction ends, bounded by the lock timeout.
    //
    // Lock order: ids ascending within one statement (`ORDER BY id FOR NO KEY UPDATE`), the same
    // order the subtree lock of `delete_group_recording_grants` takes in its first pass, so the
    // two cannot wait on each other in a cycle. Like that function, the statement repeats (a
    // fresh snapshot each time) until two consecutive passes lock the same set, at most
    // kMaxSubtreeLockPasses; a group first seen on a later pass is locked after the rows already
    // held, which is not id order, so a deadlock with a delete or another re-parent remains
    // possible when a pass after the first is needed (the database aborts one side, which
    // answers the store fault below). The answers of every refusal are the ones this function
    // always gave.
    const std::string anc_cte =
        "WITH RECURSIVE anc(id, parent_id, depth) AS ("
        "  SELECT id, parent_id, 0 FROM management_group_store.management_groups WHERE id = $1"
        "  UNION ALL"
        "  SELECT g.id, g.parent_id, a.depth + 1"
        "    FROM management_group_store.management_groups g"
        "    JOIN anc a ON g.id = a.parent_id"
        "   WHERE a.depth < " +
        std::to_string(kMaxHierarchyDepth) + ") ";
    const std::string lock_sql =
        anc_cte + "SELECT id FROM management_group_store.management_groups "
                  "WHERE id IN (SELECT id FROM anc) OR id = $2 ORDER BY id FOR NO KEY UPDATE";
    const std::string chain_sql =
        anc_cte + "SELECT DISTINCT id FROM anc WHERE id <> $1"; // as get_ancestor_ids
    const std::string parent = sanitize_pg_text(group.parent_id);
    const std::string self = sanitize_pg_text(group.id);
    const CommitFaultForTest fault = commit_fault_.load();

    // Why the callback returned false; each is mapped to its answer below as a literal, so the
    // closed-world scan of the store's std::unexpected messages (mgmt_group_error) sees them.
    enum class Refusal {
        kNone,
        kLock,      // a lock statement failed or the set did not settle (store fault)
        kChain,     // the ancestor read failed (store fault)
        kNoParent,  // the new parent does not exist
        kCycle,
        kDepth,
        kUpdate,    // the UPDATE itself refused: `update_answer` holds its answer
    };
    bool entered = false;
    bool reached_commit = false; // the callback got through the UPDATE and asked to commit
    Refusal refusal = Refusal::kNone;
    std::string update_answer; // run_update's answer when refusal == kUpdate
    std::string failure;       // the failing step, logged here
    bool committed = false;
    try {
        committed = pool_.with_txn_for(kWriteTimeout, [&](PGconn* c) -> bool {
            entered = true;
            std::vector<std::string> locked;
            std::vector<std::string> previous;
            bool settled = false;
            for (int pass = 0; pass < kMaxSubtreeLockPasses && !settled; ++pass) {
                pg::PgResult lock = pg::exec_params(c, lock_sql.c_str(),
                                                    std::vector<std::string>{parent, self});
                if (lock.status() != PGRES_TUPLES_OK) {
                    failure = std::string("lock: ") + PQerrorMessage(c);
                    refusal = Refusal::kLock;
                    return false;
                }
                locked.clear();
                for (int i = 0; i < PQntuples(lock.get()); ++i)
                    locked.push_back(text_col(lock.get(), i, 0));
                settled = (locked == previous) && fault != CommitFaultForTest::kNeverSettle;
                previous = locked;
            }
            if (!settled) {
                failure = "lock: the set of groups to lock did not settle";
                refusal = Refusal::kLock;
                return false;
            }
            if (std::find(locked.begin(), locked.end(), parent) == locked.end()) {
                refusal = Refusal::kNoParent;
                return false;
            }
            pg::PgResult chain =
                pg::exec_params(c, chain_sql.c_str(), std::vector<std::string>{parent});
            if (chain.status() != PGRES_TUPLES_OK) {
                failure = std::string("ancestors: ") + PQerrorMessage(c);
                refusal = Refusal::kChain;
                return false;
            }
            std::size_t chain_size = 0;
            for (int i = 0; i < PQntuples(chain.get()); ++i) {
                ++chain_size;
                if (text_col(chain.get(), i, 0) == self) {
                    refusal = Refusal::kCycle;
                    return false;
                }
            }
            // +1 because `group` itself becomes a new level below the parent.
            if (chain_size + 1 >= 5) {
                refusal = Refusal::kDepth;
                return false;
            }
            auto updated = run_update(c);
            if (!updated) {
                update_answer = updated.error();
                if (update_answer.starts_with("update failed: "))
                    failure = "update: " + update_answer;
                refusal = Refusal::kUpdate;
                return false;
            }
            if (fault == CommitFaultForTest::kThrowAfterDelete)
                throw std::runtime_error("test fault: thrown inside the update transaction");
            reached_commit = true;
            return true;
        });
    } catch (const std::exception& e) {
        committed = false;
        refusal = Refusal::kLock; // a fault: nothing was committed (the transaction rolled back)
        failure = std::string("an exception was thrown inside the update transaction: ") + e.what();
    } catch (...) {
        committed = false;
        refusal = Refusal::kLock;
        failure = "a non-standard exception was thrown inside the update transaction";
    }
    if (committed)
        return {};
    if (reached_commit || !failure.empty()) {
        // Building the line allocates; a failure to log must not change the answer below.
        try {
            spdlog::warn("ManagementGroupStore::update_group: group {} {}{}",
                         ::yuzu::log_id_token(group.id),
                         reached_commit ? "update not confirmed (the COMMIT was not acknowledged; "
                                          "the update may have landed)"
                                        : "not updated, rolled back",
                         failure.empty() ? "" : ": " + ::yuzu::log_key_token(failure));
        } catch (...) {
        }
    }
    if (!entered)
        return std::unexpected("pool acquire timed out");
    switch (refusal) {
    case Refusal::kNoParent:
        return std::unexpected("parent group not found");
    case Refusal::kCycle:
        return std::unexpected("re-parenting would create a cycle");
    case Refusal::kDepth:
        return std::unexpected("maximum hierarchy depth (5) exceeded");
    case Refusal::kChain:
        return std::unexpected("failed to resolve ancestor chain (store degraded)");
    case Refusal::kUpdate:
        return std::unexpected(update_answer);
    case Refusal::kLock:
    case Refusal::kNone:
        break;
    }
    // A lock failure, or the callback returned true and the COMMIT was not acknowledged (the
    // update may or may not have landed; not resolved here): the store fault, as before.
    return std::unexpected("update failed: the update transaction did not complete");
}

std::expected<void, std::string> ManagementGroupStore::delete_group(const std::string& id) {
    if (!open_)
        return std::unexpected("database not open");
    if (id == kRootGroupId)
        return std::unexpected("cannot delete root group");
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected("pool acquire timed out");
    pg::PgResult r =
        pg::exec_params(lease.get(),
                        "DELETE FROM management_group_store.management_groups WHERE id = $1",
                        std::vector<std::string>{id});
    if (r.status() != PGRES_COMMAND_OK)
        return std::unexpected(std::string("delete failed: ") + PQerrorMessage(lease.get()));
    if (std::string_view(PQcmdTuples(r.get())) == "0")
        return std::unexpected("group not found");
    return {};
}

ManagementGroupStore::DeleteOutcome
ManagementGroupStore::resolve_unconfirmed_delete(const std::string& id,
                                                 const std::string& xact_id) {
    const DeleteOutcome outcome = resolve_unconfirmed_delete_uncounted(id, xact_id);
    // Every unacknowledged delete COMMIT is counted by how it was settled, so an operator can
    // alert on `unknown` (the one that needs a human) without reading the log.
    if (metrics_) {
        const char* label = outcome == DeleteOutcome::kCommitted    ? "committed"
                            : outcome == DeleteOutcome::kRolledBack ? "rolled_back"
                                                                    : "unknown";
        metrics_->counter("yuzu_server_mgmt_group_delete_unconfirmed_total", {{"outcome", label}})
            .increment();
    }
    return outcome;
}

ManagementGroupStore::DeleteOutcome
ManagementGroupStore::resolve_unconfirmed_delete_uncounted(const std::string& id,
                                                           const std::string& xact_id) {
    // Ask the database how OUR transaction ended, on a fresh lease: a read of the group alone
    // cannot say (an aborted transaction and one that has not landed yet look alike, pg_pool.hpp,
    // with_txn_on, CHAOS-1b, and a group that is gone may have been deleted by a DIFFERENT
    // transaction). So the group read only ever CONFIRMS a status of "committed":
    //   aborted                    -> kRolledBack (definitive);
    //   committed and group gone   -> kCommitted;
    //   committed and group there  -> kUnknown (a group of the same id exists again);
    //   committed and read failed  -> kUnknown;
    //   anything else (no id, no connection, the call failed, NULL for an id too old, in progress)
    //                              -> kUnknown, whatever a read would say.
    // Not covered: a transaction id reused after a failover that lost WAL could answer "committed"
    // for a different transaction; only the group-present check guards that.
    const XactStatusFaultForTest fault = xact_status_fault_.load();
    const std::string xid = fault == XactStatusFaultForTest::kEmptyXid ? std::string{} : xact_id;
    std::string status; // empty when the lookup gave no usable answer
    if (xid.empty()) {
        spdlog::warn("ManagementGroupStore: no transaction id for group {}; the unconfirmed delete "
                     "stays unknown",
                     ::yuzu::log_id_token(id));
    } else if (fault != XactStatusFaultForTest::kSkip) {
        // One retry when the lookup could not be made or the call failed (no connection, a
        // refused call): the fault that cost the COMMIT its acknowledgement is often transient.
        // A NULL answer or a status text is an answer and is never retried.
        constexpr int kXactStatusAttempts = 2;
        for (int attempt = 1; attempt <= kXactStatusAttempts && status.empty(); ++attempt) {
            // kBreak / kBreakOnce: an argument the database refuses, so the failed-call branch
            // really runs (every attempt, or the first only).
            const bool break_call = fault == XactStatusFaultForTest::kBreak ||
                                    (fault == XactStatusFaultForTest::kBreakOnce && attempt == 1);
            bool retry = false;
            if (auto lease = pool_.try_acquire_for(kReadTimeout)) {
                pg::PgResult res = pg::exec_params(
                    lease.get(), "SELECT pg_xact_status($1::xid8)",
                    std::vector<std::string>{break_call ? "not-an-xid" : xid});
                if (res.status() == PGRES_TUPLES_OK && PQntuples(res.get()) == 1 &&
                    !PQgetisnull(res.get(), 0, 0)) {
                    status = text_col(res.get(), 0, 0);
                } else {
                    retry = res.status() != PGRES_TUPLES_OK;
                    spdlog::warn("ManagementGroupStore: the transaction status lookup for group {} "
                                 "failed or answered NULL; the unconfirmed delete stays unknown",
                                 ::yuzu::log_id_token(id));
                }
            } else {
                retry = true;
                spdlog::warn("ManagementGroupStore: no connection for the transaction status "
                             "lookup for group {}; the unconfirmed delete stays unknown",
                             ::yuzu::log_id_token(id));
            }
            if (!retry)
                break;
        }
    }
    if (status == "aborted")
        return DeleteOutcome::kRolledBack;
    if (status != "committed")
        return DeleteOutcome::kUnknown;
    const auto read = get_group_checked(id);
    if (read && !read->has_value())
        return DeleteOutcome::kCommitted;
    if (read)
        spdlog::warn("ManagementGroupStore: the transaction for group {} reported committed but "
                     "the group exists; the unconfirmed delete stays unknown",
                     ::yuzu::log_id_token(id));
    else
        spdlog::warn("ManagementGroupStore: the transaction for group {} reported committed but "
                     "the group could not be read; the unconfirmed delete stays unknown",
                     ::yuzu::log_id_token(id));
    return DeleteOutcome::kUnknown;
}

std::expected<ManagementGroupStore::DeletedGroupGrants, std::string>
ManagementGroupStore::delete_group_recording_grants(const std::string& id, std::size_t limit) {
    if (!open_)
        return std::unexpected("database not open");
    if (id == kRootGroupId)
        return std::unexpected("cannot delete root group");
    if (limit == 0)
        limit = 1;

    // The deleted group and every group below it: the cascade removes the grants of all of them.
    // The `depth` bound terminates the walk on a corrupt parent cycle, as in get_descendant_ids.
    const std::string subtree =
        "WITH RECURSIVE sub(id, depth) AS ("
        "  SELECT id, 0 FROM management_group_store.management_groups WHERE id = $1"
        "  UNION ALL"
        "  SELECT g.id, s.depth + 1"
        "    FROM management_group_store.management_groups g"
        "    JOIN sub s ON g.parent_id = s.id"
        "   WHERE s.depth < " +
        std::to_string(kMaxHierarchyDepth) + ") ";
    const std::string lock_sql = subtree +
                                 "SELECT id FROM management_group_store.management_groups "
                                 "WHERE id IN (SELECT id FROM sub) ORDER BY id FOR UPDATE";
    const std::string read_sql =
        subtree + "SELECT group_id, principal_type, principal_id, role_name, count(*) OVER () "
                  "FROM management_group_store.management_group_roles "
                  "WHERE group_id IN (SELECT id FROM sub) "
                  "ORDER BY group_id, principal_type, principal_id, role_name LIMIT $2::bigint";

    const CommitFaultForTest fault = commit_fault_.load();
    DeletedGroupGrants out;
    bool entered = false;     // the transaction began and the callback ran
    bool callback_ok = false; // the callback got through the delete and asked to commit
    bool not_found = false;
    std::string xact_id;  // the transaction id, to confirm the outcome of an unacknowledged COMMIT
    std::string failure; // the first failing step (logged here, never returned)
    bool committed = false;
    try {
        committed = pool_.with_txn_for(kWriteTimeout, [&](PGconn* c) -> bool {
            entered = true;
            // The transaction id first: without it an unacknowledged COMMIT could not be
            // confirmed, so a delete that cannot take it does not start.
            pg::PgResult xid = pg::exec_params(c, "SELECT pg_current_xact_id()::text",
                                               std::vector<std::string>{});
            if (xid.status() != PGRES_TUPLES_OK || PQntuples(xid.get()) != 1) {
                failure = std::string("xid: ") + PQerrorMessage(c);
                return false;
            }
            xact_id = text_col(xid.get(), 0, 0);
            // Lock the subtree until two consecutive passes lock the same set. Each pass is its
            // own statement and so has its own snapshot: a group that committed under the
            // subtree while the previous pass waited for a lock is first seen (and locked) by
            // the next. A locked group row makes every later grant insert, child insert and
            // re-parent under it wait (the foreign key check needs FOR KEY SHARE on it).
            std::vector<std::string> locked;
            std::vector<std::string> previous;
            bool settled = false;
            for (int pass = 0; pass < kMaxSubtreeLockPasses && !settled; ++pass) {
                pg::PgResult lock =
                    pg::exec_params(c, lock_sql.c_str(), std::vector<std::string>{id});
                if (lock.status() != PGRES_TUPLES_OK) {
                    failure = std::string("lock: ") + PQerrorMessage(c);
                    return false;
                }
                if (PQntuples(lock.get()) == 0) {
                    not_found = true;
                    return false; // rolls back; nothing was written
                }
                locked.clear();
                for (int i = 0; i < PQntuples(lock.get()); ++i)
                    locked.push_back(text_col(lock.get(), i, 0));
                settled = (locked == previous) && fault != CommitFaultForTest::kNeverSettle;
                previous = locked;
            }
            if (!settled) {
                failure = "lock: the set of groups below the group did not settle";
                return false;
            }
            pg::PgResult read = pg::exec_params(
                c, read_sql.c_str(), std::vector<std::string>{id, std::to_string(limit)});
            if (read.status() != PGRES_TUPLES_OK) {
                failure = std::string("read: ") + PQerrorMessage(c);
                return false;
            }
            out.grants.clear();
            out.total = 0;
            for (int i = 0; i < PQntuples(read.get()); ++i) {
                GroupRoleAssignment a;
                a.group_id = text_col(read.get(), i, 0);
                a.principal_type = text_col(read.get(), i, 1);
                a.principal_id = text_col(read.get(), i, 2);
                a.role_name = text_col(read.get(), i, 3);
                out.grants.push_back(std::move(a));
                if (i == 0) {
                    try {
                        out.total =
                            static_cast<std::size_t>(std::stoull(text_col(read.get(), 0, 4)));
                    } catch (...) {
                        failure = "read: the grant count is unreadable";
                        return false;
                    }
                }
            }
            pg::PgResult del = pg::exec_params(
                c, "DELETE FROM management_group_store.management_groups WHERE id = $1",
                std::vector<std::string>{id});
            if (del.status() != PGRES_COMMAND_OK) {
                failure = std::string("delete: ") + PQerrorMessage(c);
                return false;
            }
            if (std::string_view(PQcmdTuples(del.get())) == "0") {
                not_found = true;
                return false;
            }
            if (fault == CommitFaultForTest::kThrowAfterDelete)
                throw std::runtime_error("test fault: thrown inside the delete transaction");
            callback_ok = true;
            // Test-only: end the transaction without committing, as a commit that failed.
            return fault != CommitFaultForTest::kRollBackAfterDelete;
        });
    } catch (const std::exception& e) {
        // The transaction object rolled back while unwinding (RAII). `callback_ok` is left as it
        // is: an exception after the callback asked to commit (the commit itself) is an
        // unconfirmed COMMIT, resolved below; one inside the callback is a plain fault.
        committed = false;
        failure = std::string("an exception was thrown inside the delete transaction: ") + e.what();
    } catch (...) {
        committed = false;
        failure = "a non-standard exception was thrown inside the delete transaction";
    }
    if (committed && fault == CommitFaultForTest::kReportUnconfirmedAfterCommit)
        committed = false; // test-only: the group IS gone; report the acknowledgement as lost
    if (committed) {
        out.outcome = DeleteOutcome::kCommitted; // explicit: the default is kUnknown
        return out;
    }
    if (not_found)
        return std::unexpected("group not found");
    if (callback_ok) {
        // The transaction reached COMMIT and no acknowledgement came back. Ask the database how
        // it ended. The one line about the transaction itself (a caller may also log the grants
        // it could not record).
        try {
            std::function<void()> hook; // test-only: runs first, so a test can break the lookups
            {
                std::lock_guard lk{commit_fault_mu_};
                hook = commit_fault_hook_;
            }
            if (hook)
                hook();
            out.outcome = resolve_unconfirmed_delete(id, xact_id);
        } catch (...) {
            // Never escapes: the caller must always get an outcome to write a row for. The
            // resolver counts only what it returns, so a throw is counted here, as unknown.
            out.outcome = DeleteOutcome::kUnknown;
            try {
                if (metrics_)
                    metrics_
                        ->counter("yuzu_server_mgmt_group_delete_unconfirmed_total",
                                  {{"outcome", "unknown"}})
                        .increment();
            } catch (...) { // a metrics fault must not lose the outcome
            }
        }
        const char* resolved = out.outcome == DeleteOutcome::kCommitted    ? "committed"
                               : out.outcome == DeleteOutcome::kRolledBack ? "rolled back"
                                                                           : "unknown";
        // Building the line allocates; the outcome resolved above must survive a logging fault.
        try {
            spdlog::error("ManagementGroupStore::delete_group_recording_grants: the transaction "
                          "for group {} did not confirm its COMMIT; resolved as {}{}",
                          ::yuzu::log_id_token(id), resolved,
                          failure.empty() ? "" : " (" + ::yuzu::log_key_token(failure) + ")");
        } catch (...) {
        }
        return out;
    }
    // Same reason: a logging fault must not change the answer.
    try {
        if (!entered)
            spdlog::warn("ManagementGroupStore::delete_group_recording_grants: the transaction "
                         "did not start (no connection or BEGIN failed); group {} not deleted",
                         ::yuzu::log_id_token(id));
        else
            spdlog::error("ManagementGroupStore::delete_group_recording_grants: group {} not "
                          "deleted, rolled back: {}",
                          ::yuzu::log_id_token(id), ::yuzu::log_key_token(failure));
    } catch (...) {
    }
    return std::unexpected("delete failed: the delete transaction did not complete");
}

// ── Membership ───────────────────────────────────────────────────────────────

std::expected<void, std::string> ManagementGroupStore::add_member(const std::string& group_id,
                                                                  const std::string& agent_id) {
    if (!open_)
        return std::unexpected("database not open");
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected("pool acquire timed out");
    pg::PgResult r = pg::exec_params(
        lease.get(),
        "INSERT INTO management_group_store.management_group_members "
        "(group_id, agent_id, source, added_at) VALUES ($1, $2, 'static', $3::bigint) "
        "ON CONFLICT (group_id, agent_id) DO NOTHING",
        std::vector<std::string>{group_id, agent_id, std::to_string(now_secs())});
    if (r.status() != PGRES_COMMAND_OK)
        return std::unexpected(std::string("add_member failed: ") + PQerrorMessage(lease.get()));
    return {};
}

std::expected<bool, std::string> ManagementGroupStore::remove_member(const std::string& group_id,
                                                                     const std::string& agent_id) {
    if (!open_)
        return std::unexpected("database not open");
    // One short transaction so the bounds apply (SET LOCAL is a no-op in autocommit); the answer
    // is read from the statement inside it and published only after an acknowledged COMMIT.
    MemberWriteTrace trace;
    bool removed = false;
    const bool committed = run_member_write(
        pool_, member_lock_timeout_ms_.load(), member_statement_timeout_ms_.load(),
        member_idle_timeout_ms_.load(), commit_fault_.load(), trace, [&](PGconn* c, MemberWriteTrace& t) -> bool {
            pg::PgResult r = pg::exec_params(
                c,
                "DELETE FROM management_group_store.management_group_members "
                "WHERE group_id = $1 AND agent_id = $2 AND source = 'static'",
                std::vector<std::string>{group_id, agent_id});
            if (r.status() != PGRES_COMMAND_OK) {
                note_member_failure(t, c, r);
                return false;
            }
            // true only when a static member row was deleted: an absent member, an absent group
            // and a dynamic member (never removed by this call) all match nothing and answer
            // false.
            removed = std::string_view(PQcmdTuples(r.get())) != "0";
            return true;
        });
    if (!committed) {
        std::string subject;
        try {
            subject = "group " + ::yuzu::log_id_token(group_id) + " agent " +
                      ::yuzu::log_id_token(agent_id);
        } catch (...) {
        }
        report_member_fault(metrics_, "remove_member", subject, trace, pool_);
        return std::unexpected(std::string("remove_member failed: ") +
                               std::string(member_fault_label(trace.fault)));
    }
    return removed;
}

bool ManagementGroupStore::delete_agent(std::string_view agent_id,
                                        std::vector<std::string>* removed_group_ids,
                                        std::size_t* removed_count) {
    if (removed_group_ids)
        removed_group_ids->clear();
    if (removed_count)
        *removed_count = 0;
    if (!open_ || agent_id.empty())
        return false;
    // A string_view may carry an embedded NUL; pg::exec_params refuses it (SQLSTATE 22021), which
    // is a fault below rather than a truncation onto another agent's id.
    const std::string agent(agent_id);
    MemberWriteTrace trace;
    std::vector<std::string> removed; // what the DELETE returned: PROVISIONAL until COMMIT acks
    const bool committed = run_member_write(
        pool_, member_lock_timeout_ms_.load(), member_statement_timeout_ms_.load(),
        member_idle_timeout_ms_.load(), commit_fault_.load(), trace, [&](PGconn* c, MemberWriteTrace& t) -> bool {
            // Step 1: FOR KEY SHARE on the group rows the agent belongs to, ascending by id, in
            // ONE statement (see the lock-order paragraph of the header: this orders the locks
            // within the statement only).
            pg::PgResult lk = pg::exec_params(
                c,
                "SELECT g.id FROM management_group_store.management_groups g "
                "WHERE g.id IN (SELECT m.group_id FROM "
                "management_group_store.management_group_members m WHERE m.agent_id = $1) "
                "ORDER BY g.id FOR KEY SHARE OF g",
                std::vector<std::string>{agent});
            if (lk.status() != PGRES_TUPLES_OK) {
                note_member_failure(t, c, lk);
                return false;
            }
            std::vector<std::string> locked;
            locked.reserve(static_cast<std::size_t>(PQntuples(lk.get())));
            for (int i = 0; i < PQntuples(lk.get()); ++i)
                locked.push_back(text_col(lk.get(), i, 0));
            if (locked.empty())
                return true; // the agent is in no group: nothing to delete (idempotent)
            {
                std::function<void()> hook; // test-only: hold the transaction idle here
                {
                    std::lock_guard hook_lk{commit_fault_mu_};
                    hook = member_mid_txn_hook_;
                }
                if (hook)
                    hook();
            }
            // Step 2: delete only the agent's member rows in the groups just locked.
            pg::PgResult del = pg::exec_params(
                c,
                "DELETE FROM management_group_store.management_group_members "
                "WHERE agent_id = $1 AND group_id = ANY($2::text[]) RETURNING group_id",
                std::vector<std::string>{agent, text_array_literal(locked)});
            if (del.status() != PGRES_TUPLES_OK) {
                note_member_failure(t, c, del);
                return false;
            }
            removed.clear();
            removed.reserve(static_cast<std::size_t>(PQntuples(del.get())));
            for (int i = 0; i < PQntuples(del.get()); ++i)
                removed.push_back(text_col(del.get(), i, 0));
            return true;
        });
    if (!committed) {
        std::string subject;
        try {
            subject = "agent " + ::yuzu::log_id_token(agent);
        } catch (...) {
        }
        report_member_fault(metrics_, "delete_agent", subject, trace, pool_);
        if (trace.fault == MemberFault::kCommitUnconfirmed) {
            // The DELETE ran and the COMMIT was not acknowledged: the rows may be gone. Log what
            // the DELETE returned, labelled PROVISIONAL, so an operator can check those groups.
            try {
                constexpr std::size_t kShown = 50;
                std::string ids;
                for (std::size_t i = 0; i < removed.size() && i < kShown; ++i) {
                    if (i)
                        ids += ',';
                    ids += ::yuzu::log_id_token(removed[i]);
                }
                spdlog::error("ManagementGroupStore::delete_agent: agent {} COMMIT not confirmed; "
                              "PROVISIONAL group ids the DELETE returned (first {} of {}): {}",
                              ::yuzu::log_id_token(agent), std::min(removed.size(), kShown),
                              removed.size(), ids);
            } catch (...) {
            }
        }
        return false;
    }
    // Confirmed commit: publish the count first (no allocation), then move the ids in.
    const std::size_t rows = removed.size();
    if (removed_count)
        *removed_count = rows;
    if (removed_group_ids)
        *removed_group_ids = std::move(removed);
    try {
        spdlog::info("ManagementGroupStore::delete_agent: agent {} removed from {} group(s)",
                     ::yuzu::log_id_token(agent), rows);
    } catch (...) {
    }
    return true;
}

std::vector<ManagementGroupMember>
ManagementGroupStore::get_members(const std::string& group_id) const {
    return get_members_checked(group_id).value_or(std::vector<ManagementGroupMember>{});
}

std::optional<std::vector<ManagementGroupMember>>
ManagementGroupStore::get_members_checked(const std::string& group_id) const {
    if (!open_) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonStoreClosed, sampler))
            spdlog::warn("ManagementGroupStore::get_members_checked: store not open — DENY");
        return std::nullopt;
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, sampler))
            spdlog::warn("ManagementGroupStore::get_members_checked: pool acquire timed out — DENY");
        return std::nullopt;
    }
    pg::PgResult r = pg::exec_params(
        lease.get(),
        "SELECT group_id, agent_id, source, added_at "
        "FROM management_group_store.management_group_members WHERE group_id = $1 ORDER BY agent_id",
        std::vector<std::string>{group_id});
    if (r.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonQueryError, sampler))
            spdlog::warn("ManagementGroupStore::get_members_checked: query failed: {} — DENY",
                         PQerrorMessage(lease.get()));
        return std::nullopt;
    }
    std::vector<ManagementGroupMember> result;
    for (int i = 0; i < PQntuples(r.get()); ++i) {
        ManagementGroupMember m;
        m.group_id = text_col(r.get(), i, 0);
        m.agent_id = text_col(r.get(), i, 1);
        m.source = text_col(r.get(), i, 2);
        m.added_at = to_i64(PQgetvalue(r.get(), i, 3));
        result.push_back(std::move(m));
    }
    return result;
}

std::optional<std::vector<std::string>>
ManagementGroupStore::get_agent_groups(const std::string& agent_id) const {
    if (!open_) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonStoreClosed, sampler))
            spdlog::warn("ManagementGroupStore::get_agent_groups: store not open — DENY");
        return std::nullopt;
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, sampler))
            spdlog::warn("ManagementGroupStore::get_agent_groups: pool acquire timed out — DENY");
        return std::nullopt;
    }
    pg::PgResult r = pg::exec_params(
        lease.get(),
        "SELECT group_id FROM management_group_store.management_group_members WHERE agent_id = $1",
        std::vector<std::string>{agent_id});
    if (r.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonQueryError, sampler))
            spdlog::warn("ManagementGroupStore::get_agent_groups: query failed: {} — DENY",
                         PQerrorMessage(lease.get()));
        return std::nullopt;
    }
    std::vector<std::string> result;
    for (int i = 0; i < PQntuples(r.get()); ++i)
        result.push_back(text_col(r.get(), i, 0));
    return result;
}

void ManagementGroupStore::refresh_dynamic_membership(
    const std::string& group_id, const std::vector<std::string>& matching_agent_ids) {
    if (!open_)
        return;
    // Atomic replace: delete old dynamic members then insert the new set in one
    // transaction so a concurrent reader never sees a half-applied membership.
    const auto now = now_secs();
    pool_.with_txn_for(kWriteTimeout, [&](PGconn* c) -> bool {
        pg::PgResult del = pg::exec_params(
            c,
            "DELETE FROM management_group_store.management_group_members "
            "WHERE group_id = $1 AND source = 'dynamic'",
            std::vector<std::string>{group_id});
        if (del.status() != PGRES_COMMAND_OK) {
            spdlog::warn("ManagementGroupStore::refresh_dynamic_membership: delete failed: {}",
                         PQerrorMessage(c));
            return false;
        }
        for (const auto& aid : matching_agent_ids) {
            pg::PgResult ins = pg::exec_params(
                c,
                "INSERT INTO management_group_store.management_group_members "
                "(group_id, agent_id, source, added_at) VALUES ($1, $2, 'dynamic', $3::bigint) "
                "ON CONFLICT (group_id, agent_id) DO NOTHING",
                std::vector<std::string>{group_id, aid, std::to_string(now)});
            if (ins.status() != PGRES_COMMAND_OK) {
                spdlog::warn("ManagementGroupStore::refresh_dynamic_membership: insert failed: {}",
                             PQerrorMessage(c));
                return false;
            }
        }
        return true;
    });
}

// ── Hierarchy (CONFINEMENT reads) ─────────────────────────────────────────────

std::optional<std::vector<std::string>>
ManagementGroupStore::get_ancestor_ids(const std::string& group_id) const {
    if (!open_) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonStoreClosed, sampler))
            spdlog::warn("ManagementGroupStore::get_ancestor_ids: store not open — DENY");
        return std::nullopt;
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, sampler))
            spdlog::warn("ManagementGroupStore::get_ancestor_ids: pool acquire timed out — DENY");
        return std::nullopt;
    }
    // Ancestor-ward recursive CTE. The `depth < N` bound GUARANTEES termination
    // on a corrupt parent cycle (A->B->A); the outer `DISTINCT ... WHERE id<>$1`
    // drops the self-row and any phantom cycle IDs so a cycle can never inject a
    // spurious ancestor into RbacStore's reachable set (the SQLite predecessor's
    // visited-set semantics, ADR-0042).
    const std::string sql =
        "WITH RECURSIVE anc(id, parent_id, depth) AS ("
        "  SELECT id, parent_id, 0 FROM management_group_store.management_groups WHERE id = $1"
        "  UNION ALL"
        "  SELECT g.id, g.parent_id, a.depth + 1"
        "    FROM management_group_store.management_groups g"
        "    JOIN anc a ON g.id = a.parent_id"
        "   WHERE a.depth < " +
        std::to_string(kMaxHierarchyDepth) +
        ") SELECT DISTINCT id FROM anc WHERE id <> $1";
    pg::PgResult r = pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{group_id});
    if (r.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonQueryError, sampler))
            spdlog::warn("ManagementGroupStore::get_ancestor_ids: query failed: {} — DENY",
                         PQerrorMessage(lease.get()));
        return std::nullopt;
    }
    std::vector<std::string> result;
    for (int i = 0; i < PQntuples(r.get()); ++i)
        result.push_back(text_col(r.get(), i, 0));
    return result;
}

std::optional<std::vector<std::string>>
ManagementGroupStore::get_descendant_ids(const std::string& group_id) const {
    if (!open_) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonStoreClosed, sampler))
            spdlog::warn("ManagementGroupStore::get_descendant_ids: store not open — DENY");
        return std::nullopt;
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, sampler))
            spdlog::warn("ManagementGroupStore::get_descendant_ids: pool acquire timed out — DENY");
        return std::nullopt;
    }
    const std::string sql =
        "WITH RECURSIVE sub(id, depth) AS ("
        "  SELECT id, 0 FROM management_group_store.management_groups WHERE parent_id = $1"
        "  UNION ALL"
        "  SELECT g.id, s.depth + 1"
        "    FROM management_group_store.management_groups g"
        "    JOIN sub s ON g.parent_id = s.id"
        "   WHERE s.depth < " +
        std::to_string(kMaxHierarchyDepth) +
        ") SELECT DISTINCT id FROM sub";
    pg::PgResult r = pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{group_id});
    if (r.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonQueryError, sampler))
            spdlog::warn("ManagementGroupStore::get_descendant_ids: query failed: {} — DENY",
                         PQerrorMessage(lease.get()));
        return std::nullopt;
    }
    std::vector<std::string> result;
    for (int i = 0; i < PQntuples(r.get()); ++i)
        result.push_back(text_col(r.get(), i, 0));
    return result;
}

// ── Group-scoped role assignments ────────────────────────────────────────────

bool ManagementGroupStore::role_refused_at_group_scope(std::string_view role_name) noexcept {
    for (const auto refused : kRefusedGroupScopedRoles)
        if (role_name == refused)
            return true;
    return false;
}

std::expected<void, std::string>
ManagementGroupStore::assign_role(const GroupRoleAssignment& assignment) {
    if (!open_)
        return std::unexpected("database not open");
    // PR 4.2 only ships FLEET-WIDE engine grants; scoped engine role assignment
    // is a Phase-5 deliverable with its own resolution + review. Reject rather
    // than store something the engine-role resolver can't yet honor correctly.
    if (assignment.principal_type == "engine")
        return std::unexpected(
            "engine principals cannot hold scoped role assignments in this release");
    // A role that must never be held at group scope. BEFORE validate_assignment (whose messages
    // echo caller text) and the pool acquire. ONE fixed message: never echo the caller's value
    // (REST and MCP put a non-fault refusal verbatim into the response and the audit detail) and
    // never start it with a fault prefix (mgmt_group_error.hpp), so it is a 400-class refusal.
    if (role_refused_at_group_scope(assignment.role_name))
        return std::unexpected("this role cannot be assigned at management-group scope");
    // The three key fields are bounded where they are written: the access review freezes this row
    // and attests it by exactly these fields (kMgmtGroupPrincipalIdMaxBytes), so a longer or empty
    // one could never be reviewed and would make a campaign impossible to open. A fixed message,
    // BEFORE validate_assignment (whose messages echo caller text) and the pool acquire.
    if (!mgmt_group_role_fields_ok(assignment.principal_type, assignment.principal_id,
                                   assignment.role_name))
        return std::unexpected(std::string(kMgmtGroupRoleFieldsInvalidText));
    // Shared engine-principal assignment guard — see RbacStore::validate_assignment.
    if (auto v = RbacStore::validate_assignment(assignment.principal_type, assignment.principal_id,
                                                assignment.role_name);
        !v)
        return std::unexpected(v.error());
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected("pool acquire timed out");
    pg::PgResult r = pg::exec_params(
        lease.get(),
        "INSERT INTO management_group_store.management_group_roles "
        "(group_id, principal_type, principal_id, role_name) VALUES ($1, $2, $3, $4) "
        "ON CONFLICT (group_id, principal_type, principal_id, role_name) DO NOTHING",
        std::vector<std::string>{sanitize_pg_text(assignment.group_id),
                                 sanitize_pg_text(assignment.principal_type),
                                 sanitize_pg_text(assignment.principal_id),
                                 sanitize_pg_text(assignment.role_name)});
    if (r.status() != PGRES_COMMAND_OK)
        return std::unexpected(std::string("assign_role failed: ") + PQerrorMessage(lease.get()));
    return {};
}

std::expected<bool, std::string>
ManagementGroupStore::unassign_role(const std::string& group_id, const std::string& principal_type,
                                    const std::string& principal_id, const std::string& role_name) {
    if (!open_)
        return std::unexpected("database not open");
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected("pool acquire timed out");
    pg::PgResult r = pg::exec_params(
        lease.get(),
        "DELETE FROM management_group_store.management_group_roles "
        "WHERE group_id = $1 AND principal_type = $2 AND principal_id = $3 AND role_name = $4",
        std::vector<std::string>{group_id, principal_type, principal_id, role_name});
    if (r.status() != PGRES_COMMAND_OK)
        return std::unexpected(std::string("unassign_role failed: ") + PQerrorMessage(lease.get()));
    // true only when a row was actually deleted: a DELETE that matched nothing is still a
    // success (the call is idempotent) but must not read as a removal.
    return std::string_view(PQcmdTuples(r.get())) != "0";
}

std::vector<GroupRoleAssignment>
ManagementGroupStore::get_group_roles(const std::string& group_id) const {
    // Fail-soft by design: a degraded read is an empty list. Operator-facing listings must call
    // get_group_roles_checked() instead, so a degraded store is not presented as an empty group.
    return get_group_roles_checked(group_id).value_or(std::vector<GroupRoleAssignment>{});
}

std::expected<std::vector<GroupRoleAssignment>, std::string>
ManagementGroupStore::get_group_roles_checked(const std::string& group_id) const {
    if (!open_) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonStoreClosed, sampler))
            spdlog::warn("ManagementGroupStore::get_group_roles_checked: store not open");
        return std::unexpected("management group store not open");
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, sampler))
            spdlog::warn("ManagementGroupStore::get_group_roles_checked: pool acquire timed out");
        return std::unexpected("management group store: pool acquire timed out");
    }
    pg::PgResult r = pg::exec_params(
        lease.get(),
        "SELECT group_id, principal_type, principal_id, role_name "
        "FROM management_group_store.management_group_roles WHERE group_id = $1 ORDER BY role_name",
        std::vector<std::string>{group_id});
    if (r.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonQueryError, sampler))
            spdlog::warn("ManagementGroupStore::get_group_roles_checked: query failed: {}",
                         PQerrorMessage(lease.get()));
        return std::unexpected(std::string("query failed: ") + PQerrorMessage(lease.get()));
    }
    std::vector<GroupRoleAssignment> result;
    for (int i = 0; i < PQntuples(r.get()); ++i) {
        GroupRoleAssignment a;
        a.group_id = text_col(r.get(), i, 0);
        a.principal_type = text_col(r.get(), i, 1);
        a.principal_id = text_col(r.get(), i, 2);
        a.role_name = text_col(r.get(), i, 3);
        result.push_back(std::move(a));
    }
    return result;
}

std::expected<std::vector<GroupRoleAssignment>, std::string>
ManagementGroupStore::get_assignments_for_principal(
    const std::string& user, const std::vector<std::string>& rbac_groups) const {
    if (!open_) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonStoreClosed, sampler))
            spdlog::warn("ManagementGroupStore::get_assignments_for_principal: store not open — DENY");
        return std::unexpected("management group store not open");
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, sampler))
            spdlog::warn(
                "ManagementGroupStore::get_assignments_for_principal: pool acquire timed out — DENY");
        return std::unexpected("management group store: pool acquire timed out");
    }

    // ((principal_type='user' AND principal_id=$1) OR
    //  (principal_type='group' AND principal_id IN ($2,$3,...)))
    // Every row, a refused role's included (#7858): the caller needs its denies. Do NOT add the
    // authority filter here; RbacStore::resolve_perm_groups decides what an allow counts.
    std::string sql = "SELECT group_id, principal_type, principal_id, role_name "
                      "FROM management_group_store.management_group_roles "
                      "WHERE (principal_type='user' AND principal_id=$1)";
    std::vector<std::string> params{user};
    if (!rbac_groups.empty()) {
        sql += " OR (principal_type='group' AND principal_id IN (";
        for (size_t i = 0; i < rbac_groups.size(); ++i) {
            sql += (i ? ",$" : "$") + std::to_string(2 + i);
            params.push_back(rbac_groups[i]);
        }
        sql += "))";
    }

    pg::PgResult r = pg::exec_params(lease.get(), sql.c_str(), params);
    if (r.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonQueryError, sampler))
            spdlog::warn("ManagementGroupStore::get_assignments_for_principal: query failed: {} — DENY",
                         PQerrorMessage(lease.get()));
        return std::unexpected(std::string("query failed: ") + PQerrorMessage(lease.get()));
    }
    std::vector<GroupRoleAssignment> result;
    for (int i = 0; i < PQntuples(r.get()); ++i) {
        GroupRoleAssignment a;
        a.group_id = text_col(r.get(), i, 0);
        a.principal_type = text_col(r.get(), i, 1);
        a.principal_id = text_col(r.get(), i, 2);
        a.role_name = text_col(r.get(), i, 3);
        result.push_back(std::move(a));
    }
    return result;
}

std::expected<std::vector<std::string>, std::string>
ManagementGroupStore::get_member_agents_in_subtrees(
    const std::vector<std::string>& seed_groups) const {
    if (seed_groups.empty())
        return std::vector<std::string>{}; // no seeds → empty (no query)
    if (!open_) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonStoreClosed, sampler))
            spdlog::warn("ManagementGroupStore::get_member_agents_in_subtrees: store not open — DENY");
        return std::unexpected("management group store not open");
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, sampler))
            spdlog::warn(
                "ManagementGroupStore::get_member_agents_in_subtrees: pool acquire timed out — DENY");
        return std::unexpected("management group store: pool acquire timed out");
    }

    // Recursive CTE: seeds ∪ descendants (depth bound → cycle-safe), joined to
    // members. One query (INV-10), descendant-ward (INV-4). The depth bound
    // MATCHES get_ancestor_ids' cap so the ancestor-ward admit and this
    // descendant-ward visible-set stay SYMMETRIC on a corrupt/over-deep tree
    // (ADR-0017 INV-7): a deny beyond the shared cap is missed by BOTH walks —
    // they agree (both weaker), rather than the point-check over-admitting what
    // the list gate would suppress.
    std::string in;
    std::vector<std::string> params;
    for (size_t i = 0; i < seed_groups.size(); ++i) {
        in += (i ? ",$" : "$") + std::to_string(1 + i);
        params.push_back(seed_groups[i]);
    }
    const std::string sql =
        "WITH RECURSIVE subtree(id, depth) AS ("
        "  SELECT id, 0 FROM management_group_store.management_groups WHERE id IN (" +
        in +
        ")"
        "  UNION ALL"
        "  SELECT g.id, s.depth + 1 FROM management_group_store.management_groups g"
        "    JOIN subtree s ON g.parent_id = s.id WHERE s.depth < " +
        std::to_string(kMaxHierarchyDepth) +
        ") SELECT DISTINCT m.agent_id FROM management_group_store.management_group_members m"
        "  JOIN subtree ON m.group_id = subtree.id";
    pg::PgResult r = pg::exec_params(lease.get(), sql.c_str(), params);
    if (r.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonQueryError, sampler))
            spdlog::warn("ManagementGroupStore::get_member_agents_in_subtrees: query failed: {} — DENY",
                         PQerrorMessage(lease.get()));
        return std::unexpected(std::string("query failed: ") + PQerrorMessage(lease.get()));
    }
    std::vector<std::string> result;
    for (int i = 0; i < PQntuples(r.get()); ++i)
        result.push_back(text_col(r.get(), i, 0));
    return result;
}

std::optional<std::vector<std::string>>
ManagementGroupStore::get_visible_agents(const std::string& username) const {
    if (!open_) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonStoreClosed, sampler))
            spdlog::warn("ManagementGroupStore::get_visible_agents: store not open — DENY");
        return std::nullopt;
    }
    // #1453 — when RBAC enforcement is globally OFF the role-scoped join returns
    // nothing and would hide every agent from the legacy-admin superuser. Fall
    // back to the full enrolled set in that case ONLY (probe unset / RBAC on →
    // role-scoped semantics preserved; the fallback can never widen visibility
    // while RBAC is on).
    if (rbac_enabled_probe_ && !rbac_enabled_probe_()) {
        // The legacy-open full fleet does not apply to an engine principal (`engine:<slug>`):
        // its only authority is an explicit RBAC grant, and RBAC is off here. The reserved
        // namespace is not constructible for a human account.
        if (username.starts_with("engine:"))
            return std::vector<std::string>{};
        return all_member_agents();
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, sampler))
            spdlog::warn("ManagementGroupStore::get_visible_agents: pool acquire timed out — DENY");
        return std::nullopt;
    }
    // A row of a refused role (#7858) grants no visibility: the filter drops it from the join. This
    // read is allow-only, so there is no deny to keep.
    const std::string sql =
        "SELECT DISTINCT m.agent_id FROM management_group_store.management_group_members m "
        "JOIN management_group_store.management_group_roles r ON m.group_id = r.group_id "
        "WHERE r.principal_type = 'user' AND r.principal_id = $1" +
        authority_role_filter_sql("r.role_name");
    pg::PgResult r =
        pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{username});
    if (r.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonQueryError, sampler))
            spdlog::warn("ManagementGroupStore::get_visible_agents: query failed: {} — DENY",
                         PQerrorMessage(lease.get()));
        return std::nullopt;
    }
    std::vector<std::string> result;
    for (int i = 0; i < PQntuples(r.get()); ++i)
        result.push_back(text_col(r.get(), i, 0));
    return result;
}

std::optional<std::vector<std::string>> ManagementGroupStore::all_member_agents() const {
    if (!open_)
        return std::nullopt;
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, sampler))
            spdlog::warn("ManagementGroupStore::all_member_agents: pool acquire timed out — DENY");
        return std::nullopt;
    }
    pg::PgResult r = pg::exec_params(
        lease.get(),
        "SELECT DISTINCT agent_id FROM management_group_store.management_group_members "
        "ORDER BY agent_id",
        std::vector<std::string>{});
    if (r.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonQueryError, sampler))
            spdlog::warn("ManagementGroupStore::all_member_agents: query failed: {} — DENY",
                         PQerrorMessage(lease.get()));
        return std::nullopt;
    }
    std::vector<std::string> result;
    for (int i = 0; i < PQntuples(r.get()); ++i)
        result.push_back(text_col(r.get(), i, 0));
    return result;
}

// ── Counting (benign display class — 0 on degrade) ────────────────────────────

size_t ManagementGroupStore::count_groups() const {
    if (!open_)
        return 0;
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return 0;
    pg::PgResult r =
        pg::exec_params(lease.get(),
                        "SELECT COUNT(*) FROM management_group_store.management_groups",
                        std::vector<std::string>{});
    if (r.status() != PGRES_TUPLES_OK || PQntuples(r.get()) == 0)
        return 0;
    return static_cast<size_t>(to_i64(PQgetvalue(r.get(), 0, 0)));
}

size_t ManagementGroupStore::count_all_members() const {
    if (!open_)
        return 0;
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return 0;
    pg::PgResult r =
        pg::exec_params(lease.get(),
                        "SELECT COUNT(*) FROM management_group_store.management_group_members",
                        std::vector<std::string>{});
    if (r.status() != PGRES_TUPLES_OK || PQntuples(r.get()) == 0)
        return 0;
    return static_cast<size_t>(to_i64(PQgetvalue(r.get(), 0, 0)));
}

size_t ManagementGroupStore::count_members(const std::string& group_id) const {
    if (!open_)
        return 0;
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return 0;
    pg::PgResult r = pg::exec_params(
        lease.get(),
        "SELECT COUNT(*) FROM management_group_store.management_group_members WHERE group_id = $1",
        std::vector<std::string>{group_id});
    if (r.status() != PGRES_TUPLES_OK || PQntuples(r.get()) == 0)
        return 0;
    return static_cast<size_t>(to_i64(PQgetvalue(r.get(), 0, 0)));
}

std::optional<std::size_t>
ManagementGroupStore::count_members_checked(const std::string& group_id) const {
    if (!open_) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonStoreClosed, sampler))
            spdlog::warn("ManagementGroupStore::count_members_checked: store not open");
        return std::nullopt;
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, sampler))
            spdlog::warn("ManagementGroupStore::count_members_checked: pool acquire timed out");
        return std::nullopt;
    }
    pg::PgResult r = pg::exec_params(
        lease.get(),
        "SELECT COUNT(*) FROM management_group_store.management_group_members WHERE group_id = $1",
        std::vector<std::string>{group_id});
    if (r.status() != PGRES_TUPLES_OK || PQntuples(r.get()) != 1) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonQueryError, sampler))
            spdlog::warn("ManagementGroupStore::count_members_checked: query failed: {}",
                         PQerrorMessage(lease.get()));
        return std::nullopt;
    }
    return static_cast<std::size_t>(to_i64(PQgetvalue(r.get(), 0, 0)));
}

std::optional<std::unordered_map<std::string, std::size_t>>
ManagementGroupStore::count_members_by_group_checked() const {
    if (!open_) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonStoreClosed, sampler))
            spdlog::warn("ManagementGroupStore::count_members_by_group_checked: store not open");
        return std::nullopt;
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, sampler))
            spdlog::warn(
                "ManagementGroupStore::count_members_by_group_checked: pool acquire timed out");
        return std::nullopt;
    }
    pg::PgResult r = pg::exec_params(
        lease.get(),
        "SELECT group_id, COUNT(*) FROM management_group_store.management_group_members "
        "GROUP BY group_id",
        std::vector<std::string>{});
    if (r.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (note_read_degrade(metrics_, kReasonQueryError, sampler))
            spdlog::warn("ManagementGroupStore::count_members_by_group_checked: query failed: {}",
                         PQerrorMessage(lease.get()));
        return std::nullopt;
    }
    std::unordered_map<std::string, std::size_t> result;
    for (int i = 0; i < PQntuples(r.get()); ++i)
        result.emplace(text_col(r.get(), i, 0),
                       static_cast<std::size_t>(to_i64(PQgetvalue(r.get(), i, 1))));
    return result;
}

} // namespace yuzu::server
