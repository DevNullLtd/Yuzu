#include "outbound_request_store.hpp"

#include <yuzu/metrics.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <limits>
#include <optional>
#include <string>
#include <utility>

#include "leader_elector.hpp"
#include "outbound_request_retention.hpp"
#include "pg/pg_array.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_migration_runner.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

namespace yuzu::server::outbound {
namespace {

using Error = RequestError;

constexpr const char* kStoreName = "outbound_request_store";

// Bounded acquires (ADR-0012 section 2). Construction is the only unbounded acquire.
constexpr std::chrono::milliseconds kReadTimeout{2000};
constexpr std::chrono::milliseconds kWriteTimeout{4000};
/// Bounds of one enqueue transaction (the shape of outbound_connection_store.cpp): the longest it
/// may wait for the enqueue lock or a row, run one statement, or sit idle between statements.
constexpr std::chrono::milliseconds kEnqueueLockWait{2000};
constexpr std::chrono::milliseconds kEnqueueStatement{5000};
constexpr std::chrono::milliseconds kEnqueueIdle{5000};
/// Bounds of the one transaction that checks the ordering sequence when the store opens. It waits
/// for the enqueue lock longer than a request does: a refusal here costs a restart, and the lock
/// is held only for the length of one enqueue transaction. The statement bound is longer than the
/// lock bound, because statement_timeout also counts the time a statement waits for a lock.
constexpr std::chrono::milliseconds kBootLockWait{15000};
constexpr std::chrono::milliseconds kBootStatement{20000};
/// SQLSTATE of a statement that waited longer than lock_timeout, and of one cancelled by
/// statement_timeout.
constexpr std::string_view kLockNotAvailable = "55P03";
constexpr std::string_view kQueryCanceled = "57014";
/// The advisory lock that makes the cap check and the insert one step.
constexpr const char* kEnqueueLockSql =
    "SELECT pg_advisory_xact_lock(hashtextextended('outbound_request_store:enqueue', 0))";

/// The advisory lock that makes "no other request of this connection is sending" and the claim
/// one step. Claims are quick, so one global claim lock is enough; it is not the enqueue lock.
constexpr const char* kClaimLockSql =
    "SELECT pg_advisory_xact_lock(hashtextextended('outbound_request_store:claim', 0))";

constexpr const char* kRequestsMetric = "yuzu_server_outbound_requests_total";
constexpr const char* kDepthMetric = "yuzu_server_outbound_queue_depth";
constexpr const char* kBytesMetric = "yuzu_server_outbound_queue_bytes";
constexpr const char* kNeedsResolutionMetric = "yuzu_server_outbound_needs_resolution";
constexpr const char* kNeedsResolutionAgeMetric =
    "yuzu_server_outbound_needs_resolution_oldest_age_seconds";
constexpr const char* kProbesOpenMetric = "yuzu_server_outbound_probes_open";
constexpr const char* kOldestDueAgeMetric = "yuzu_server_outbound_oldest_due_age_seconds";
constexpr const char* kPayloadsOverdueMetric = "yuzu_server_outbound_retention_payloads_overdue";
constexpr const char* kDegradeMetric = "yuzu_server_outbound_request_read_degrade_total";
constexpr const char* kReasonStoreNotOpen = "store_not_open";
constexpr const char* kReasonPoolTimeout = "pool_acquire_timeout";
constexpr const char* kReasonQueryError = "query_error";

/// Count one failed read (get, list_by_state, count_queue) under its reason.
void count_degrade(yuzu::MetricsRegistry* metrics, const char* reason) {
    if (metrics)
        metrics->counter(kDegradeMetric, {{"reason", reason}}).increment();
}

/// The body of the trigger function (migration 3). The function runs with a pinned search_path, so
/// every name in it is schema-qualified. It copies a keyed request in a terminal state into the
/// tombstone table and lets the delete go on; a tombstone already there for the same key is kept.
/// A request that has no key, or that has not ended, leaves nothing and is not refused. A failed
/// insert raises one fixed message with no row value in its message, detail or hint (the
/// database's own error would quote the failing row, key included, and callers log the text); the
/// error still aborts the delete.
constexpr std::string_view kKeepTombstoneBody =
    "\n"
    "BEGIN\n"
    "  IF OLD.caller_key IS NOT NULL AND OLD.state IN "
    "('delivered','dead','cancelled','expired','abandoned') THEN\n"
    "    BEGIN\n"
    "      INSERT INTO outbound_request_store.dedup_tombstone (namespace_key, caller_key, "
    "payload_digest, request_id, state, outcome, outcome_reason, external_ref)\n"
    "      VALUES (OLD.namespace_key, OLD.caller_key, OLD.payload_digest, OLD.id, OLD.state, "
    "OLD.outcome, OLD.outcome_reason, OLD.external_ref)\n"
    "      ON CONFLICT (namespace_key, caller_key) DO NOTHING;\n"
    "    EXCEPTION WHEN OTHERS THEN\n"
    "      RAISE EXCEPTION 'outbound request tombstone write failed' "
    "USING ERRCODE = 'P0001', DETAIL = '';\n"
    "    END;\n"
    "  END IF;\n"
    "  RETURN OLD;\n"
    "END\n";

/// The text of `kPrunableAtSql` as migration 3 applied it, copied here and never read from the
/// header: the migration runner records the hash of migration 3's whole text, so a change to the
/// constant must not change this migration. The constant has changed since (a `dead` request that
/// carries an ordering key is no longer prunable), and migration 5 recreates the index from its own
/// frozen copy of the new text. A test pins this copy to the text migration 3 applied.
constexpr std::string_view kFrozenPrunableAtSqlV3 =
    "CASE WHEN state IN ('delivered','dead','cancelled','expired','abandoned') "
    "AND NOT audit_owed AND NOT submit_audit_owed "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END";

/// The text of `kPayloadDroppableAtSql` as migration 4 applied it, frozen for the same reason and
/// pinned by a test in the same way.
constexpr std::string_view kFrozenPayloadDroppableAtSqlV4 =
    "CASE WHEN state IN ('delivered','dead','cancelled','expired','abandoned') "
    "AND payload_dropped_at IS NULL "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END";

/// Migration 3, unqualified DDL like the others. The index is built from the frozen copy of the
/// prune expression, so the text of this migration does not move with the header constant.
std::string migration_v3_sql() {
    const std::string prunable{kFrozenPrunableAtSqlV3};
    std::string sql;
    sql += "ALTER TABLE attempt DROP CONSTRAINT attempt_request_id_fkey;"
           "ALTER TABLE attempt ADD CONSTRAINT attempt_request_id_fkey "
           "  FOREIGN KEY (request_id) REFERENCES request(id) ON DELETE CASCADE;"
           // The retention guard's anchor, settled marker and fact set (the shape of the siblings).
           "CREATE TABLE retention_meta ("
           "  key   TEXT PRIMARY KEY,"
           "  value TEXT NOT NULL);"
           // One row per (namespace, key) of a request that was deleted. No foreign key: the
           // request is gone by design. No variables, submitter, token id or connection id.
           "CREATE TABLE dedup_tombstone ("
           "  namespace_key  BYTEA   NOT NULL CHECK (octet_length(namespace_key) = 32),"
           "  caller_key     TEXT    NOT NULL CHECK (caller_key ~ '^[A-Za-z0-9._:-]{1,128}$'),"
           "  payload_digest BYTEA   NOT NULL CHECK (octet_length(payload_digest) = 32),"
           "  request_id     UUID    NOT NULL,"
           "  state          TEXT    NOT NULL CHECK (state IN ('delivered','dead','cancelled',"
           "                 'expired','abandoned')),"
           "  outcome        TEXT    CHECK (length(outcome) <= 64),"
           "  outcome_reason TEXT    CHECK (length(outcome_reason) <= 128),"
           "  external_ref   TEXT    CHECK (length(external_ref) <= 256),"
           // The database's clock, in milliseconds: the tombstone's own retention timestamp.
           "  pruned_at_ms   BIGINT  NOT NULL DEFAULT (EXTRACT(EPOCH FROM now()) * 1000)::bigint,"
           "  PRIMARY KEY (namespace_key, caller_key));"
           "CREATE INDEX dedup_tombstone_pruned_idx ON dedup_tombstone (pruned_at_ms);"
           "CREATE FUNCTION request_keep_tombstone() RETURNS trigger LANGUAGE plpgsql "
           "SET search_path = pg_catalog, pg_temp AS $$";
    sql += kKeepTombstoneBody;
    sql += "$$;"
           "CREATE TRIGGER request_keep_tombstone BEFORE DELETE ON request "
           "FOR EACH ROW EXECUTE FUNCTION request_keep_tombstone();";
    sql += "CREATE INDEX request_prune_idx ON request ((" + prunable + ")) WHERE (" + prunable +
           ") IS NOT NULL;";
    return sql;
}

/// Migration 4, unqualified DDL: the column that marks a request whose variables were dropped,
/// the CHECK that lets the column be set only in an ended state (so a request whose payload is
/// gone can never be claimed by the sender) and the partial index the payload-drop pass's probe
/// reads, built from the frozen copy of the expression. Existing rows get NULL: payload present.
std::string migration_v4_sql() {
    const std::string droppable{kFrozenPayloadDroppableAtSqlV4};
    std::string sql;
    sql += "ALTER TABLE request ADD COLUMN payload_dropped_at TIMESTAMPTZ;"
           "ALTER TABLE request ADD CONSTRAINT request_payload_drop_needs_end CHECK "
           "(payload_dropped_at IS NULL OR state IN "
           "('delivered','dead','cancelled','expired','abandoned'));";
    sql += "CREATE INDEX request_payload_drop_idx ON request ((" + droppable + ")) WHERE (" +
           droppable + ") IS NOT NULL;";
    return sql;
}

/// The texts of `kPrunableAtSql` and `kPayloadDroppableAtSql` as migration 5 applies them, frozen
/// for the same reason as the two above: the recorded hash of migration 5 must not move when the
/// constants do. A test pins each copy to the constant today (they are equal until a new migration
/// recreates the index; the planner serves a range from the index only for an equal expression).
constexpr std::string_view kFrozenPrunableAtSqlV5 =
    "CASE WHEN (state IN ('delivered','cancelled','expired','abandoned') "
    "OR (state = 'dead' AND ordering_key IS NULL)) "
    "AND NOT audit_owed AND NOT submit_audit_owed "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END";
constexpr std::string_view kFrozenPayloadDroppableAtSqlV5 =
    "CASE WHEN (state IN ('delivered','cancelled','expired','abandoned') "
    "OR (state = 'dead' AND ordering_key IS NULL)) "
    "AND payload_dropped_at IS NULL "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END";

/// The texts of `kOrderingBlockingStatesSql` and `kCountsTowardCapSql` as migration 5 applies them,
/// frozen on the same terms: the claim index's state list and the per-submitter queue index's
/// predicate. A test pins each copy to its constant today (the index each one built has the same
/// predicate as one built from the constant); a later change to a constant needs a new migration
/// that recreates the index, and leaves these two alone.
constexpr std::string_view kFrozenOrderingBlockingStatesSqlV5 =
    "'pending','sending','retry_wait','needs_resolution','dead'";
constexpr std::string_view kFrozenCountsTowardCapSqlV5 =
    "state IN ('pending','sending','retry_wait','needs_resolution') "
    "OR (state = 'dead' AND ordering_key IS NOT NULL)";

/// Migration 5, unqualified DDL: the ordering key (its charset and length CHECK as the caller
/// key's, the sequence number taken at enqueue, the sequence owned by that column so that a dump of
/// the table can carry it, and the CHECK that the two come together), the
/// unique index on the sequence number, the partial index the claim's "is an earlier request of
/// this key still holding it" probe reads, and the three indexes that follow a changed predicate,
/// recreated: the prune and the payload-drop index (from the frozen copies of the constants, which
/// now keep a keyed `dead` request) and the per-submitter queue index (from the frozen copy of the
/// text of the queue cap). The claim index's state list is a frozen copy too. Nothing here reads a
/// live constant, so no later edit of one moves the recorded hash of this migration.
/// Existing rows get NULL in both columns: no key, behaviour unchanged. `IF EXISTS` on the drops
/// only so that a store whose older index is already gone ends with the new one.
std::string migration_v5_sql() {
    const std::string prunable{kFrozenPrunableAtSqlV5};
    const std::string droppable{kFrozenPayloadDroppableAtSqlV5};
    std::string sql;
    sql += "CREATE SEQUENCE request_ordering_seq CACHE 1;"
           "ALTER TABLE request ADD COLUMN ordering_key TEXT "
           "CHECK (ordering_key IS NULL OR ordering_key ~ '^[A-Za-z0-9._:-]{1,128}$');"
           "ALTER TABLE request ADD COLUMN ordering_seq BIGINT;"
           "ALTER SEQUENCE request_ordering_seq OWNED BY request.ordering_seq;"
           "ALTER TABLE request ADD CONSTRAINT request_ordering_seq_with_key "
           "CHECK ((ordering_key IS NULL) = (ordering_seq IS NULL));"
           "CREATE UNIQUE INDEX request_ordering_seq_idx ON request (ordering_seq) "
           "WHERE ordering_seq IS NOT NULL;"
           "CREATE INDEX request_ordering_block_idx ON request "
           "(connection_id, submitter, ordering_key, ordering_seq) "
           "WHERE ordering_key IS NOT NULL AND state IN (";
    sql += kFrozenOrderingBlockingStatesSqlV5;
    sql += ");";
    sql += "DROP INDEX IF EXISTS request_prune_idx;"
           "CREATE INDEX request_prune_idx ON request ((" +
           prunable + ")) WHERE (" + prunable + ") IS NOT NULL;";
    sql += "DROP INDEX IF EXISTS request_payload_drop_idx;"
           "CREATE INDEX request_payload_drop_idx ON request ((" +
           droppable + ")) WHERE (" + droppable + ") IS NOT NULL;";
    sql += "DROP INDEX IF EXISTS request_submitter_queue_idx;"
           "CREATE INDEX request_submitter_queue_idx ON request (submitter) WHERE ";
    sql += kFrozenCountsTowardCapSqlV5;
    sql += ";";
    return sql;
}

/// Migration 6, unqualified DDL: the check of an unclear send. `probe_deadline` and `probe_next_at`
/// are set together while a check is open (the deadline is fixed once, the next time moves);
/// `probe_checks` counts the checks sent for the unclear send; `probe_delay_s` is the settle delay
/// a send claim stores with its intent, so a claim lost after that point can still open its check;
/// `duplicate_found` is set when a check or a look found more than one row; `claim_is_probe` marks
/// the claim of a check. The CHECKs: the two times come together, a check is open only in
/// `needs_resolution` (waiting) or `sending` (being sent), the claim mark only on a `sending` row
/// that has a check, and the stored delay only on a `sending` row. The partial index serves the
/// claim's check arm. A row with no check has NULL in both times and in the delay, 0 in
/// `probe_checks` and false in `claim_is_probe`. This text is frozen: it reads no constant and is
/// never edited once released.
std::string migration_v6_sql() {
    return "ALTER TABLE request ADD COLUMN probe_deadline TIMESTAMPTZ;"
           "ALTER TABLE request ADD COLUMN probe_next_at TIMESTAMPTZ;"
           "ALTER TABLE request ADD COLUMN probe_checks INTEGER NOT NULL DEFAULT 0 "
           "CHECK (probe_checks >= 0);"
           "ALTER TABLE request ADD COLUMN probe_delay_s INTEGER "
           "CHECK (probe_delay_s IS NULL OR probe_delay_s >= 0);"
           "ALTER TABLE request ADD COLUMN duplicate_found BOOLEAN NOT NULL DEFAULT FALSE;"
           "ALTER TABLE request ADD COLUMN claim_is_probe BOOLEAN NOT NULL DEFAULT FALSE;"
           "ALTER TABLE request ADD CONSTRAINT request_probe_times_together "
           "CHECK ((probe_deadline IS NULL) = (probe_next_at IS NULL));"
           "ALTER TABLE request ADD CONSTRAINT request_probe_open_state "
           "CHECK (probe_deadline IS NULL OR state IN ('needs_resolution','sending'));"
           "ALTER TABLE request ADD CONSTRAINT request_probe_claim_state "
           "CHECK (NOT claim_is_probe OR (state = 'sending' AND probe_deadline IS NOT NULL));"
           "ALTER TABLE request ADD CONSTRAINT request_probe_delay_state "
           "CHECK (probe_delay_s IS NULL OR state = 'sending');"
           "CREATE INDEX request_probe_idx ON request (probe_next_at) "
           "WHERE probe_deadline IS NOT NULL;";
}

/// Migration 7, unqualified DDL: the duplicate look of a delivered class C request. `effect_sends`
/// counts the sends of a request that may have reached the vendor (a send claim that stored a check
/// delay with its intent, less the ones that ended as not sent); `dup_next_at` is the time of the
/// next step of the look (NULL: one hour after the last change); `dup_generation` is the next
/// generation to read; `dup_rows` the rows seen in the generations before it; `dup_result` how the
/// look ended. The partial index serves the pick of the look. The constraints are named so that the
/// schema probe can find them. This text is frozen: it reads no constant and is never edited once
/// released.
std::string migration_v7_sql() {
    return "ALTER TABLE request ADD COLUMN effect_sends INTEGER NOT NULL DEFAULT 0 "
           "CONSTRAINT request_effect_sends_nonneg CHECK (effect_sends >= 0);"
           "ALTER TABLE request ADD COLUMN dup_next_at TIMESTAMPTZ;"
           "ALTER TABLE request ADD COLUMN dup_generation INTEGER NOT NULL DEFAULT 1 "
           "CONSTRAINT request_dup_generation_positive CHECK (dup_generation >= 1);"
           "ALTER TABLE request ADD COLUMN dup_rows INTEGER NOT NULL DEFAULT 0 "
           "CONSTRAINT request_dup_rows_nonneg CHECK (dup_rows >= 0);"
           "ALTER TABLE request ADD COLUMN dup_result TEXT "
           "CONSTRAINT request_dup_result_known CHECK (dup_result IN "
           "('clear','duplicate','not_checked'));"
           "CREATE INDEX request_duplicate_look_idx ON request (updated_at) "
           "WHERE state = 'delivered' AND effect_sends >= 2 AND dup_result IS NULL "
           "AND NOT duplicate_found;";
}

const std::vector<pg::PgMigration>& migrations() {
    // Unqualified DDL: the runner sets search_path to the store schema for the migration txn.
    static const std::vector<pg::PgMigration> kMigrations = {
        {1,
         "CREATE TABLE request ("
         "  id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),"
         "  connection_id   BIGINT      NOT NULL,"
         "  pack            TEXT        NOT NULL,"
         "  pack_version    INTEGER     NOT NULL,"
         "  pack_digest     BYTEA       NOT NULL CHECK (octet_length(pack_digest) = 32),"
         "  definition_id   TEXT        NOT NULL,"
         "  submitter       TEXT        NOT NULL CHECK (length(submitter) BETWEEN 1 AND 256),"
         "  namespace_key   BYTEA       NOT NULL CHECK (octet_length(namespace_key) = 32),"
         "  caller_key      TEXT        CHECK (caller_key ~ '^[A-Za-z0-9._:-]{1,128}$'),"
         "  payload_digest  BYTEA       NOT NULL CHECK (octet_length(payload_digest) = 32),"
         // The canonical variable bytes hold u32 length prefixes, so they can hold NUL: bytea.
         "  variables       BYTEA       NOT NULL CHECK (octet_length(variables) <= 262144),"
         "  body_bytes      INTEGER     NOT NULL CHECK (body_bytes >= 0),"
         "  state           TEXT        NOT NULL CHECK (state IN ('pending','sending',"
         "                  'retry_wait','needs_resolution','delivered','dead','cancelled',"
         "                  'expired','abandoned')),"
         "  generation      INTEGER     NOT NULL DEFAULT 1,"
         "  attempt_no      INTEGER     NOT NULL DEFAULT 0,"
         "  attempt_token   UUID,"
         "  claim_expires_at TIMESTAMPTZ,"
         "  next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
         "  expires_at      TIMESTAMPTZ NOT NULL,"
         "  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),"
         "  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),"
         "  outcome         TEXT        CHECK (length(outcome) <= 64),"
         "  outcome_reason  TEXT        CHECK (length(outcome_reason) <= 128),"
         "  external_ref    TEXT        CHECK (length(external_ref) <= 256),"
         "  audit_owed      BOOLEAN     NOT NULL DEFAULT FALSE,"
         "  CONSTRAINT request_caller_key_unique UNIQUE (namespace_key, caller_key),"
         "  CONSTRAINT request_sending_has_claim CHECK ((state = 'sending') ="
         "    (attempt_token IS NOT NULL AND claim_expires_at IS NOT NULL)),"
         "  CONSTRAINT request_terminal_has_reason CHECK (state NOT IN ('delivered','dead',"
         "    'cancelled','expired','abandoned') OR outcome_reason IS NOT NULL),"
         "  CONSTRAINT request_expiry_after_creation CHECK (expires_at > created_at)"
         ");"
         "CREATE INDEX request_claim_idx ON request (state, next_attempt_at);"
         "CREATE INDEX request_expiry_idx ON request (state, expires_at);"
         "CREATE INDEX request_connection_idx ON request (connection_id);"
         "CREATE INDEX request_audit_owed_idx ON request (id) WHERE audit_owed;"
         // Written by a later PR only; no row exists in 1.5. A result and its time come together.
         "CREATE TABLE attempt ("
         "  request_id      UUID        NOT NULL REFERENCES request(id),"
         "  attempt_token   UUID        NOT NULL,"
         "  attempt_no      INTEGER     NOT NULL,"
         "  send_intent_at  TIMESTAMPTZ NOT NULL DEFAULT now(),"
         "  result          TEXT        CHECK (length(result) <= 64),"
         "  settled_at      TIMESTAMPTZ,"
         "  late_result     BOOLEAN     NOT NULL DEFAULT FALSE,"
         "  PRIMARY KEY (request_id, attempt_token),"
         "  CONSTRAINT attempt_result_has_time CHECK ((result IS NULL) = (settled_at IS NULL))"
         ");"},
        // v2 (PR 1.8): the id of the API token a submit came in with (recorded only), the
        // `submit_audit_owed` flag (set by the insert of a new request and cleared once its submit
        // success row is stored; independent of `audit_owed`), the list
        // order index (newest first, on the same millisecond-truncated time `list` compares and
        // returns) and the per-submitter queue count index. A NULL token id is a row from before v2
        // or a submit without a token.
        {2, "ALTER TABLE request ADD COLUMN token_id TEXT "
            "CHECK (token_id IS NULL OR length(token_id) BETWEEN 1 AND 128);"
            "ALTER TABLE request ADD COLUMN submit_audit_owed BOOLEAN NOT NULL DEFAULT FALSE;"
            "CREATE INDEX request_submit_audit_owed_idx ON request (id) WHERE submit_audit_owed;"
            "CREATE INDEX request_list_idx ON request "
            "(date_trunc('milliseconds', created_at AT TIME ZONE 'UTC') DESC, id DESC);"
            "CREATE INDEX request_submitter_queue_idx ON request (submitter) "
            "WHERE state IN ('pending','sending','retry_wait','needs_resolution');"},
        // v3 (retention): a request delete takes its attempts with it (the foreign key
        // cascades), the retention pass's bookkeeping table, the dedup tombstone table, the row
        // trigger that writes a tombstone inside every delete of a keyed ended request, and the
        // partial index the pass's probe reads.
        {3, migration_v3_sql()},
        // v4 (retention windows): the payload-drop marker, its CHECK and its partial index.
        {4, migration_v4_sql()},
        // v5 (ordering key): the key, its sequence number and indexes, and the retention and queue
        // count indexes recreated for a keyed `dead` request.
        {5, migration_v5_sql()},
        // v6 (probe and reconcile): the open check of an unclear send, its claim mark, its delay
        // and its checks, and the partial index the claim reads.
        {6, migration_v6_sql()},
        // v7 (duplicate look): the send count, the look's progress and result, and the partial
        // index the look's pick reads.
        {7, migration_v7_sql()},
    };
    return kMigrations;
}

std::string failure(const pg::PgResult& res, const char* step) {
    return pg::query_failure_detail(step, PQresultErrorMessage(res.get()));
}

std::string_view text_at(const pg::PgResult& res, int row, int column) {
    return {PQgetvalue(res.get(), row, column),
            static_cast<std::size_t>(PQgetlength(res.get(), row, column))};
}

bool is_null(const pg::PgResult& res, int row, int column) {
    return PQgetisnull(res.get(), row, column) != 0;
}

/// A whole-field integer, or nullopt: a malformed answer is an error, never a usable zero.
std::optional<std::int64_t> int_at(const pg::PgResult& res, int row, int column) {
    const auto text = text_at(res, row, column);
    std::int64_t value = 0;
    const auto done = std::from_chars(text.data(), text.data() + text.size(), value);
    if (text.empty() || done.ec != std::errc{} || done.ptr != text.data() + text.size())
        return std::nullopt;
    return value;
}

bool sqlstate_is(const pg::PgResult& res, std::string_view wanted) {
    const char* state = PQresultErrorField(res.get(), PG_DIAG_SQLSTATE);
    return state != nullptr && wanted == state;
}

/// The shape of a uuid in text: 8-4-4-4-12 hex digits.
bool is_uuid_text(std::string_view text) {
    if (text.size() != 36)
        return false;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-')
                return false;
        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

std::optional<std::string> hex_decode(std::string_view hex) {
    if (hex.size() % 2 != 0)
        return std::nullopt;
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        return -1;
    };
    std::string out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const int hi = nibble(hex[i]);
        const int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0)
            return std::nullopt;
        out.push_back(static_cast<char>((hi << 4) | lo));
    }
    return out;
}

std::string hex_encode(std::string_view bytes) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const char c : bytes) {
        const auto b = static_cast<std::uint8_t>(c);
        out.push_back(kDigits[b >> 4]);
        out.push_back(kDigits[b & 0xF]);
    }
    return out;
}

/// `col` as whole milliseconds since the epoch (truncated, never rounded), read from the
/// database's own value. `list` orders and pages on the same truncation.
std::string ms(const char* column) {
    return std::string{"floor(EXTRACT(EPOCH FROM "} + column + ") * 1000)::bigint";
}

/// The select list of one request. Column 24 is the variables as hex, or NULL; column 25 is the
/// token id; column 26 is `submit_audit_owed`; column 27 is the ordering key; column 28 is its
/// sequence number; column 29 is the check deadline in milliseconds, or NULL; column 30 is
/// `probe_checks`; column 31 is `duplicate_found`; column 32 is `claim_is_probe`.
std::string record_columns(bool with_variables) {
    return "id::text, connection_id, pack, pack_version, encode(pack_digest, 'hex'), "
           "definition_id, submitter, encode(namespace_key, 'hex'), caller_key, "
           "encode(payload_digest, 'hex'), body_bytes, state, generation, attempt_no, "
           "attempt_token::text, " +
           ms("claim_expires_at") + ", " + ms("next_attempt_at") + ", " + ms("expires_at") + ", " +
           ms("created_at") + ", " + ms("updated_at") +
           ", outcome, outcome_reason, external_ref, audit_owed, " +
           (with_variables ? "encode(variables, 'hex')" : "NULL::text") +
           ", token_id, submit_audit_owed, ordering_key, ordering_seq, " + ms("probe_deadline") +
           ", probe_checks, duplicate_found, claim_is_probe";
}

std::optional<std::string> optional_text(const pg::PgResult& res, int row, int column) {
    if (is_null(res, row, column))
        return std::nullopt;
    return std::string{text_at(res, row, column)};
}

/// One row of record_columns, or nullopt when any field is not what the schema promises.
std::optional<RequestRecord> parse_record(const pg::PgResult& res, int row) {
    RequestRecord r;
    const auto connection = int_at(res, row, 1);
    const auto version = int_at(res, row, 3);
    const auto body = int_at(res, row, 10);
    const auto generation = int_at(res, row, 12);
    const auto attempt = int_at(res, row, 13);
    const auto next = int_at(res, row, 16);
    const auto expires = int_at(res, row, 17);
    const auto created = int_at(res, row, 18);
    const auto updated = int_at(res, row, 19);
    const auto state = state_from_name(text_at(res, row, 11));
    if (!connection || !version || !body || !generation || !attempt || !next || !expires ||
        !created || !updated || !state || !is_uuid_text(text_at(res, row, 0)))
        return std::nullopt;
    r.id = std::string{text_at(res, row, 0)};
    r.connection_id = *connection;
    r.pack = std::string{text_at(res, row, 2)};
    r.pack_version = static_cast<std::uint32_t>(*version);
    r.pack_digest_hex = std::string{text_at(res, row, 4)};
    r.definition_id = std::string{text_at(res, row, 5)};
    r.submitter = std::string{text_at(res, row, 6)};
    r.namespace_key_hex = std::string{text_at(res, row, 7)};
    r.caller_key = optional_text(res, row, 8);
    r.payload_digest_hex = std::string{text_at(res, row, 9)};
    r.body_bytes = static_cast<std::int32_t>(*body);
    r.state = *state;
    r.generation = static_cast<std::int32_t>(*generation);
    r.attempt_no = static_cast<std::int32_t>(*attempt);
    r.attempt_token = optional_text(res, row, 14);
    if (!is_null(res, row, 15)) {
        const auto claim = int_at(res, row, 15);
        if (!claim)
            return std::nullopt;
        r.claim_expires_at_ms = *claim;
    }
    r.next_attempt_at_ms = *next;
    r.expires_at_ms = *expires;
    r.created_at_ms = *created;
    r.updated_at_ms = *updated;
    r.outcome = optional_text(res, row, 20);
    r.outcome_reason = optional_text(res, row, 21);
    r.external_ref = optional_text(res, row, 22);
    r.audit_owed = text_at(res, row, 23) == "t";
    if (!is_null(res, row, 24)) {
        auto bytes = hex_decode(text_at(res, row, 24));
        if (!bytes)
            return std::nullopt;
        r.variables = std::move(*bytes);
    }
    r.token_id = optional_text(res, row, 25);
    r.submit_audit_owed = text_at(res, row, 26) == "t";
    // The key and its sequence number come together (the table's CHECK says so); one without the
    // other is a row the schema does not allow.
    r.ordering_key = optional_text(res, row, 27);
    if (!is_null(res, row, 28)) {
        const auto seq = int_at(res, row, 28);
        if (!seq)
            return std::nullopt;
        r.ordering_seq = *seq;
    }
    if (r.ordering_key.has_value() != r.ordering_seq.has_value())
        return std::nullopt;
    if (!is_null(res, row, 29)) {
        const auto deadline = int_at(res, row, 29);
        if (!deadline)
            return std::nullopt;
        r.probe_deadline_ms = *deadline;
    }
    const auto checks = int_at(res, row, 30);
    if (!checks || *checks < 0 || *checks > std::numeric_limits<std::int32_t>::max())
        return std::nullopt;
    r.probe_checks = static_cast<std::int32_t>(*checks);
    r.duplicate_found = text_at(res, row, 31) == "t";
    r.claim_is_probe = text_at(res, row, 32) == "t";
    return r;
}

/// The tables, columns and types the runtime statements use. The migration runner skips a version
/// at or below the stored one, so a database stamped v1 that lost or changed something would
/// otherwise open and fail on its first request.
struct ColumnSpec {
    const char* table;
    const char* column;
    const char* type;
};
constexpr std::array<ColumnSpec, 59> kColumns{{
    {"request", "id", "uuid"},
    {"request", "connection_id", "bigint"},
    {"request", "pack", "text"},
    {"request", "pack_version", "integer"},
    {"request", "pack_digest", "bytea"},
    {"request", "definition_id", "text"},
    {"request", "submitter", "text"},
    {"request", "namespace_key", "bytea"},
    {"request", "caller_key", "text"},
    {"request", "payload_digest", "bytea"},
    {"request", "variables", "bytea"},
    {"request", "body_bytes", "integer"},
    {"request", "state", "text"},
    {"request", "generation", "integer"},
    {"request", "attempt_no", "integer"},
    {"request", "attempt_token", "uuid"},
    {"request", "claim_expires_at", "timestamp with time zone"},
    {"request", "next_attempt_at", "timestamp with time zone"},
    {"request", "expires_at", "timestamp with time zone"},
    {"request", "created_at", "timestamp with time zone"},
    {"request", "updated_at", "timestamp with time zone"},
    {"request", "outcome", "text"},
    {"request", "outcome_reason", "text"},
    {"request", "external_ref", "text"},
    {"request", "audit_owed", "boolean"},
    {"request", "token_id", "text"},
    {"request", "submit_audit_owed", "boolean"},
    {"request", "payload_dropped_at", "timestamp with time zone"},
    {"request", "ordering_key", "text"},
    {"request", "ordering_seq", "bigint"},
    {"request", "probe_deadline", "timestamp with time zone"},
    {"request", "probe_next_at", "timestamp with time zone"},
    {"request", "probe_checks", "integer"},
    {"request", "probe_delay_s", "integer"},
    {"request", "duplicate_found", "boolean"},
    {"request", "claim_is_probe", "boolean"},
    {"request", "effect_sends", "integer"},
    {"request", "dup_next_at", "timestamp with time zone"},
    {"request", "dup_generation", "integer"},
    {"request", "dup_rows", "integer"},
    {"request", "dup_result", "text"},
    {"attempt", "request_id", "uuid"},
    {"attempt", "attempt_token", "uuid"},
    {"attempt", "attempt_no", "integer"},
    {"attempt", "send_intent_at", "timestamp with time zone"},
    {"attempt", "result", "text"},
    {"attempt", "settled_at", "timestamp with time zone"},
    {"attempt", "late_result", "boolean"},
    {"dedup_tombstone", "namespace_key", "bytea"},
    {"dedup_tombstone", "caller_key", "text"},
    {"dedup_tombstone", "payload_digest", "bytea"},
    {"dedup_tombstone", "request_id", "uuid"},
    {"dedup_tombstone", "state", "text"},
    {"dedup_tombstone", "outcome", "text"},
    {"dedup_tombstone", "outcome_reason", "text"},
    {"dedup_tombstone", "external_ref", "text"},
    {"dedup_tombstone", "pruned_at_ms", "bigint"},
    {"retention_meta", "key", "text"},
    {"retention_meta", "value", "text"},
}};

bool probe_columns(PGconn* conn) {
    const pg::PgResult res = pg::exec_params(
        conn,
        "SELECT c.relname, a.attname, format_type(a.atttypid, a.atttypmod) FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_attribute a ON a.attrelid = c.oid "
        "WHERE n.nspname = 'outbound_request_store' AND c.relkind = 'r' AND a.attnum > 0 "
        "AND NOT a.attisdropped",
        std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("OutboundRequestStore: the schema cannot be read: {}",
                      failure(res, "column probe"));
        return false;
    }
    for (const auto& want : kColumns) {
        bool found = false;
        for (int row = 0; row < PQntuples(res.get()); ++row) {
            if (text_at(res, row, 0) == want.table && text_at(res, row, 1) == want.column &&
                text_at(res, row, 2) == want.type) {
                found = true;
                break;
            }
        }
        if (!found) {
            spdlog::error("OutboundRequestStore: schema check failed: {}.{} ({}) is missing or "
                          "has another type, or the table is not a table",
                          want.table, want.column, want.type);
            return false;
        }
    }
    return true;
}

/// One yes/no question about the catalogue, asked as `SELECT count(*) ...`; true when it counts 1.
bool probe_one(PGconn* conn, const char* what, const char* sql) {
    const pg::PgResult res = pg::exec_params(conn, sql, std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1 || text_at(res, 0, 0) != "1") {
        spdlog::error("OutboundRequestStore: schema check failed: {}", what);
        return false;
    }
    return true;
}

bool schema_sound(PGconn* conn) {
    return probe_columns(conn) &&
           probe_one(conn, "the unique index on (namespace_key, caller_key) is missing",
                     "SELECT count(*) FROM pg_index i JOIN pg_class t ON t.oid = i.indrelid "
                     "JOIN pg_namespace n ON n.oid = t.relnamespace "
                     "WHERE n.nspname = 'outbound_request_store' AND t.relname = 'request' "
                     "AND i.indisunique AND i.indisvalid AND i.indnatts = 2 "
                     "AND pg_get_indexdef(i.indexrelid) LIKE '%(namespace_key, caller_key)%'") &&
           probe_one(conn, "request.id has no gen_random_uuid() default",
                     "SELECT count(*) FROM pg_attrdef d JOIN pg_class t ON t.oid = d.adrelid "
                     "JOIN pg_namespace n ON n.oid = t.relnamespace "
                     "JOIN pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum "
                     "WHERE n.nspname = 'outbound_request_store' AND t.relname = 'request' "
                     "AND a.attname = 'id' AND pg_get_expr(d.adbin, d.adrelid) LIKE "
                     "'%gen_random_uuid()%'") &&
           probe_one(conn, "the list order index is missing",
                     "SELECT count(*) FROM pg_indexes WHERE schemaname = "
                     "'outbound_request_store' AND tablename = 'request' AND indexname = "
                     "'request_list_idx'") &&
           probe_one(conn, "the audit_owed partial index is missing",
                     "SELECT count(*) FROM pg_indexes WHERE schemaname = "
                     "'outbound_request_store' AND tablename = 'request' AND indexname = "
                     "'request_audit_owed_idx' AND indexdef LIKE '%WHERE audit_owed%'") &&
           // The runner skips a version at or below the stored one, so a store that lost the
           // retention objects would open, and a later delete of a request would leave no
           // tombstone or fail on its attempts. These four questions refuse such a store.
           probe_one(conn, "the primary key of dedup_tombstone is missing",
                     "SELECT count(*) FROM pg_index i JOIN pg_class t ON t.oid = i.indrelid "
                     "JOIN pg_namespace n ON n.oid = t.relnamespace "
                     "WHERE n.nspname = 'outbound_request_store' AND t.relname = "
                     "'dedup_tombstone' AND i.indisprimary AND i.indisvalid AND i.indnatts = 2 "
                     "AND pg_get_indexdef(i.indexrelid) LIKE '%(namespace_key, caller_key)%'") &&
           probe_one(conn, "the request prune index is missing",
                     "SELECT count(*) FROM pg_index i JOIN pg_class x ON x.oid = i.indexrelid "
                     "JOIN pg_class t ON t.oid = i.indrelid "
                     "JOIN pg_namespace n ON n.oid = t.relnamespace "
                     "WHERE n.nspname = 'outbound_request_store' AND t.relname = 'request' "
                     "AND x.relname = 'request_prune_idx' AND i.indisvalid "
                     "AND i.indpred IS NOT NULL AND "
                     "pg_get_expr(i.indpred, i.indrelid) LIKE '%ordering_key%'") &&
           probe_one(conn, "the attempt foreign key does not cascade",
                     "SELECT count(*) FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid "
                     "JOIN pg_namespace n ON n.oid = t.relnamespace "
                     "WHERE n.nspname = 'outbound_request_store' AND t.relname = 'attempt' "
                     "AND c.contype = 'f' AND c.convalidated AND c.confdeltype = 'c' "
                     "AND c.confrelid = 'outbound_request_store.request'::regclass") &&
           // tgtype bits: ROW 1, BEFORE 2, DELETE 8, so 11 is exactly BEFORE DELETE FOR EACH ROW;
           // tgenabled 'O' fires in the normal session mode; no WHEN clause may skip a row.
           probe_one(conn, "the tombstone trigger on request is missing, disabled or altered",
                     "SELECT count(*) FROM pg_trigger g JOIN pg_class t ON t.oid = g.tgrelid "
                     "JOIN pg_namespace n ON n.oid = t.relnamespace "
                     "JOIN pg_proc p ON p.oid = g.tgfoid "
                     "WHERE n.nspname = 'outbound_request_store' AND t.relname = 'request' "
                     "AND g.tgname = 'request_keep_tombstone' AND NOT g.tgisinternal "
                     "AND g.tgenabled = 'O' AND (g.tgtype & 127) = 11 AND g.tgqual IS NULL "
                     "AND p.proname = 'request_keep_tombstone'") &&
           // The same reasoning for migration 4: without the index the payload-drop pass scans
           // the table, and without a validated CHECK a request whose payload is gone could be
           // put back in the queue and sent with empty variables.
           probe_one(conn, "the payload drop index is missing",
                     "SELECT count(*) FROM pg_index i JOIN pg_class x ON x.oid = i.indexrelid "
                     "JOIN pg_class t ON t.oid = i.indrelid "
                     "JOIN pg_namespace n ON n.oid = t.relnamespace "
                     "WHERE n.nspname = 'outbound_request_store' AND t.relname = 'request' "
                     "AND x.relname = 'request_payload_drop_idx' AND i.indisvalid "
                     "AND i.indpred IS NOT NULL AND "
                     "pg_get_expr(i.indpred, i.indrelid) LIKE '%ordering_key%'") &&
           probe_one(conn, "the payload drop check is missing or not validated",
                     "SELECT count(*) FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid "
                     "JOIN pg_namespace n ON n.oid = t.relnamespace "
                     "WHERE n.nspname = 'outbound_request_store' AND t.relname = 'request' "
                     "AND c.conname = 'request_payload_drop_needs_end' AND c.contype = 'c' "
                     "AND c.convalidated") &&
           // The same reasoning for migration 5. Without the sequence a keyed enqueue fails;
           // without the unique index or the CHECK two requests of a key could share a position
           // or hold one without the other; without the partial index the claim's probe would walk
           // a key's history; and a prune, payload-drop or per-submitter index that still has
           // the older predicate would not serve the statements that now use the newer one.
           probe_one(
               conn, "the ordering sequence is missing",
               "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
               "WHERE n.nspname = 'outbound_request_store' AND c.relname = "
               "'request_ordering_seq' AND c.relkind = 'S'") &&
           // A later position is a later commit only while the sequence hands out one number at
           // a time: with a cache, each session would take a block ahead and the numbers would
           // leave the sequence out of commit order.
           probe_one(conn, "the ordering sequence caches more than one number",
                     "SELECT count(*) FROM pg_sequence s JOIN pg_class c ON c.oid = s.seqrelid "
                     "JOIN pg_namespace n ON n.oid = c.relnamespace "
                     "WHERE n.nspname = 'outbound_request_store' AND c.relname = "
                     "'request_ordering_seq' AND s.seqcache = 1") &&
           probe_one(conn, "the ordering check is missing or not validated",
                     "SELECT count(*) FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid "
                     "JOIN pg_namespace n ON n.oid = t.relnamespace "
                     "WHERE n.nspname = 'outbound_request_store' AND t.relname = 'request' "
                     "AND c.conname = 'request_ordering_seq_with_key' AND c.contype = 'c' "
                     "AND c.convalidated") &&
           probe_one(conn, "the unique index on the ordering sequence number is missing",
                     "SELECT count(*) FROM pg_index i JOIN pg_class x ON x.oid = i.indexrelid "
                     "JOIN pg_class t ON t.oid = i.indrelid "
                     "JOIN pg_namespace n ON n.oid = t.relnamespace "
                     "WHERE n.nspname = 'outbound_request_store' AND t.relname = 'request' "
                     "AND x.relname = 'request_ordering_seq_idx' AND i.indisvalid "
                     "AND i.indisunique AND i.indnatts = 1 AND i.indpred IS NOT NULL") &&
           probe_one(conn, "the ordering claim index is missing",
                     "SELECT count(*) FROM pg_index i JOIN pg_class x ON x.oid = i.indexrelid "
                     "JOIN pg_class t ON t.oid = i.indrelid "
                     "JOIN pg_namespace n ON n.oid = t.relnamespace "
                     "WHERE n.nspname = 'outbound_request_store' AND t.relname = 'request' "
                     "AND x.relname = 'request_ordering_block_idx' AND i.indisvalid "
                     "AND i.indnatts = 4 AND i.indpred IS NOT NULL") &&
           probe_one(conn, "the per-submitter queue index does not count a keyed dead request",
                     "SELECT count(*) FROM pg_index i JOIN pg_class x ON x.oid = i.indexrelid "
                     "JOIN pg_class t ON t.oid = i.indrelid "
                     "JOIN pg_namespace n ON n.oid = t.relnamespace "
                     "WHERE n.nspname = 'outbound_request_store' AND t.relname = 'request' "
                     "AND x.relname = 'request_submitter_queue_idx' AND i.indisvalid "
                     "AND i.indpred IS NOT NULL AND "
                     "pg_get_expr(i.indpred, i.indrelid) LIKE '%ordering_key%'") &&
           // The same reasoning for migration 6. Without the four checks a request could hold an
           // open check in a state the sender never claims it from, or a claim mark without a
           // check, and a check left open on a `pending` or `retry_wait` request would let the
           // request be sent again; without the partial index the claim's check arm would scan
           // every request.
           probe_one(conn, "the check constraints on request are missing or not validated",
                     "SELECT (count(*) = 4)::int FROM pg_constraint c JOIN pg_class t ON t.oid = "
                     "c.conrelid "
                     "JOIN pg_namespace n ON n.oid = t.relnamespace "
                     "WHERE n.nspname = 'outbound_request_store' AND t.relname = 'request' "
                     "AND c.contype = 'c' AND c.convalidated AND c.conname IN "
                     "('request_probe_times_together', 'request_probe_open_state', "
                     "'request_probe_claim_state', 'request_probe_delay_state')") &&
           probe_one(conn, "the check claim index is missing",
                     "SELECT count(*) FROM pg_index i JOIN pg_class x ON x.oid = i.indexrelid "
                     "JOIN pg_class t ON t.oid = i.indrelid "
                     "JOIN pg_namespace n ON n.oid = t.relnamespace "
                     "WHERE n.nspname = 'outbound_request_store' AND t.relname = 'request' "
                     "AND x.relname = 'request_probe_idx' AND i.indisvalid "
                     "AND i.indnatts = 1 AND i.indpred IS NOT NULL AND "
                     "pg_get_expr(i.indpred, i.indrelid) LIKE '%probe_deadline%'") &&
           // The same reasoning for migration 7. Without the four checks a send count below zero
           // or a result outside the three could be stored, and the look would act on it; without
           // the partial index the look's pick would scan every request.
           probe_one(conn, "the duplicate look constraints are missing or not validated",
                     "SELECT (count(*) = 4)::int FROM pg_constraint c JOIN pg_class t ON t.oid = "
                     "c.conrelid "
                     "JOIN pg_namespace n ON n.oid = t.relnamespace "
                     "WHERE n.nspname = 'outbound_request_store' AND t.relname = 'request' "
                     "AND c.contype = 'c' AND c.convalidated AND c.conname IN "
                     "('request_effect_sends_nonneg', 'request_dup_generation_positive', "
                     "'request_dup_rows_nonneg', 'request_dup_result_known')") &&
           probe_one(conn, "the duplicate look index is missing",
                     "SELECT count(*) FROM pg_index i JOIN pg_class x ON x.oid = i.indexrelid "
                     "JOIN pg_class t ON t.oid = i.indrelid "
                     "JOIN pg_namespace n ON n.oid = t.relnamespace "
                     "WHERE n.nspname = 'outbound_request_store' AND t.relname = 'request' "
                     "AND x.relname = 'request_duplicate_look_idx' AND i.indisvalid "
                     "AND i.indnatts = 1 AND i.indpred IS NOT NULL AND "
                     "pg_get_expr(i.indpred, i.indrelid) LIKE '%effect_sends%'");
}

/// The three bounds of one write transaction, each the stricter of the connection's own setting
/// and ours. Exactly three rows must come back: a missing setting would leave one bound unset.
bool set_write_bounds(PGconn* conn) {
    const pg::PgResult bound = pg::exec_params(
        conn,
        "SELECT set_config(s.name, (CASE WHEN s.cur > 0 AND s.cur < s.cap THEN s.cur ELSE s.cap "
        "END)::text || 'ms', true) FROM (SELECT p.name, p.setting::bigint AS cur, v.cap "
        "FROM pg_settings p JOIN (VALUES ('idle_in_transaction_session_timeout', $1::bigint), "
        "('lock_timeout', $2::bigint), ('statement_timeout', $3::bigint)) AS v(name, cap) "
        "ON v.name = p.name) s",
        std::vector<std::string>{std::to_string(kEnqueueIdle.count()),
                                 std::to_string(kEnqueueLockWait.count()),
                                 std::to_string(kEnqueueStatement.count())});
    if (bound.status() != PGRES_TUPLES_OK || PQntuples(bound.get()) != 3) {
        spdlog::warn("outbound_request_store: {}", failure(bound, "write bounds not set"));
        return false;
    }
    return true;
}

/// A statement of the enqueue transaction failed: log it and set `fault`. A wait that went past
/// lock_timeout, or a statement cancelled by statement_timeout, is Busy; anything else leaves
/// DbError. Returns false.
bool statement_failed(const pg::PgResult& res, const char* step, Error& fault) {
    if (sqlstate_is(res, kLockNotAvailable) || sqlstate_is(res, kQueryCanceled)) {
        spdlog::warn("outbound_request_store: gave up waiting at {}", step);
        fault = Error::Busy;
    } else {
        spdlog::error("outbound_request_store: {}", failure(res, step));
        fault = Error::DbError;
    }
    return false;
}

/// The queue count under the caps: the queued requests, their rendered bytes and the requests of
/// one submitter ($1) that count toward its own cap. One statement of three scalar subqueries, so
/// the three figures come from one snapshot, as the enqueue transaction's cap check needs. The
/// global count and the byte sum read the four queued states only: an unreleased keyed `dead`
/// request is not work the sender still has to do, so it counts toward its own submitter's cap and
/// nothing else, and an unkeyed `dead` request is not read at all. The per-submitter count reads
/// the rows of kCountsTowardCapSql (the four queued states and a `dead` request that carries an
/// ordering key, which holds its key and its payload until an operator releases it) of that
/// submitter only; it restricts `submitter` in the WHERE and puts the whole cap predicate in
/// parentheses, so it can be served by the per-submitter partial index, whose predicate is that
/// text. Columns: the global count, the queued bytes, the submitter's count.
const std::string& cap_sql() {
    static const std::string sql =
        std::string{"SELECT "
                    "(SELECT count(*) FROM outbound_request_store.request WHERE state IN "
                    "('pending','sending','retry_wait','needs_resolution')), "
                    "(SELECT COALESCE(sum(body_bytes), 0) FROM outbound_request_store.request "
                    "WHERE state IN ('pending','sending','retry_wait','needs_resolution')), "
                    "(SELECT count(*) FROM outbound_request_store.request WHERE submitter = $1 "
                    "AND ("} +
        std::string{kCountsTowardCapSql} + "))";
    return sql;
}

/// The per-state counts and rendered bytes (count_queue): every state, or only the four queued
/// states (the gauge refresh after a write, which must not count the ended rows). Same columns.
constexpr const char* kCountAllSql = "SELECT state, count(*), COALESCE(sum(body_bytes), 0) FROM "
                                     "outbound_request_store.request GROUP BY state";
constexpr const char* kCountQueuedSql =
    "SELECT state, count(*), COALESCE(sum(body_bytes), 0) FROM "
    "outbound_request_store.request WHERE state IN "
    "('pending','sending','retry_wait','needs_resolution') GROUP BY state";

/// The first request of a caller key ($1 the namespace key as hex, $2 the caller key): the live
/// request, or, once it has been deleted, its tombstone. ONE statement, so both tables are read in
/// one snapshot: the retention pass deletes a request and writes its tombstone in one transaction,
/// so this statement sees the request or the tombstone, never neither. Two statements in READ
/// COMMITTED could read the tombstone table just before that transaction commits and the request
/// table just after it. The live row sorts first; a key has at most one of the two in practice.
/// Columns: the request id, the state, the payload digest in hex.
constexpr const char* kKeyLookupSql =
    "SELECT id, state, payload_digest FROM ("
    "SELECT 0 AS source, id::text AS id, state, encode(payload_digest, 'hex') AS payload_digest "
    "FROM outbound_request_store.request "
    "WHERE namespace_key = decode($1, 'hex') AND caller_key = $2 "
    "UNION ALL "
    "SELECT 1, request_id::text, state, encode(payload_digest, 'hex') "
    "FROM outbound_request_store.dedup_tombstone "
    "WHERE namespace_key = decode($1, 'hex') AND caller_key = $2"
    ") first_request ORDER BY source LIMIT 1";

struct Existing {
    std::string id;
    RequestState state = RequestState::Pending;
    std::string payload_digest_hex;
};

/// The highest ordering number any request holds, and the ordering sequence's own position
/// (`last_value`, and whether that value has been handed out). Read in one statement, so the three
/// figures are read together; the sequence is moved by a separate statement, after they are judged.
constexpr const char* kOrderingSequenceStateSql =
    "SELECT (SELECT max(ordering_seq) FROM outbound_request_store.request), s.last_value, "
    "s.is_called::int FROM outbound_request_store.request_ordering_seq s";
constexpr const char* kOrderingSequenceMoveSql =
    "SELECT setval('outbound_request_store.request_ordering_seq', $1::bigint)";

/// Moves the ordering sequence forward when a request holds a number the sequence would hand out
/// again. A restore of the request table alone, or a manual change of the sequence, can leave the
/// sequence behind the stored numbers: the next keyed submit would then collide with a stored
/// number, or take a place before requests that were queued earlier. The sequence moves only
/// forward: the next number handed out is then greater than every stored one. It never moves
/// backward, and a sequence that is already ahead is left as it is.
///
/// The move runs under the enqueue lock, so no enqueue takes a number between the read and the
/// move. The wait for that lock is the boot bound (kBootLockWait), longer than a request's; if it
/// runs out, the store does not open. The same hazard while the server runs is closed by the keyed
/// insert in enqueue, which takes a position above every committed one. `moved`, with the next
/// number before and after, is meaningful only when the function returns true. False means the
/// transaction could not be run or committed (no connection, or BEGIN, a statement or the commit
/// failed), the state read was not what the schema promises, or a keyed request is stored and
/// either the sequence has handed out the largest number an ordering position can hold or the
/// highest stored position is that number: no next number exists to move to or stay ahead with, so
/// the store must not open. With no keyed request stored the function returns true before either
/// check, whatever the sequence holds; a keyed insert then fails at the sequence's next value if
/// the sequence has no number left.
bool bring_ordering_sequence_forward(pg::PgPool& pool, bool& moved, std::int64_t& next_before,
                                     std::int64_t& next_after) {
    moved = false;
    return pool.with_txn([&](PGconn* conn) {
        if (!set_write_bounds(conn))
            return false;
        // Boot only: wait for the enqueue lock longer than a request does, then refuse to open as
        // before. The two bounds replace the ones set above for this transaction alone.
        const pg::PgResult boot_bounds = pg::exec_params(
            conn,
            "SELECT set_config('lock_timeout', $1, true), set_config('statement_timeout', $2, "
            "true)",
            std::vector<std::string>{std::to_string(kBootLockWait.count()) + "ms",
                                     std::to_string(kBootStatement.count()) + "ms"});
        if (boot_bounds.status() != PGRES_TUPLES_OK || PQntuples(boot_bounds.get()) != 1) {
            spdlog::error("OutboundRequestStore: {}",
                          failure(boot_bounds, "ordering sequence bounds not set"));
            return false;
        }
        const pg::PgResult lock =
            pg::exec_params(conn, kEnqueueLockSql, std::vector<std::string>{});
        if (lock.status() != PGRES_TUPLES_OK) {
            spdlog::error("OutboundRequestStore: {}",
                          failure(lock, "ordering sequence lock failed"));
            return false;
        }
        const pg::PgResult state =
            pg::exec_params(conn, kOrderingSequenceStateSql, std::vector<std::string>{});
        if (state.status() != PGRES_TUPLES_OK || PQntuples(state.get()) != 1) {
            spdlog::error("OutboundRequestStore: {}",
                          failure(state, "ordering sequence read failed"));
            return false;
        }
        const auto last = int_at(state, 0, 1);
        const auto called = int_at(state, 0, 2);
        if (!last || !called || (*called != 0 && *called != 1)) {
            spdlog::error("OutboundRequestStore: the ordering sequence answered an unexpected row");
            return false;
        }
        if (is_null(state, 0, 0))
            return true; // no keyed request: nothing to stay ahead of
        const auto highest = int_at(state, 0, 0);
        if (!highest) {
            spdlog::error("OutboundRequestStore: the ordering sequence answered an unexpected row");
            return false;
        }
        // The next number the sequence hands out: `last` once it has not been taken, else the one
        // after it. It must be greater than the highest stored number. These checks run only when a
        // keyed request is stored (the early return above). If the sequence has handed out the
        // largest number it holds, or the highest stored number is that number, there is no next
        // number to move to or stay ahead with, and the sum would overflow: the store stays closed
        // and says why.
        if (*called != 0 && *last == std::numeric_limits<std::int64_t>::max()) {
            spdlog::error("OutboundRequestStore: the ordering sequence has handed out the largest "
                          "number it holds and has no next number");
            return false;
        }
        const std::int64_t next = *called != 0 ? *last + 1 : *last;
        if (next > *highest)
            return true;
        if (*highest == std::numeric_limits<std::int64_t>::max()) {
            spdlog::error("OutboundRequestStore: a stored request holds the largest ordering "
                          "number, so the sequence cannot be moved past it");
            return false;
        }
        const pg::PgResult move = pg::exec_params(
            conn, kOrderingSequenceMoveSql, std::vector<std::string>{std::to_string(*highest)});
        if (move.status() != PGRES_TUPLES_OK || PQntuples(move.get()) != 1) {
            spdlog::error("OutboundRequestStore: {}",
                          failure(move, "ordering sequence move failed"));
            return false;
        }
        next_before = next;
        next_after = *highest + 1;
        moved = true;
        return true;
    });
}

} // namespace

OutboundRequestStore::OutboundRequestStore(pg::PgPool& pool) : pool_(pool) {
    auto lease = pool_.acquire(); // construction only
    if (!lease) {
        spdlog::error("OutboundRequestStore: no database connection at construction ({})",
                      pool_.last_error());
        return;
    }
    if (!pg::PgMigrationRunner::run(lease.get(), kStoreName, migrations())) {
        spdlog::error("OutboundRequestStore: schema migration failed");
        return;
    }
    if (!schema_sound(lease.get()))
        return;
    // The migration step's connection goes back to the pool before the sequence is repaired,
    // which takes its own transaction.
    lease.reset();
    bool moved = false;
    std::int64_t next_before = 0;
    std::int64_t next_after = 0;
    if (!bring_ordering_sequence_forward(pool_, moved, next_before, next_after)) {
        spdlog::error("OutboundRequestStore: the ordering sequence could not be checked; "
                      "the store stays closed");
        return;
    }
    if (moved)
        spdlog::warn("OutboundRequestStore: the ordering sequence was behind the stored requests "
                     "and was moved forward (next number {} -> {})",
                     next_before, next_after);
    open_ = true;
    spdlog::info("OutboundRequestStore initialized (schema {})", kStoreName);
}

void OutboundRequestStore::set_metrics(yuzu::MetricsRegistry* metrics) {
    metrics_ = metrics;
    if (!metrics_)
        return;
    metrics_->describe(kRequestsMetric, "Outbound requests that entered a state, by state",
                       "counter");
    metrics_->describe(kDepthMetric, "Outbound requests held, by state", "gauge");
    metrics_->describe(kBytesMetric, "Rendered body bytes of the queued outbound requests",
                       "gauge");
    metrics_->describe(kDegradeMetric, "Outbound request store reads that failed, by reason",
                       "counter");
    for (const char* reason : {kReasonStoreNotOpen, kReasonPoolTimeout, kReasonQueryError})
        metrics_->counter(kDegradeMetric, {{"reason", reason}});
    for (std::size_t i = 0; i < kRequestStateCount; ++i) {
        const std::string state{state_name(static_cast<RequestState>(i))};
        metrics_->counter(kRequestsMetric, {{"state", state}});
        metrics_->gauge(kDepthMetric, {{"state", state}});
    }
    metrics_->gauge(kBytesMetric);
    metrics_->describe(kNeedsResolutionMetric,
                       "Outbound requests waiting in needs_resolution for an operator", "gauge");
    metrics_->describe(kNeedsResolutionAgeMetric,
                       "Seconds the oldest outbound request has waited in needs_resolution "
                       "(0 when none)",
                       "gauge");
    metrics_->gauge(kNeedsResolutionMetric);
    metrics_->gauge(kNeedsResolutionAgeMetric);
    metrics_->describe(kProbesOpenMetric,
                       "Outbound requests in needs_resolution whose check of an unclear send is "
                       "open (its deadline is still ahead)",
                       "gauge");
    metrics_->gauge(kProbesOpenMetric);
    metrics_->describe(kOldestDueAgeMetric,
                       "Seconds the oldest due outbound request has waited past its next attempt "
                       "or check time (0 when none is due)",
                       "gauge");
    metrics_->gauge(kOldestDueAgeMetric);
    metrics_->describe(kPayloadsOverdueMetric,
                       "Ended outbound requests whose variables are still held more than 31 days "
                       "after they ended (0 when none)",
                       "gauge");
    metrics_->gauge(kPayloadsOverdueMetric);
}

std::string payload_overdue_count_sql() {
    const std::string expr{kPayloadDroppableAtSql};
    return "SELECT count(*) FROM outbound_request_store.request WHERE (" + expr +
           ") IS NOT NULL AND (" + expr +
           ") < (EXTRACT(EPOCH FROM now()) * 1000)::bigint - $1::bigint AND "
           "octet_length(variables) > 0";
}

void OutboundRequestStore::refresh_depth_gauges() const {
    if (!metrics_)
        return;
    // The overdue gauge and the resolution gauges are read whether or not the queue counts were:
    // one failed read leaves only its own gauges as they were.
    refresh_payload_overdue_gauge();
    refresh_resolution_gauges();
    const auto counts = count_queue();
    if (!counts)
        return;
    for (std::size_t i = 0; i < kRequestStateCount; ++i)
        metrics_
            ->gauge(kDepthMetric,
                    {{"state", std::string{state_name(static_cast<RequestState>(i))}}})
            .set(static_cast<double>(counts->by_state[i]));
    metrics_->gauge(kBytesMetric).set(static_cast<double>(counts->queued_bytes));
}

void OutboundRequestStore::refresh_payload_overdue_gauge() const {
    if (!metrics_)
        return;
    if (!open_) {
        count_degrade(metrics_, kReasonStoreNotOpen);
        return;
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics_, kReasonPoolTimeout);
        return;
    }
    const std::string sql = payload_overdue_count_sql();
    const pg::PgResult res = pg::exec_params(
        lease.get(), sql.c_str(), std::vector<std::string>{std::to_string(kPayloadOverdueAfterMs)});
    const auto count = res.status() == PGRES_TUPLES_OK && PQntuples(res.get()) == 1
                           ? int_at(res, 0, 0)
                           : std::nullopt;
    if (!count) {
        spdlog::warn("outbound_request_store: {}", failure(res, "overdue payload count failed"));
        count_degrade(metrics_, kReasonQueryError);
        return;
    }
    metrics_->gauge(kPayloadsOverdueMetric).set(static_cast<double>(*count));
}

void OutboundRequestStore::refresh_queued_gauges() const {
    if (!metrics_)
        return;
    const auto counts = read_counts(true);
    if (!counts)
        return;
    for (std::size_t i = 0; i < kRequestStateCount; ++i) {
        const auto state = static_cast<RequestState>(i);
        if (!counts_toward_queue(state))
            continue;
        metrics_->gauge(kDepthMetric, {{"state", std::string{state_name(state)}}})
            .set(static_cast<double>(counts->by_state[i]));
    }
    metrics_->gauge(kBytesMetric).set(static_cast<double>(counts->queued_bytes));
    refresh_resolution_gauges();
}

OutboundRequestStore::Result<EnqueueOutcome> OutboundRequestStore::enqueue(const NewRequest& req) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    if (req.ttl < std::chrono::seconds{1} || req.ttl > kMaxTtl)
        return std::unexpected(Error::BadTtl);
    if (req.variables.size() > kMaxVariablesBytes || req.body_bytes < 0)
        return std::unexpected(Error::BadVariables);
    if (req.token_id && (req.token_id->empty() || req.token_id->size() > kMaxTokenIdBytes))
        return std::unexpected(Error::BadSubmitter);
    if (req.ordering_key && !valid_ordering_key(*req.ordering_key))
        return std::unexpected(Error::BadOrderingKey);

    const std::string ns_hex = to_hex(req.namespace_key);
    const std::string payload_hex = to_hex(req.payload_digest);
    EnqueueOutcome outcome;
    bool ran = false;
    Error fault = Error::DbError;

    // The transaction is a plain BEGIN: no isolation level is set, so it runs at the server's
    // default, READ COMMITTED. That is enough because the advisory lock below is taken first and
    // every later statement takes a fresh snapshot: a transaction that waited for the lock sees
    // the rows the holder committed before it released the lock, so the key lookup, the cap
    // count and the insert run one at a time.
    const bool committed = pool_.with_txn_for(kWriteTimeout, [&](PGconn* conn) {
        ran = true;
        if (!set_write_bounds(conn)) {
            fault = Error::Unavailable;
            return false;
        }
        const pg::PgResult lock =
            pg::exec_params(conn, kEnqueueLockSql, std::vector<std::string>{});
        if (lock.status() != PGRES_TUPLES_OK)
            return statement_failed(lock, "enqueue lock failed", fault);

        // The first request of this key, if any: the live one, or its tombstone.
        const auto lookup = [&](std::optional<Existing>& found) {
            found.reset();
            if (!req.caller_key)
                return true;
            const pg::PgResult res = pg::exec_params(
                conn, kKeyLookupSql, std::vector<std::string>{ns_hex, *req.caller_key});
            if (res.status() != PGRES_TUPLES_OK)
                return statement_failed(res, "key lookup failed", fault);
            if (PQntuples(res.get()) == 0)
                return true;
            const auto state = state_from_name(text_at(res, 0, 1));
            if (PQntuples(res.get()) != 1 || !state || !is_uuid_text(text_at(res, 0, 0))) {
                spdlog::error("outbound_request_store: the key lookup answered an unexpected row");
                return false;
            }
            found =
                Existing{std::string{text_at(res, 0, 0)}, *state, std::string{text_at(res, 0, 2)}};
            return true;
        };
        const auto answer_existing = [&](const Existing& e) {
            if (e.payload_digest_hex != payload_hex) {
                fault = Error::KeyConflict;
                return false;
            }
            outcome = EnqueueOutcome{e.id, e.state, true};
            fault = Error::DbError; // a failed COMMIT after this point is not a refusal
            return true;
        };

        std::optional<Existing> found;
        if (!lookup(found))
            return false;
        if (found)
            return answer_existing(*found);

        // The cap, under the lock, so two enqueues cannot both pass it.
        const pg::PgResult cap =
            pg::exec_params(conn, cap_sql().c_str(), std::vector<std::string>{req.submitter});
        if (cap.status() != PGRES_TUPLES_OK)
            return statement_failed(cap, "queue count failed", fault);
        const auto queued = PQntuples(cap.get()) == 1 ? int_at(cap, 0, 0) : std::nullopt;
        const auto queued_bytes = PQntuples(cap.get()) == 1 ? int_at(cap, 0, 1) : std::nullopt;
        const auto queued_mine = PQntuples(cap.get()) == 1 ? int_at(cap, 0, 2) : std::nullopt;
        if (!queued || !queued_bytes || !queued_mine) {
            spdlog::error("outbound_request_store: the queue count answered an unexpected row");
            return false;
        }
        if (*queued >= kMaxQueuedRequests || *queued_bytes + req.body_bytes > kMaxQueuedBytes ||
            *queued_mine >= kMaxQueuedPerSubmitter) {
            fault = Error::QueueFull;
            return false;
        }

        const pg::PgResult row = pg::exec_params(
            conn,
            "INSERT INTO outbound_request_store.request (connection_id, pack, pack_version, "
            "pack_digest, definition_id, submitter, namespace_key, caller_key, payload_digest, "
            "variables, body_bytes, state, expires_at, token_id, submit_audit_owed, ordering_key, "
            "ordering_seq) VALUES "
            "($1::bigint, $2, "
            "$3::integer, decode($4, 'hex'), $5, $6, decode($7, 'hex'), $8, decode($9, 'hex'), "
            "decode($10, 'hex'), $11::integer, 'pending', "
            "now() + make_interval(secs => $12::double precision), $13, true, $14::text, "
            // The position is taken here, in the transaction that holds the enqueue lock to its
            // commit, so a later number is a later commit. Only a keyed request takes one. It is
            // the sequence's next number, or one more than the highest stored number if that is
            // greater: a sequence that a table restore or a manual change left behind the stored
            // positions while the server runs can then neither collide with a stored position nor
            // place the request before an earlier one. The highest stored number can be read from
            // the unique index on the position. The row is returned with the position and with the
            // number the sequence handed out, which differ only when that guard raised it.
            "CASE WHEN $14::text IS NULL THEN NULL ELSE "
            "GREATEST(nextval('outbound_request_store.request_ordering_seq'), "
            "(SELECT COALESCE(max(ordering_seq), 0) + 1 FROM outbound_request_store.request)) "
            "END) "
            "ON CONFLICT (namespace_key, caller_key) DO NOTHING RETURNING id::text, ordering_seq, "
            "CASE WHEN ordering_seq IS NULL THEN NULL ELSE "
            "currval('outbound_request_store.request_ordering_seq') END",
            std::vector<std::optional<std::string>>{
                std::to_string(req.connection_id), req.pack, std::to_string(req.pack_version),
                to_hex(req.pack_digest), req.definition_id, req.submitter, ns_hex, req.caller_key,
                payload_hex, hex_encode(req.variables), std::to_string(req.body_bytes),
                std::to_string(req.ttl.count()), req.token_id, req.ordering_key});
        if (row.status() != PGRES_TUPLES_OK)
            return statement_failed(row, "insert failed", fault);
        if (PQntuples(row.get()) == 0) {
            // The unique index refused the insert: read the winner instead of failing.
            if (!lookup(found) || !found)
                return false;
            return answer_existing(*found);
        }
        if (PQntuples(row.get()) != 1 || !is_uuid_text(text_at(row, 0, 0)) ||
            PQnfields(row.get()) != 3) {
            spdlog::error("outbound_request_store: the insert answered an unexpected row");
            return false;
        }
        if (!req.ordering_key) {
            if (!is_null(row, 0, 1) || !is_null(row, 0, 2)) {
                spdlog::error("outbound_request_store: the insert answered an unexpected row");
                return false;
            }
        } else {
            const auto position = int_at(row, 0, 1);
            const auto handed_out = int_at(row, 0, 2);
            if (!position || !handed_out || *position < *handed_out) {
                spdlog::error("outbound_request_store: the insert answered an unexpected row");
                return false;
            }
            if (*position != *handed_out) {
                // The guard raised the position: the sequence is behind the stored ones. Move it
                // to the position taken, in this transaction and under the enqueue lock, so the
                // next number handed out is the one after it. It moves forward only: the
                // position is greater than the number the sequence handed out. If the move
                // fails, so does the enqueue, and nothing is stored.
                const pg::PgResult move =
                    pg::exec_params(conn, kOrderingSequenceMoveSql,
                                    std::vector<std::string>{std::to_string(*position)});
                if (move.status() != PGRES_TUPLES_OK || PQntuples(move.get()) != 1)
                    return statement_failed(move, "ordering sequence move failed", fault);
                // Both figures are printed as they are: adding one to either is not safe at the
                // largest number the column holds.
                spdlog::warn("outbound_request_store: the ordering sequence was behind the stored "
                             "requests while serving and was moved forward (the sequence handed "
                             "out {}, the request took position {}, the next number follows it)",
                             *handed_out, *position);
            }
        }
        outcome = EnqueueOutcome{std::string{text_at(row, 0, 0)}, RequestState::Pending, false};
        // From here a failed COMMIT leaves it unknown whether the row exists: say so, never
        // "failed".
        fault = Error::OutcomeUnknown;
        return true;
    });
    if (!committed)
        return std::unexpected(ran ? fault : Error::Unavailable);
    if (!outcome.existing) {
        if (metrics_)
            metrics_->counter(kRequestsMetric, {{"state", std::string{state_name(outcome.state)}}})
                .increment();
        refresh_queued_gauges();
    }
    return outcome;
}

OutboundRequestStore::Result<RequestRecord> OutboundRequestStore::get(std::string_view id,
                                                                      const RequestReadScope& scope,
                                                                      bool with_variables) const {
    if (!open_) {
        count_degrade(metrics_, kReasonStoreNotOpen);
        return std::unexpected(Error::Unavailable);
    }
    if (!is_uuid_text(id))
        return std::unexpected(Error::BadId);
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics_, kReasonPoolTimeout);
        return std::unexpected(Error::Unavailable);
    }
    // Column 33: the earliest earlier request of this request's ordering scope that still holds
    // the key, for a request that is waiting (`pending` or `retry_wait`) and has a key; NULL for
    // every other row. The scope is the connection, the submitter and the key, so the id named is
    // always the same submitter's. The scope is a condition of the WHERE: a request the scope does
    // not admit gives no row, so it is NotFound before anything of it is parsed.
    const std::string sql =
        "SELECT " + record_columns(with_variables) +
        ", (SELECT h.id::text FROM outbound_request_store.request h WHERE "
        "r.ordering_key IS NOT NULL AND r.state IN ('pending','retry_wait') AND "
        "h.connection_id = r.connection_id AND h.submitter = r.submitter AND "
        "h.ordering_key = r.ordering_key AND h.ordering_seq < r.ordering_seq AND h.state IN (" +
        std::string{kOrderingBlockingStatesSql} +
        ") ORDER BY h.ordering_seq LIMIT 1) FROM outbound_request_store.request r "
        "WHERE r.id = $1::uuid AND ($2::text IS NULL OR r.submitter = $2)";
    const pg::PgResult res = pg::exec_params(
        lease.get(), sql.c_str(),
        std::vector<std::optional<std::string>>{std::string{id}, scope.submitter()});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("outbound_request_store: {}", failure(res, "read failed"));
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    if (PQntuples(res.get()) == 0)
        return std::unexpected(Error::NotFound);
    // A row that was fetched and fails its checked parse is UnreadableRow, the one place that
    // code is returned: the query worked and the stored row cannot be shown. A failed query is
    // DbError, above.
    auto record = parse_record(res, 0);
    if (!record || PQnfields(res.get()) != 34) {
        spdlog::error("outbound_request_store: a request row is not what the schema promises");
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::UnreadableRow);
    }
    record->blocked_by = optional_text(res, 0, 33);
    if (record->blocked_by && !is_uuid_text(*record->blocked_by)) {
        spdlog::error("outbound_request_store: a request row is not what the schema promises");
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::UnreadableRow);
    }
    return std::move(*record);
}

OutboundRequestStore::Result<std::vector<RequestRecord>>
OutboundRequestStore::list_by_state(RequestState state, std::size_t limit) const {
    if (!open_) {
        count_degrade(metrics_, kReasonStoreNotOpen);
        return std::unexpected(Error::Unavailable);
    }
    if (state >= RequestState::kCount)
        return std::unexpected(Error::DbError);
    limit = std::min(limit, kMaxRequestPage);
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics_, kReasonPoolTimeout);
        return std::unexpected(Error::Unavailable);
    }
    const std::string sql = "SELECT " + record_columns(false) +
                            " FROM outbound_request_store.request WHERE state = $1 "
                            "ORDER BY created_at, id LIMIT $2::bigint";
    const pg::PgResult res = pg::exec_params(
        lease.get(), sql.c_str(),
        std::vector<std::string>{std::string{state_name(state)}, std::to_string(limit)});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("outbound_request_store: {}", failure(res, "list failed"));
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    std::vector<RequestRecord> out;
    for (int row = 0; row < PQntuples(res.get()); ++row) {
        auto record = parse_record(res, row);
        if (!record) {
            spdlog::error("outbound_request_store: a request row is not what the schema promises");
            count_degrade(metrics_, kReasonQueryError);
            return std::unexpected(Error::DbError);
        }
        out.push_back(std::move(*record));
    }
    return out;
}

OutboundRequestStore::Result<QueueCounts> OutboundRequestStore::count_queue() const {
    return read_counts(false);
}

OutboundRequestStore::Result<QueueCounts>
OutboundRequestStore::read_counts(bool queued_only) const {
    if (!open_) {
        count_degrade(metrics_, kReasonStoreNotOpen);
        return std::unexpected(Error::Unavailable);
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics_, kReasonPoolTimeout);
        return std::unexpected(Error::Unavailable);
    }
    // The queued-only form names the four queued states, the predicate the queue cap's count uses
    // and `request_claim_idx (state, next_attempt_at)` is built for, so that a refresh after each
    // write is not a count of the whole table. The all-states form is for the periodic refresh.
    const pg::PgResult res = pg::exec_params(
        lease.get(), queued_only ? kCountQueuedSql : kCountAllSql, std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("outbound_request_store: {}", failure(res, "count failed"));
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    QueueCounts counts;
    for (int row = 0; row < PQntuples(res.get()); ++row) {
        const auto state = state_from_name(text_at(res, row, 0));
        const auto n = int_at(res, row, 1);
        const auto bytes = int_at(res, row, 2);
        if (!state || !n || !bytes) {
            spdlog::error("outbound_request_store: the count answered an unexpected row");
            count_degrade(metrics_, kReasonQueryError);
            return std::unexpected(Error::DbError);
        }
        counts.by_state[static_cast<std::size_t>(*state)] = *n;
        if (counts_toward_queue(*state))
            counts.queued_bytes += *bytes;
    }
    return counts;
}

OutboundRequestStore::Result<std::vector<ConnectionQueueCounts>>
OutboundRequestStore::count_by_connection() const {
    if (!open_) {
        count_degrade(metrics_, kReasonStoreNotOpen);
        return std::unexpected(Error::Unavailable);
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics_, kReasonPoolTimeout);
        return std::unexpected(Error::Unavailable);
    }
    const pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT connection_id, state, count(*), count(*) FILTER (WHERE probe_deadline > now()) "
        "FROM outbound_request_store.request WHERE state "
        "IN ('pending','sending','retry_wait','needs_resolution') GROUP BY connection_id, state",
        std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("outbound_request_store: {}", failure(res, "per-connection count failed"));
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    std::vector<ConnectionQueueCounts> out;
    for (int row = 0; row < PQntuples(res.get()); ++row) {
        const auto connection = int_at(res, row, 0);
        const auto state = state_from_name(text_at(res, row, 1));
        const auto n = int_at(res, row, 2);
        const auto open = int_at(res, row, 3);
        if (!connection || !state || !n || *n < 0 || !open || *open < 0 || *open > *n) {
            spdlog::error("outbound_request_store: the per-connection count answered an "
                          "unexpected row");
            count_degrade(metrics_, kReasonQueryError);
            return std::unexpected(Error::DbError);
        }
        auto at = std::ranges::find(out, *connection, &ConnectionQueueCounts::connection_id);
        if (at == out.end()) {
            out.push_back(ConnectionQueueCounts{*connection, {}});
            at = out.end() - 1;
        }
        QueueDepth& depth = at->depth;
        switch (*state) {
        case RequestState::Pending:
            depth.pending = *n;
            break;
        case RequestState::Sending:
            depth.sending = *n;
            break;
        case RequestState::RetryWait:
            depth.retry_wait = *n;
            break;
        case RequestState::NeedsResolution:
            depth.needs_resolution = *n;
            depth.checking = *open;
            break;
        default:
            spdlog::error("outbound_request_store: the per-connection count answered a state it "
                          "did not ask for");
            count_degrade(metrics_, kReasonQueryError);
            return std::unexpected(Error::DbError);
        }
    }
    std::ranges::sort(out, {}, &ConnectionQueueCounts::connection_id);
    return out;
}

OutboundRequestStore::Result<std::vector<std::string>>
OutboundRequestStore::expire_due(std::size_t limit) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    limit = std::min(limit, kMaxRequestPage);
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(Error::Unavailable);
    // The clock is now(): no process time is bound. SKIP LOCKED leaves a row another transaction
    // holds (a claim, in 1.6) for the next call. A row whose audit flag is set keeps its stored
    // reason (the earlier attempt's outcome, which the reconciler still owes a row for); the
    // state still becomes `expired`.
    const pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE outbound_request_store.request SET state = 'expired', "
        "outcome_reason = CASE WHEN audit_owed AND outcome_reason IS NOT NULL THEN outcome_reason "
        "ELSE 'expired_unsent' END, updated_at = now() WHERE id IN ("
        "SELECT id FROM outbound_request_store.request WHERE state IN ('pending','retry_wait') "
        "AND expires_at <= now() ORDER BY expires_at, id LIMIT $1::bigint FOR UPDATE SKIP LOCKED) "
        "AND state IN ('pending','retry_wait') RETURNING id::text",
        std::vector<std::string>{std::to_string(limit)});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("outbound_request_store: {}", failure(res, "expire failed"));
        return std::unexpected(Error::DbError);
    }
    std::vector<std::string> ids;
    for (int row = 0; row < PQntuples(res.get()); ++row) {
        if (!is_uuid_text(text_at(res, row, 0))) {
            spdlog::error("outbound_request_store: the expire answered an unexpected row");
            return std::unexpected(Error::DbError);
        }
        ids.emplace_back(text_at(res, row, 0));
    }
    if (!ids.empty()) {
        if (metrics_)
            metrics_->counter(kRequestsMetric, {{"state", "expired"}})
                .increment(static_cast<double>(ids.size()));
        refresh_queued_gauges();
    }
    return ids;
}

// --- the sender's writes (PR 1.6) ------------------------------------------------------------

namespace {

/// The leader fence of `fence` as an SQL boolean, composed into the writing statement itself.
std::string fence_sql(const LeaderFence& fence) {
    return LeaderElector::epoch_fence_sql(fence.lock_name, fence.epoch);
}

/// Run `fn` in one write transaction with the three bounds set. Unavailable when no transaction
/// began, the fault `fn` set when it returned false, DbError otherwise.
template <class Fn> std::expected<void, Error> in_write_txn(pg::PgPool& pool, Fn&& fn) {
    bool ran = false;
    Error fault = Error::DbError;
    const bool committed = pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) {
        ran = true;
        if (!set_write_bounds(conn)) {
            fault = Error::Unavailable;
            return false;
        }
        return fn(conn, fault);
    });
    if (committed)
        return {};
    return std::unexpected(ran ? fault : Error::Unavailable);
}

bool ids_ok(std::string_view id, std::string_view token) {
    return is_uuid_text(id) && is_uuid_text(token);
}

/// A statement with a RETURNING of one column: the number of rows, or nullopt (the fault is set).
std::optional<int> returning_rows(const pg::PgResult& res, const char* step, Error& fault) {
    if (res.status() != PGRES_TUPLES_OK) {
        statement_failed(res, step, fault);
        return std::nullopt;
    }
    return PQntuples(res.get());
}

/// "attempt row exists for the request's current token", as an SQL predicate on alias `r`.
constexpr const char* kHadIntent =
    "EXISTS (SELECT 1 FROM outbound_request_store.attempt a WHERE a.request_id = r.id AND "
    "a.attempt_token = r.attempt_token)";

} // namespace

OutboundRequestStore::Result<std::optional<RequestRecord>>
OutboundRequestStore::claim_next(const LeaderFence& fence, std::chrono::seconds ttl,
                                 std::span<const std::int64_t> excluded_connections) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    if (ttl < std::chrono::seconds{1})
        return std::unexpected(Error::BadTtl);
    std::vector<std::string> excluded_text;
    excluded_text.reserve(excluded_connections.size());
    for (const std::int64_t id : excluded_connections)
        excluded_text.push_back(std::to_string(id));
    const std::vector<std::string_view> excluded_views(excluded_text.begin(), excluded_text.end());
    const std::string excluded_array = pg::to_text_array(excluded_views);
    std::optional<RequestRecord> claimed;
    const auto done = in_write_txn(pool_, [&](PGconn* conn, Error& fault) {
        // The claim lock first, so two claimers cannot both pass the "nothing of this connection
        // is sending" check under READ COMMITTED: a claimer that waited for the lock sees what
        // the holder committed before it released the lock.
        const pg::PgResult lock = pg::exec_params(conn, kClaimLockSql, std::vector<std::string>{});
        if (lock.status() != PGRES_TUPLES_OK)
            return statement_failed(lock, "claim lock failed", fault);
        // One statement: pick the oldest due row of a connection that has none sending (a row
        // another transaction holds is skipped), claim it and return it, all under the epoch
        // fence. The check counts ANY sending row, one whose claim has expired included: its
        // sender may still be sending, so the connection is used again only once reclaim has
        // resolved it. A connection in the caller's exclusion set is never picked, so the row
        // keeps its attempt count. The clock is now(). A `retry_wait` request that still owes its
        // earlier attempt's outcome audit row (`audit_owed`) is not picked: a claim would end in
        // a settle that replaces the state and reason the reconciler builds that row from, so the
        // row would be lost. It is picked once the row is stored (the sender's own write, the
        // reconciler, or an operator action that writes it first). The guard reads `audit_owed`
        // only, never `submit_audit_owed`. A `pending` request is picked whatever its flag says:
        // no statement of this store leaves one owed, and a row built from `pending` is refused,
        // so holding it would only hold it (and its key) until it expires.
        //
        // Two arms, one pick, so a send and a check share one due-time order and neither starves
        // the other: the send arm (the first test of the WHERE), and the check arm, a
        // `needs_resolution` request with an open check that owes no outcome row, whose next check
        // has come (`probe_next_at`) and whose deadline has not. The check arm ignores `expires_at`
        // (a check is a read) and the ordering rule (the request is the head of its key itself);
        // the one-sending rule and the exclusion set apply to both. The claim of a check sets
        // `claim_is_probe`; the outer WHERE repeats the check arm's guards and the send arm's state
        // and owed-row guards (not its time and expiry tests), so a row whose state or owed flag
        // changed since the pick is not claimed.
        const std::string send_arm =
            "r.state IN ('pending','retry_wait') AND r.next_attempt_at <= now() AND r.expires_at > "
            "now() AND NOT (r.audit_owed AND r.state = 'retry_wait')";
        const std::string check_arm =
            "r.state = 'needs_resolution' AND NOT r.audit_owed AND r.probe_next_at <= now() AND "
            "now() < r.probe_deadline";
        const std::string sql =
            "UPDATE outbound_request_store.request SET state = 'sending', "
            "attempt_token = gen_random_uuid(), "
            "claim_expires_at = now() + make_interval(secs => $1::double precision), "
            "claim_is_probe = (state = 'needs_resolution'), "
            "attempt_no = attempt_no + 1, updated_at = now() WHERE id = ("
            "SELECT r.id FROM outbound_request_store.request r WHERE (" +
            send_arm + " OR " + check_arm +
            ") AND r.connection_id <> ALL($2::bigint[]) "
            "AND NOT EXISTS (SELECT 1 FROM outbound_request_store.request s WHERE "
            "s.connection_id = r.connection_id AND s.state = 'sending') "
            // A keyed request waits for every earlier request of its connection, submitter and
            // key: it is not picked while one of them is pending, sending, retry_wait,
            // needs_resolution or dead. The claim lock makes the check and the claim one step
            // for claimers; a request of the key is enqueued with a larger number or not at all.
            "AND (r.state = 'needs_resolution' OR r.ordering_key IS NULL OR NOT EXISTS (SELECT 1 "
            "FROM outbound_request_store.request h WHERE h.connection_id = r.connection_id AND "
            "h.submitter = r.submitter AND h.ordering_key = r.ordering_key AND "
            "h.ordering_seq < r.ordering_seq AND h.state IN (" +
            std::string{kOrderingBlockingStatesSql} +
            "))) ORDER BY CASE WHEN r.state = 'needs_resolution' THEN r.probe_next_at ELSE "
            "r.next_attempt_at END, r.created_at LIMIT 1 FOR UPDATE OF r SKIP LOCKED) AND "
            "((state IN ('pending','retry_wait') AND NOT (audit_owed AND state = 'retry_wait')) "
            "OR (state = 'needs_resolution' AND NOT audit_owed AND probe_next_at <= now() AND "
            "now() < probe_deadline)) AND " +
            fence_sql(fence) + " RETURNING " + record_columns(true);
        const pg::PgResult res =
            pg::exec_params(conn, sql.c_str(),
                            std::vector<std::string>{std::to_string(ttl.count()), excluded_array});
        const auto rows = returning_rows(res, "claim failed", fault);
        if (!rows)
            return false;
        if (*rows == 0)
            return true;
        auto record = *rows == 1 ? parse_record(res, 0) : std::nullopt;
        if (!record) {
            spdlog::error("outbound_request_store: the claim answered an unexpected row");
            return false;
        }
        claimed = std::move(*record);
        return true;
    });
    if (!done)
        return std::unexpected(done.error());
    if (claimed) {
        if (metrics_)
            metrics_->counter(kRequestsMetric, {{"state", "sending"}}).increment();
        refresh_queued_gauges();
    }
    return claimed;
}

OutboundRequestStore::Result<bool>
OutboundRequestStore::record_send_intent(std::string_view id, std::string_view token,
                                         const LeaderFence& fence,
                                         std::optional<std::chrono::seconds> probe_delay) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    if (!ids_ok(id, token))
        return std::unexpected(Error::BadId);
    if (probe_delay && (probe_delay->count() < 0 || *probe_delay > kMaxProbeDelay))
        return std::unexpected(Error::DbError);
    bool inserted = false;
    const auto done = in_write_txn(pool_, [&](PGconn* conn, Error& fault) {
        // The row is locked first, so a reclaim that checks for an attempt row either sees this
        // insert or finds the row locked and skips it; the same statement checks the token, the
        // claim's expiry and the fence. A token has one intent: a second insert does nothing, and
        // the request row is then left as it was. The request row changes in this statement only
        // when the attempt row was inserted: a send claim stores the settle delay of a definition
        // that finds its record by its key (so a claim lost after this point can still open its
        // check), and the claim of a check counts itself among the checks sent. A delay given on a
        // check claim is not stored. A send claim with a delay also adds itself to `effect_sends`
        // (settle takes a send that ended as not sent back); a check claim, and a send with no
        // delay (any class but C), count nothing.
        const std::string sql =
            "WITH locked AS (SELECT id, attempt_token, attempt_no FROM "
            "outbound_request_store.request WHERE id = $1::uuid AND attempt_token = $2::uuid AND "
            "state = 'sending' AND claim_expires_at > now() AND " +
            fence_sql(fence) +
            " FOR UPDATE), made AS (INSERT INTO outbound_request_store.attempt (request_id, "
            "attempt_token, attempt_no) SELECT id, attempt_token, attempt_no FROM locked "
            "ON CONFLICT DO NOTHING RETURNING request_id) "
            "UPDATE outbound_request_store.request r SET "
            "probe_delay_s = CASE WHEN r.claim_is_probe THEN NULL ELSE $3::integer END, "
            "probe_checks = r.probe_checks + CASE WHEN r.claim_is_probe THEN 1 ELSE 0 END, "
            "effect_sends = r.effect_sends + CASE WHEN NOT r.claim_is_probe AND "
            "$3::integer IS NOT NULL THEN 1 ELSE 0 END "
            "FROM made WHERE r.id = made.request_id RETURNING r.id";
        const pg::PgResult res = pg::exec_params(
            conn, sql.c_str(),
            std::vector<std::optional<std::string>>{
                std::string{id}, std::string{token},
                probe_delay ? std::optional<std::string>{std::to_string(probe_delay->count())}
                            : std::nullopt});
        const auto rows = returning_rows(res, "send intent failed", fault);
        if (!rows)
            return false;
        inserted = *rows == 1;
        return true;
    });
    if (!done)
        return std::unexpected(done.error());
    return inserted;
}

OutboundRequestStore::Result<bool> OutboundRequestStore::settle(std::string_view id,
                                                                std::string_view token,
                                                                const SettleSpec& spec,
                                                                const LeaderFence& fence) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    if (!ids_ok(id, token))
        return std::unexpected(Error::BadId);
    if (!transition_allowed(RequestState::Sending, spec.to) || spec.result.empty() ||
        spec.result.size() > 64 || spec.reason.empty() || spec.reason.size() > 128 ||
        (spec.to != RequestState::RetryWait && spec.delay.count() != 0) || spec.delay.count() < 0)
        return std::unexpected(Error::DbError);
    // The check's steps and their moves. `Open` and `Again` keep the request in needs_resolution
    // with a check open; `End` closes the check in delivered or needs_resolution; a duplicate is
    // recorded only by the closing of a check in needs_resolution. A delay is read by `Open` and
    // `Again` only. A wrong combination is refused here, before any SQL.
    const bool opens_or_repeats = spec.probe == ProbeStep::Open || spec.probe == ProbeStep::Again;
    const bool is_check_claim = spec.probe == ProbeStep::Again || spec.probe == ProbeStep::End;
    if (spec.probe > ProbeStep::End ||
        (opens_or_repeats && spec.to != RequestState::NeedsResolution) ||
        (spec.probe == ProbeStep::End && spec.to != RequestState::Delivered &&
         spec.to != RequestState::NeedsResolution) ||
        (spec.duplicate_found &&
         (spec.probe != ProbeStep::End || spec.to != RequestState::NeedsResolution)) ||
        spec.probe_delay.count() < 0 || spec.probe_delay > kMaxProbeDelay ||
        (!opens_or_repeats && spec.probe_delay.count() != 0))
        return std::unexpected(Error::DbError);
    // A reference belongs to a delivery, is never empty and fits its column.
    if (spec.external_ref && (spec.to != RequestState::Delivered || spec.external_ref->empty() ||
                              spec.external_ref->size() > kMaxExternalRefBytes))
        return std::unexpected(Error::DbError);
    bool settled = false;
    const auto done = in_write_txn(pool_, [&](PGconn* conn, Error& fault) {
        // The claim must be of the kind the step ends: `None` and `Open` end a send, `Again` and
        // `End` a check, so a settle of the wrong kind matches nothing. `Open` sets the next check
        // and the deadline once (the delay, then the limit after it) and counts no check yet;
        // `Again` moves the next check, never past the deadline, and keeps the deadline; `End`
        // clears both. The claim marks are cleared in every case. A send that ended as not sent
        // (the attempt's result text is the reason `not_sent`) gives back the count its intent
        // took, when it was a send claim that stored a check delay; the test reads the row as it
        // was before this statement clears the delay.
        const std::string sql =
            "UPDATE outbound_request_store.request SET state = $3, outcome = $4, "
            "outcome_reason = $5, next_attempt_at = CASE WHEN $6::double precision IS NULL THEN "
            "next_attempt_at ELSE now() + make_interval(secs => $6::double precision) END, "
            "external_ref = COALESCE($7::text, external_ref), "
            "probe_next_at = CASE $8::text WHEN 'open' THEN now() + make_interval(secs => "
            "$9::double precision) WHEN 'again' THEN LEAST(now() + make_interval(secs => "
            "$9::double precision), probe_deadline) WHEN 'end' THEN NULL ELSE probe_next_at END, "
            "probe_deadline = CASE $8::text WHEN 'open' THEN now() + make_interval(secs => "
            "$10::double precision) WHEN 'end' THEN NULL ELSE probe_deadline END, "
            "probe_checks = CASE WHEN $8::text = 'open' THEN 0 ELSE probe_checks END, "
            "duplicate_found = duplicate_found OR $11::boolean, "
            "effect_sends = effect_sends - CASE WHEN $4 = '" +
            std::string{reason::kNotSent} +
            "' AND NOT claim_is_probe AND probe_delay_s IS NOT NULL AND effect_sends > 0 THEN 1 "
            "ELSE 0 END, "
            "claim_is_probe = false, probe_delay_s = NULL, "
            "audit_owed = true, attempt_token = NULL, claim_expires_at = NULL, updated_at = now() "
            "WHERE id = $1::uuid AND attempt_token = $2::uuid AND state = 'sending' AND "
            "claim_is_probe = $12::boolean AND " +
            fence_sql(fence) + " RETURNING id";
        const char* step = "none";
        switch (spec.probe) {
        case ProbeStep::None:
            break;
        case ProbeStep::Open:
            step = "open";
            break;
        case ProbeStep::Again:
            step = "again";
            break;
        case ProbeStep::End:
            step = "end";
            break;
        }
        const std::int64_t delay_s = spec.probe_delay.count();
        const pg::PgResult res =
            pg::exec_params(conn, sql.c_str(),
                            std::vector<std::optional<std::string>>{
                                std::string{id}, std::string{token},
                                std::string{state_name(spec.to)}, spec.result, spec.reason,
                                spec.to == RequestState::RetryWait
                                    ? std::optional<std::string>{std::to_string(spec.delay.count())}
                                    : std::nullopt,
                                spec.external_ref, std::string{step}, std::to_string(delay_s),
                                std::to_string(delay_s + kProbeLimit.count()),
                                spec.duplicate_found ? "t" : "f", is_check_claim ? "t" : "f"});
        const auto rows = returning_rows(res, "settle failed", fault);
        if (!rows)
            return false;
        if (*rows == 0)
            return true; // stale: nothing changed, nothing to roll back
        // The attempt's own result, in the same transaction. A send intent exists for every
        // settle; one that does not is refused, and the claim then ends by reclaim.
        const pg::PgResult attempt = pg::exec_params(
            conn,
            "UPDATE outbound_request_store.attempt SET result = $3, settled_at = now() WHERE "
            "request_id = $1::uuid AND attempt_token = $2::uuid AND result IS NULL RETURNING "
            "request_id",
            std::vector<std::string>{std::string{id}, std::string{token}, spec.result});
        const auto attempt_rows = returning_rows(attempt, "attempt result failed", fault);
        if (!attempt_rows)
            return false;
        if (*attempt_rows != 1) {
            spdlog::error("outbound_request_store: a settle found no open attempt row; refused");
            return false;
        }
        settled = true;
        return true;
    });
    if (!done)
        return std::unexpected(done.error());
    if (settled) {
        if (metrics_)
            metrics_->counter(kRequestsMetric, {{"state", std::string{state_name(spec.to)}}})
                .increment();
        refresh_queued_gauges();
    }
    return settled;
}

OutboundRequestStore::Result<bool> OutboundRequestStore::release_unsent(std::string_view id,
                                                                        std::string_view token,
                                                                        const ReleaseSpec& spec,
                                                                        const LeaderFence& fence) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    if (!ids_ok(id, token))
        return std::unexpected(Error::BadId);
    if ((spec.to != RequestState::RetryWait && spec.to != RequestState::Dead &&
         spec.to != RequestState::NeedsResolution) ||
        !transition_allowed(RequestState::Sending, spec.to) || spec.reason.empty() ||
        spec.reason.size() > 128 || spec.delay.count() < 0)
        return std::unexpected(Error::DbError);
    // `probe_end` means something only for a check, which is the one claim that goes back to
    // needs_resolution.
    const bool for_check = spec.to == RequestState::NeedsResolution;
    const bool ends_check = for_check && spec.probe_end;
    bool released = false;
    const auto done = in_write_txn(pool_, [&](PGconn* conn, Error& fault) {
        // A request with an attempt row is never released: it may have been sent, so only a
        // settle or the reclaim ends it.
        // The claim does not take a `retry_wait` request that owes its row, so a claimed request
        // carries the flag only if it was claimed from `pending` with the flag set (no statement
        // of this store leaves a pending request so). When the flag is set, a give-back to
        // retry_wait keeps the stored reason (the earlier outcome's, which a row is still owed
        // for); a release to dead always writes its own reason.
        //
        // The claim of a check is given back to needs_resolution, and only there; a send claim
        // goes to retry_wait or dead and never to needs_resolution here, so each statement
        // matches only the kind of claim it is for. A check given back keeps its reason and its
        // flag, and is due after the delay, never past its deadline. A check that is ended
        // instead loses both probe times, takes the spec's own reason (a check is claimed
        // only while no row is owed, so there is no earlier reason to keep) and sets the flag
        // when the spec says so.
        const std::string sql =
            "UPDATE outbound_request_store.request r SET state = $3, outcome_reason = CASE WHEN "
            "$3 = 'needs_resolution' AND NOT $7::boolean THEN r.outcome_reason WHEN "
            "r.audit_owed AND $3 = 'retry_wait' THEN r.outcome_reason ELSE $4 END, "
            "next_attempt_at = CASE WHEN $3 = 'retry_wait' THEN now() + make_interval(secs => "
            "$5::double precision) ELSE r.next_attempt_at END, "
            "probe_next_at = CASE WHEN $3 <> 'needs_resolution' THEN r.probe_next_at WHEN "
            "$7::boolean THEN NULL ELSE LEAST(now() + make_interval(secs => $5::double "
            "precision), r.probe_deadline) END, "
            "probe_deadline = CASE WHEN $3 = 'needs_resolution' AND $7::boolean THEN NULL ELSE "
            "r.probe_deadline END, claim_is_probe = false, "
            "audit_owed = r.audit_owed OR $6::boolean, attempt_token = NULL, claim_expires_at = "
            "NULL, updated_at = now() "
            "WHERE r.id = $1::uuid AND r.attempt_token = $2::uuid AND r.state = 'sending' AND "
            "r.claim_is_probe = ($3 = 'needs_resolution') AND NOT " +
            std::string{kHadIntent} + " AND " + fence_sql(fence) + " RETURNING r.id";
        const pg::PgResult res = pg::exec_params(
            conn, sql.c_str(),
            std::vector<std::string>{std::string{id}, std::string{token},
                                     std::string{state_name(spec.to)}, spec.reason,
                                     std::to_string(spec.delay.count()),
                                     spec.audit_owed ? "t" : "f", ends_check ? "t" : "f"});
        const auto rows = returning_rows(res, "release failed", fault);
        if (!rows)
            return false;
        released = *rows == 1;
        return true;
    });
    if (!done)
        return std::unexpected(done.error());
    if (released) {
        if (metrics_)
            metrics_->counter(kRequestsMetric, {{"state", std::string{state_name(spec.to)}}})
                .increment();
        refresh_queued_gauges();
    }
    return released;
}

OutboundRequestStore::Result<bool>
OutboundRequestStore::record_late_result(std::string_view id, std::string_view token,
                                         std::string_view result) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    if (!ids_ok(id, token))
        return std::unexpected(Error::BadId);
    if (result.empty() || result.size() > 64)
        return std::unexpected(Error::DbError);
    // A late finding of more than one row is the one result that also marks the request: it sets
    // `duplicate_found`, so a send_again is refused as it is after a check that ended on that
    // finding. Nothing else on the request changes (no state, reason, time or audit flag).
    const bool finds_many = result == reason::kProbeFoundMany;
    bool stored = false;
    const auto done = in_write_txn(pool_, [&](PGconn* conn, Error& fault) {
        // Not fenced: it records what a former leader's send or check returned. Insert-only: a
        // result that is set is never replaced. For a finding of more than one row the request
        // row is locked first (a settle locks the request, then the attempt: the same order), so
        // the mark and the result are one step against a settle or an operator action; the mark
        // is set only when this call is the one that stored the result.
        if (finds_many) {
            const pg::PgResult lock = pg::exec_params(
                conn,
                "SELECT id FROM outbound_request_store.request WHERE id = $1::uuid FOR UPDATE",
                std::vector<std::string>{std::string{id}});
            if (!returning_rows(lock, "late result lock failed", fault))
                return false;
        }
        const pg::PgResult res = pg::exec_params(
            conn,
            "UPDATE outbound_request_store.attempt SET result = $3, late_result = true, "
            "settled_at = now() WHERE request_id = $1::uuid AND attempt_token = $2::uuid AND "
            "result IS NULL RETURNING request_id",
            std::vector<std::string>{std::string{id}, std::string{token}, std::string{result}});
        const auto rows = returning_rows(res, "late result failed", fault);
        if (!rows)
            return false;
        stored = *rows == 1;
        if (stored && finds_many) {
            const pg::PgResult mark = pg::exec_params(
                conn,
                "UPDATE outbound_request_store.request SET duplicate_found = true WHERE id = "
                "$1::uuid AND NOT duplicate_found RETURNING id",
                std::vector<std::string>{std::string{id}});
            if (!returning_rows(mark, "late duplicate mark failed", fault))
                return false;
        }
        return true;
    });
    if (!done)
        return std::unexpected(done.error());
    return stored;
}

OutboundRequestStore::Result<ReclaimCounts>
OutboundRequestStore::reclaim_expired(std::size_t limit, const LeaderFence& fence) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    limit = std::min(limit, kMaxRequestPage);
    ReclaimCounts counts;
    const auto done = in_write_txn(pool_, [&](PGconn* conn, Error& fault) {
        // Two statements. The first takes the row locks (a row another transaction holds, such as
        // a send intent in progress, is skipped); the second takes its snapshot after the locks
        // are held, so an attempt row committed before the lock is seen and no intent can start
        // on a row this statement holds.
        //
        // The pick also reads whether the claim is a check, which cannot change while the row is
        // locked. A check is a read: losing it is harmless, so its claim goes back to
        // needs_resolution with the check still open and due now, whether or not it has an
        // attempt row. With an attempt row (the intent was recorded) the attempt has no result,
        // so an outcome row is owed (reason probe_lost); without one the reason and the flag are
        // unchanged. A send claim with an attempt row and a stored settle delay opens its check
        // as a settle with `Open` does: the send may have reached the vendor. Every other row is
        // handled as for any lost claim.
        const std::string pick =
            "SELECT id::text, claim_is_probe::int FROM outbound_request_store.request WHERE "
            "state = 'sending' AND claim_expires_at <= now() AND " +
            fence_sql(fence) +
            " ORDER BY claim_expires_at, id LIMIT $1::bigint FOR UPDATE SKIP LOCKED";
        const pg::PgResult due =
            pg::exec_params(conn, pick.c_str(), std::vector<std::string>{std::to_string(limit)});
        const auto due_rows = returning_rows(due, "reclaim pick failed", fault);
        if (!due_rows)
            return false;
        if (*due_rows == 0)
            return true;
        std::vector<std::string_view> ids;
        std::vector<std::string> probe_ids;
        for (int row = 0; row < *due_rows; ++row) {
            const auto is_probe = text_at(due, row, 1);
            if (!is_uuid_text(text_at(due, row, 0)) || (is_probe != "0" && is_probe != "1")) {
                spdlog::error("outbound_request_store: the reclaim answered an unexpected row");
                return false;
            }
            ids.push_back(text_at(due, row, 0));
            if (is_probe == "1")
                probe_ids.emplace_back(text_at(due, row, 0));
        }
        const std::string opens = std::string{"(NOT r.claim_is_probe AND "} + kHadIntent +
                                  " AND r.probe_delay_s IS NOT NULL)";
        const std::string move =
            std::string{"UPDATE outbound_request_store.request r SET state = CASE WHEN "
                        "r.claim_is_probe OR "} +
            kHadIntent +
            " THEN 'needs_resolution' ELSE 'retry_wait' END, outcome_reason = CASE WHEN "
            "r.claim_is_probe THEN (CASE WHEN " +
            kHadIntent + " THEN 'probe_lost' ELSE r.outcome_reason END) WHEN " + kHadIntent +
            " THEN 'claim_lost_after_intent' WHEN r.audit_owed THEN r.outcome_reason ELSE "
            "'claim_lost_before_intent' END, next_attempt_at = CASE WHEN r.claim_is_probe OR " +
            kHadIntent +
            " THEN r.next_attempt_at ELSE now() END, probe_next_at = CASE WHEN "
            "r.claim_is_probe THEN now() WHEN " +
            opens +
            " THEN now() + make_interval(secs => r.probe_delay_s::double precision) ELSE "
            "r.probe_next_at END, probe_deadline = CASE WHEN " +
            opens + " THEN now() + make_interval(secs => r.probe_delay_s::double precision + " +
            std::to_string(kProbeLimit.count()) +
            ") ELSE r.probe_deadline END, probe_checks = CASE WHEN " + opens +
            " THEN 0 ELSE r.probe_checks END, probe_delay_s = NULL, claim_is_probe = false, "
            "audit_owed = r.audit_owed OR " +
            kHadIntent +
            ", attempt_token = NULL, claim_expires_at = NULL, updated_at = now() "
            "WHERE r.id = ANY($1::uuid[]) AND r.state = 'sending' AND r.claim_expires_at <= now() "
            "AND " +
            fence_sql(fence) + " RETURNING r.id::text, r.state";
        const pg::PgResult res =
            pg::exec_params(conn, move.c_str(), std::vector<std::string>{pg::to_text_array(ids)});
        const auto rows = returning_rows(res, "reclaim failed", fault);
        if (!rows)
            return false;
        for (int row = 0; row < *rows; ++row) {
            const std::string_view moved = text_at(res, row, 0);
            const bool was_check = std::ranges::find(probe_ids, moved) != probe_ids.end();
            if (was_check)
                ++counts.checks;
            else if (text_at(res, row, 1) == "needs_resolution")
                ++counts.ambiguous;
            else
                ++counts.unsent;
        }
        return true;
    });
    if (!done)
        return std::unexpected(done.error());
    if (counts.unsent + counts.ambiguous + counts.checks > 0) {
        if (metrics_) {
            if (counts.unsent > 0)
                metrics_->counter(kRequestsMetric, {{"state", "retry_wait"}})
                    .increment(static_cast<double>(counts.unsent));
            if (counts.ambiguous + counts.checks > 0)
                metrics_->counter(kRequestsMetric, {{"state", "needs_resolution"}})
                    .increment(static_cast<double>(counts.ambiguous + counts.checks));
        }
        refresh_queued_gauges();
    }
    return counts;
}

OutboundRequestStore::Result<std::size_t>
OutboundRequestStore::end_overdue_probes(std::size_t limit, const LeaderFence& fence) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    limit = std::min(limit, kMaxRequestPage);
    std::size_t ended = 0;
    const auto done = in_write_txn(pool_, [&](PGconn* conn, Error& fault) {
        // Every `needs_resolution` request whose deadline has come, whatever its connection is
        // doing, so a paused or held connection cannot keep a check open past its limit. A row
        // another transaction holds (a claim in progress) is left for the next call; a check in
        // flight is `sending` and is not in this statement's reach. The request then waits for an
        // operator. A row that owes an outcome row keeps its reason when that reason is not the
        // check's own: the reason of the unclear send (`ambiguous_send`, `sender_exception` or
        // `claim_lost_after_intent`) is what the owed row is built from, and a reason of the
        // sweep's would replace it. The check's own reasons, `probe_retry` and `probe_lost`, say
        // the check is still open, so a row that owes with one of them gets `probe_timed_out`, and
        // its owed row is written with that reason. The flag is set in every case. The pick is
        // MATERIALIZED so it runs once: read as a plain subquery it can run again for each row, and
        // the limit then bounds nothing.
        const std::string sql =
            "WITH due AS MATERIALIZED (SELECT id FROM "
            "outbound_request_store.request WHERE state = 'needs_resolution' AND probe_deadline "
            "<= now() AND " +
            fence_sql(fence) +
            " ORDER BY probe_deadline, id LIMIT $1::bigint FOR UPDATE SKIP LOCKED) "
            "UPDATE outbound_request_store.request SET probe_next_at = NULL, probe_deadline = "
            "NULL, outcome_reason = CASE WHEN audit_owed AND outcome_reason IS NOT NULL AND "
            "outcome_reason NOT IN ('" +
            std::string{reason::kProbeRetry} + "', '" + std::string{reason::kProbeLost} +
            "') THEN outcome_reason ELSE '" + std::string{reason::kProbeTimedOut} +
            "' END, audit_owed = true, updated_at = now() WHERE id IN (SELECT id FROM due) AND "
            "state = "
            "'needs_resolution' AND probe_deadline <= now() AND " +
            fence_sql(fence) + " RETURNING id";
        const pg::PgResult res =
            pg::exec_params(conn, sql.c_str(), std::vector<std::string>{std::to_string(limit)});
        const auto rows = returning_rows(res, "overdue checks failed", fault);
        if (!rows)
            return false;
        ended = static_cast<std::size_t>(*rows);
        return true;
    });
    if (!done)
        return std::unexpected(done.error());
    if (ended > 0)
        refresh_queued_gauges();
    return ended;
}

namespace {

/// The time a look next comes due, as SQL on alias `r`: the time a step set, or one hour after the
/// request's last change. Written out as literals so no parameter is needed.
std::string duplicate_due_sql() {
    return "COALESCE(r.dup_next_at, r.updated_at + make_interval(secs => " +
           std::to_string(kDuplicateLookDelay.count()) + "))";
}

/// The time a look with no usable answer ends: the limit after the last change of the request. The
/// last change is the delivery: no step of a look moves `updated_at`.
std::string duplicate_end_sql() {
    return "(r.updated_at + make_interval(secs => " + std::to_string(kDuplicateLookLimit.count()) +
           "))";
}

} // namespace

OutboundRequestStore::Result<std::optional<DuplicateLook>>
OutboundRequestStore::next_duplicate_look(
    const LeaderFence& fence, std::span<const std::int64_t> excluded_connections) const {
    if (!open_) {
        count_degrade(metrics_, kReasonStoreNotOpen);
        return std::unexpected(Error::Unavailable);
    }
    std::vector<std::string> excluded_text;
    excluded_text.reserve(excluded_connections.size());
    for (const std::int64_t id : excluded_connections)
        excluded_text.push_back(std::to_string(id));
    const std::vector<std::string_view> excluded_views(excluded_text.begin(), excluded_text.end());
    const std::string excluded_array = pg::to_text_array(excluded_views);
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics_, kReasonPoolTimeout);
        return std::unexpected(Error::Unavailable);
    }
    // One SELECT, the epoch fence in its WHERE: a caller that is not the leader reads no row. It
    // reads only; nothing is claimed or locked, and no step of a look moves `updated_at`, so the
    // order is by the time the look comes due, the end of its limit counted. The first four tests
    // of the WHERE are the index's predicate. A look past its limit (`overdue`) is given whatever
    // its connection is doing: ending it reads nothing from the vendor. Any other look is given
    // only for a connection that is not excluded and has no request in `sending`, as a claim
    // would. The request is read without its variables. Columns 33 to 36: the end time in
    // milliseconds, whether it has come, the generation to read next, the rows seen before it.
    const std::string due = duplicate_due_sql();
    const std::string ends = duplicate_end_sql();
    const std::string sql =
        "SELECT " + record_columns(false) + ", " + ms(ends.c_str()) + ", (" + ends +
        " <= now()), r.dup_generation, r.dup_rows FROM outbound_request_store.request r WHERE "
        "r.state = 'delivered' AND r.effect_sends >= 2 AND r.dup_result IS NULL AND NOT "
        "r.duplicate_found AND (" +
        due + " <= now() OR " + ends + " <= now()) AND (" + ends +
        " <= now() OR (r.connection_id <> ALL($1::bigint[]) AND NOT EXISTS (SELECT 1 FROM "
        "outbound_request_store.request s WHERE s.connection_id = r.connection_id AND s.state = "
        "'sending'))) AND " +
        fence_sql(fence) + " ORDER BY LEAST(" + due + ", " + ends + "), r.id LIMIT 1";
    const pg::PgResult res =
        pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{excluded_array});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("outbound_request_store: {}", failure(res, "duplicate look pick failed"));
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    if (PQntuples(res.get()) == 0)
        return std::optional<DuplicateLook>{};
    auto record = PQntuples(res.get()) == 1 && PQnfields(res.get()) == 37 ? parse_record(res, 0)
                                                                          : std::nullopt;
    const auto ends_ms = record ? int_at(res, 0, 33) : std::nullopt;
    const auto generation = record ? int_at(res, 0, 35) : std::nullopt;
    const auto rows = record ? int_at(res, 0, 36) : std::nullopt;
    if (!record || !ends_ms || !generation || !rows || record->state != RequestState::Delivered ||
        (text_at(res, 0, 34) != "t" && text_at(res, 0, 34) != "f") || *generation < 1 ||
        *generation > record->generation || *rows < 0 || *rows > 1) {
        spdlog::error("outbound_request_store: the duplicate look row of request {} is not what "
                      "the schema promises",
                      text_at(res, 0, 0));
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    DuplicateLook look;
    look.request = std::move(*record);
    look.generation = static_cast<std::int32_t>(*generation);
    look.rows = static_cast<std::int32_t>(*rows);
    look.ends_at_ms = *ends_ms;
    look.overdue = text_at(res, 0, 34) == "t";
    return std::optional<DuplicateLook>{std::move(look)};
}

OutboundRequestStore::Result<bool>
OutboundRequestStore::record_duplicate_step(const LeaderFence& fence, std::string_view id,
                                            const DuplicateStep& step) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    if (!is_uuid_text(id))
        return std::unexpected(Error::BadId);
    // Each kind carries only its own fields: a Defer a delay, an Advance the rows seen so far (0 or
    // 1), a Finish a result. Anything else is refused here, before any SQL.
    bool fits = step.generation >= 1;
    if (step.kind == DuplicateStep::Kind::Defer)
        fits = fits && step.delay.count() >= 0 && step.delay <= kDuplicateLookLimit &&
               step.rows == 0 && !step.result;
    else if (step.kind == DuplicateStep::Kind::Advance)
        fits = fits && step.delay.count() == 0 && step.rows >= 0 && step.rows <= 1 && !step.result;
    else if (step.kind == DuplicateStep::Kind::Finish)
        fits = fits && step.delay.count() == 0 && step.rows == 0 && step.result.has_value();
    else
        fits = false;
    if (!fits)
        return std::unexpected(Error::DbError);
    const char* kind = "defer";
    std::optional<std::string> result;
    switch (step.kind) {
    case DuplicateStep::Kind::Defer:
        break;
    case DuplicateStep::Kind::Advance:
        kind = "advance";
        break;
    case DuplicateStep::Kind::Finish:
        kind = "finish";
        result = std::string{duplicate_result_name(*step.result)};
        break;
    }
    bool stored = false;
    const auto done = in_write_txn(pool_, [&](PGconn* conn, Error& fault) {
        // One guarded UPDATE of the one row: still `delivered`, no result and no duplicate yet, and
        // the generation the step was made for still the one to read next, under the epoch fence.
        // Nothing but the look's own columns is written, and `duplicate_found` for a duplicate: not
        // the state, the reason, the reference, `updated_at` (so retention is unmoved) or
        // `audit_owed`.
        //   defer:   the next try is the delay, at least the least wait and a quarter of the time
        //            since the last change, never past the end of the limit;
        //   advance: the next generation (never past the request's own), the rows seen so far, due
        //            at once;
        //   finish:  the result, and `duplicate_found` for a duplicate.
        const std::string sql =
            "UPDATE outbound_request_store.request r SET dup_next_at = CASE $2::text WHEN 'defer' "
            "THEN LEAST(now() + make_interval(secs => GREATEST($3::double precision, " +
            std::to_string(kDuplicateLookRetry.count()) +
            "::double precision, (EXTRACT(EPOCH FROM (now() - r.updated_at)) / "
            "4)::double precision)), " +
            duplicate_end_sql() +
            ") WHEN 'advance' THEN now() ELSE r.dup_next_at END, "
            "dup_generation = CASE WHEN $2::text = 'advance' THEN LEAST(r.dup_generation + 1, "
            "r.generation) ELSE r.dup_generation END, "
            "dup_rows = CASE WHEN $2::text = 'advance' THEN $4::integer ELSE r.dup_rows END, "
            "dup_result = CASE WHEN $2::text = 'finish' THEN $5::text ELSE r.dup_result END, "
            "duplicate_found = r.duplicate_found OR ($2::text = 'finish' AND $5::text = "
            "'duplicate') WHERE r.id = $1::uuid AND r.state = 'delivered' AND r.dup_result IS "
            "NULL AND NOT r.duplicate_found AND r.dup_generation = $6::integer AND " +
            fence_sql(fence) + " RETURNING r.id";
        const pg::PgResult res = pg::exec_params(
            conn, sql.c_str(),
            std::vector<std::optional<std::string>>{
                std::string{id}, std::string{kind}, std::to_string(step.delay.count()),
                std::to_string(step.rows), result, std::to_string(step.generation)});
        const auto rows = returning_rows(res, "duplicate step failed", fault);
        if (!rows)
            return false;
        stored = *rows == 1;
        return true;
    });
    if (!done)
        return std::unexpected(done.error());
    return stored;
}

OutboundRequestStore::Result<bool>
OutboundRequestStore::mark_audit_written(std::string_view id, std::int32_t attempt_no,
                                         std::string_view outcome_reason) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    if (!is_uuid_text(id))
        return std::unexpected(Error::BadId);
    if (outcome_reason.empty() || outcome_reason.size() > 128)
        return std::unexpected(Error::DbError);
    bool cleared = false;
    const auto done = in_write_txn(pool_, [&](PGconn* conn, Error& fault) {
        // The flag is cleared only while the row still holds the reason the caller built its
        // audit row from: a statement that changed the reason after the row was read (the sweep
        // of an overdue check) leaves the flag set, and the reconciler writes the row for the
        // reason the request holds then.
        const pg::PgResult res = pg::exec_params(
            conn,
            "UPDATE outbound_request_store.request SET audit_owed = false WHERE id = $1::uuid AND "
            "audit_owed AND attempt_no = $2::integer AND outcome_reason IS NOT DISTINCT FROM "
            "$3::text RETURNING id",
            std::vector<std::string>{std::string{id}, std::to_string(attempt_no),
                                     std::string{outcome_reason}});
        const auto rows = returning_rows(res, "audit flag failed", fault);
        if (!rows)
            return false;
        cleared = *rows == 1;
        return true;
    });
    if (!done)
        return std::unexpected(done.error());
    if (cleared)
        refresh_queued_gauges();
    return cleared;
}

OutboundRequestStore::Result<bool>
OutboundRequestStore::mark_submit_audit_written(std::string_view id) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    if (!is_uuid_text(id))
        return std::unexpected(Error::BadId);
    bool cleared = false;
    const auto done = in_write_txn(pool_, [&](PGconn* conn, Error& fault) {
        const pg::PgResult res = pg::exec_params(
            conn,
            "UPDATE outbound_request_store.request SET submit_audit_owed = false WHERE id = "
            "$1::uuid AND submit_audit_owed RETURNING id",
            std::vector<std::string>{std::string{id}});
        const auto rows = returning_rows(res, "submit audit flag failed", fault);
        if (!rows)
            return false;
        cleared = *rows == 1;
        return true;
    });
    if (!done)
        return std::unexpected(done.error());
    if (cleared)
        refresh_queued_gauges();
    return cleared;
}

OutboundRequestStore::Result<std::int64_t> OutboundRequestStore::count_audit_owed() const {
    if (!open_) {
        count_degrade(metrics_, kReasonStoreNotOpen);
        return std::unexpected(Error::Unavailable);
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics_, kReasonPoolTimeout);
        return std::unexpected(Error::Unavailable);
    }
    const pg::PgResult res = pg::exec_params(
        lease.get(), "SELECT count(*) FROM outbound_request_store.request WHERE audit_owed",
        std::vector<std::string>{});
    const auto n = res.status() == PGRES_TUPLES_OK && PQntuples(res.get()) == 1 ? int_at(res, 0, 0)
                                                                                : std::nullopt;
    if (!n) {
        spdlog::error("outbound_request_store: {}", failure(res, "audit count failed"));
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    return *n;
}

OutboundRequestStore::Result<std::int64_t>
OutboundRequestStore::oldest_audit_owed_age_seconds() const {
    if (!open_) {
        count_degrade(metrics_, kReasonStoreNotOpen);
        return std::unexpected(Error::Unavailable);
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics_, kReasonPoolTimeout);
        return std::unexpected(Error::Unavailable);
    }
    // The database's clock on both sides. A `sending` request is a new attempt that will set the
    // flag itself, so it is left out, as in list_audit_owed.
    const pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT COALESCE(GREATEST(floor(extract(epoch FROM (now() - min(updated_at)))), 0), "
        "0)::bigint FROM outbound_request_store.request WHERE audit_owed AND state <> 'sending'",
        std::vector<std::string>{});
    const auto age = res.status() == PGRES_TUPLES_OK && PQntuples(res.get()) == 1
                         ? int_at(res, 0, 0)
                         : std::nullopt;
    if (!age) {
        spdlog::error("outbound_request_store: {}", failure(res, "audit age failed"));
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    return *age;
}

OutboundRequestStore::Result<AuditOwedPage>
OutboundRequestStore::list_audit_owed(std::size_t limit, std::chrono::seconds min_age) const {
    if (!open_) {
        count_degrade(metrics_, kReasonStoreNotOpen);
        return std::unexpected(Error::Unavailable);
    }
    limit = std::clamp<std::size_t>(limit, 1, kMaxRequestPage);
    min_age = std::max(min_age, std::chrono::seconds{0});
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics_, kReasonPoolTimeout);
        return std::unexpected(Error::Unavailable);
    }
    // Settled requests only: a `sending` one is a new attempt that will set the flag itself, and
    // one changed a moment ago is probably still having its audit row written by the sender.
    const std::string sql =
        "SELECT " + record_columns(false) +
        " FROM outbound_request_store.request WHERE (audit_owed OR submit_audit_owed) AND "
        "state <> 'sending' AND "
        "updated_at <= now() - make_interval(secs => $2::double precision) ORDER BY updated_at, "
        "id LIMIT $1::bigint";
    const pg::PgResult res = pg::exec_params(
        lease.get(), sql.c_str(),
        std::vector<std::string>{std::to_string(limit), std::to_string(min_age.count())});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("outbound_request_store: {}", failure(res, "audit list failed"));
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    AuditOwedPage page;
    for (int row = 0; row < PQntuples(res.get()); ++row) {
        auto record = parse_record(res, row);
        if (!record) {
            // Counted and left in place: its flag stays and the reconciler reports it skipped.
            spdlog::error("outbound_request_store: an owed request row is not what the schema "
                          "promises");
            ++page.unreadable;
            continue;
        }
        page.rows.push_back(std::move(*record));
    }
    return page;
}

OutboundRequestStore::Result<ListPage>
OutboundRequestStore::list(const RequestReadScope& scope, const ListFilter& filter,
                           const std::optional<ListCursor>& after, std::size_t limit) const {
    if (!open_) {
        count_degrade(metrics_, kReasonStoreNotOpen);
        return std::unexpected(Error::Unavailable);
    }
    if (filter.state && *filter.state >= RequestState::kCount)
        return std::unexpected(Error::DbError);
    if (after && (after->created_at_ms < 0 || !is_uuid_text(after->id)))
        return std::unexpected(Error::BadId);
    limit = std::clamp<std::size_t>(limit, 1, kMaxListPage);
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics_, kReasonPoolTimeout);
        return std::unexpected(Error::Unavailable);
    }
    // Newest first on the millisecond-truncated creation time and the id: the same expression the
    // v2 index holds, the same truncation the rows report, so the cursor and the order agree.
    // One extra row says whether another page follows. The scope ($6) is a condition of the WHERE,
    // so it narrows the rows before the order and the limit: a page is full of the scope's own
    // rows, and the extra row is one of them too.
    const std::string sql =
        "SELECT " + record_columns(false) +
        " FROM outbound_request_store.request WHERE ($1::text IS NULL OR state = $1) AND "
        "($2::bigint IS NULL OR connection_id = $2) AND ($3::bigint IS NULL OR "
        "(date_trunc('milliseconds', created_at AT TIME ZONE 'UTC'), id) < "
        "(timestamp 'epoch' + $3::bigint * interval '1 millisecond', $4::uuid)) AND "
        "($6::text IS NULL OR submitter = $6) "
        "ORDER BY date_trunc('milliseconds', created_at AT TIME ZONE 'UTC') DESC, id DESC "
        "LIMIT $5::bigint";
    std::vector<std::optional<std::string>> params;
    params.push_back(filter.state
                         ? std::optional<std::string>{std::string{state_name(*filter.state)}}
                         : std::nullopt);
    params.push_back(filter.connection_id
                         ? std::optional<std::string>{std::to_string(*filter.connection_id)}
                         : std::nullopt);
    params.push_back(after ? std::optional<std::string>{std::to_string(after->created_at_ms)}
                           : std::nullopt);
    params.push_back(after ? std::optional<std::string>{after->id} : std::nullopt);
    params.push_back(std::to_string(limit + 1));
    params.push_back(scope.submitter());
    const pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), params);
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("outbound_request_store: {}", failure(res, "list failed"));
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    ListPage page;
    const int rows = PQntuples(res.get());
    for (int row = 0; row < rows; ++row) {
        auto record = parse_record(res, row);
        if (!record) {
            spdlog::error("outbound_request_store: a request row is not what the schema promises");
            count_degrade(metrics_, kReasonQueryError);
            return std::unexpected(Error::DbError);
        }
        page.rows.push_back(std::move(*record));
    }
    if (page.rows.size() > limit) {
        page.rows.resize(limit);
        page.next = ListCursor{page.rows.back().created_at_ms, page.rows.back().id};
    }
    return page;
}

OutboundRequestStore::Result<std::optional<KeyHit>>
OutboundRequestStore::find_by_key(const Sha256Digest& namespace_key,
                                  std::string_view caller_key) const {
    if (!open_) {
        count_degrade(metrics_, kReasonStoreNotOpen);
        return std::unexpected(Error::Unavailable);
    }
    if (!valid_caller_key(caller_key))
        return std::unexpected(Error::BadCallerKey);
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics_, kReasonPoolTimeout);
        return std::unexpected(Error::Unavailable);
    }
    const pg::PgResult res =
        pg::exec_params(lease.get(), kKeyLookupSql,
                        std::vector<std::string>{to_hex(namespace_key), std::string{caller_key}});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("outbound_request_store: {}", failure(res, "key lookup failed"));
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    if (PQntuples(res.get()) == 0)
        return std::optional<KeyHit>{};
    const auto state = state_from_name(text_at(res, 0, 1));
    if (PQntuples(res.get()) != 1 || !state || !is_uuid_text(text_at(res, 0, 0))) {
        spdlog::error("outbound_request_store: the key lookup answered an unexpected row");
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    return std::optional<KeyHit>{
        KeyHit{std::string{text_at(res, 0, 0)}, *state, std::string{text_at(res, 0, 2)}}};
}

OutboundRequestStore::Result<bool> OutboundRequestStore::has_room(std::string_view submitter,
                                                                  std::int64_t body_bytes,
                                                                  std::int64_t requests) const {
    if (!open_) {
        count_degrade(metrics_, kReasonStoreNotOpen);
        return std::unexpected(Error::Unavailable);
    }
    if (body_bytes < 0 || requests < 0)
        return std::unexpected(Error::BadVariables);
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics_, kReasonPoolTimeout);
        return std::unexpected(Error::Unavailable);
    }
    const pg::PgResult cap = pg::exec_params(lease.get(), cap_sql().c_str(),
                                             std::vector<std::string>{std::string{submitter}});
    const auto queued = cap.status() == PGRES_TUPLES_OK && PQntuples(cap.get()) == 1
                            ? int_at(cap, 0, 0)
                            : std::nullopt;
    const auto bytes = queued ? int_at(cap, 0, 1) : std::nullopt;
    const auto mine = queued ? int_at(cap, 0, 2) : std::nullopt;
    if (!queued || !bytes || !mine) {
        spdlog::error("outbound_request_store: {}", failure(cap, "queue count failed"));
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    // Each figure is compared with what is left under its cap, so a large `requests` or
    // `body_bytes` cannot wrap round.
    if (requests > kMaxQueuedRequests - *queued || body_bytes > kMaxQueuedBytes - *bytes ||
        requests > kMaxQueuedPerSubmitter - *mine)
        return std::unexpected(Error::QueueFull);
    return true;
}

OutboundRequestStore::Result<bool> OutboundRequestStore::mark_audit_owed(std::string_view id) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    if (!is_uuid_text(id))
        return std::unexpected(Error::BadId);
    bool raised = false;
    const auto done = in_write_txn(pool_, [&](PGconn* conn, Error& fault) {
        const pg::PgResult res = pg::exec_params(conn,
                                                 "UPDATE outbound_request_store.request SET "
                                                 "submit_audit_owed = true WHERE id = $1::uuid "
                                                 "AND NOT submit_audit_owed RETURNING id",
                                                 std::vector<std::string>{std::string{id}});
        const auto rows = returning_rows(res, "audit flag failed", fault);
        if (!rows)
            return false;
        raised = *rows == 1;
        return true;
    });
    if (!done)
        return std::unexpected(done.error());
    if (raised)
        refresh_queued_gauges();
    return raised;
}

// --- operator actions (PR 1.9)
// ---------------------------------------------------------------------

namespace {

/// One guarded UPDATE ... RETURNING state, generation: zero rows is `applied = false`.
std::expected<TransitionOutcome, Error>
run_transition(pg::PgPool& pool, const std::string& sql,
               const std::vector<std::optional<std::string>>& params, const char* step) {
    TransitionOutcome outcome;
    const auto done = in_write_txn(pool, [&](PGconn* conn, Error& fault) {
        const pg::PgResult res = pg::exec_params(conn, sql.c_str(), params);
        const auto rows = returning_rows(res, step, fault);
        if (!rows)
            return false;
        if (*rows == 0)
            return true;
        const auto state = state_from_name(text_at(res, 0, 0));
        const auto generation = int_at(res, 0, 1);
        if (*rows != 1 || !state || !generation) {
            spdlog::error("outbound_request_store: {} answered an unexpected row", step);
            fault = Error::DbError;
            return false;
        }
        outcome.applied = true;
        outcome.state_after = *state;
        outcome.generation = static_cast<std::int32_t>(*generation);
        // From here a failed COMMIT leaves it unknown whether the change was made: say so, never
        // "failed".
        fault = Error::OutcomeUnknown;
        return true;
    });
    if (!done)
        return std::unexpected(done.error());
    return outcome;
}

} // namespace

OutboundRequestStore::Result<RequestHead>
OutboundRequestStore::head_of(std::string_view id, const RequestReadScope& scope) const {
    if (!open_) {
        count_degrade(metrics_, kReasonStoreNotOpen);
        return std::unexpected(Error::Unavailable);
    }
    if (!is_uuid_text(id))
        return std::unexpected(Error::BadId);
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics_, kReasonPoolTimeout);
        return std::unexpected(Error::Unavailable);
    }
    const pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT state, attempt_no, generation, outcome_reason, audit_owed, "
        "probe_deadline IS NOT NULL, duplicate_found FROM "
        "outbound_request_store.request WHERE id = $1::uuid AND "
        "($2::text IS NULL OR submitter = $2)",
        std::vector<std::optional<std::string>>{std::string{id}, scope.submitter()});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("outbound_request_store: {}", failure(res, "head read failed"));
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    if (PQntuples(res.get()) == 0)
        return std::unexpected(Error::NotFound);
    const auto state = state_from_name(text_at(res, 0, 0));
    const auto attempt = int_at(res, 0, 1);
    const auto generation = int_at(res, 0, 2);
    if (!state || !attempt || !generation) {
        spdlog::error("outbound_request_store: a request head is not what the schema promises");
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    RequestHead head;
    head.state = *state;
    head.attempt_no = static_cast<std::int32_t>(*attempt);
    head.generation = static_cast<std::int32_t>(*generation);
    head.outcome_reason = optional_text(res, 0, 3);
    head.audit_owed = text_at(res, 0, 4) == "t";
    head.check_open = text_at(res, 0, 5) == "t";
    head.duplicate_found = text_at(res, 0, 6) == "t";
    return head;
}

OutboundRequestStore::Result<TransitionOutcome>
OutboundRequestStore::cancel(std::string_view id, RequestState from, std::int32_t attempt_no) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    if (!is_uuid_text(id))
        return std::unexpected(Error::BadId);
    if (!transition_allowed(RequestState::Pending, RequestState::Cancelled) ||
        !transition_allowed(RequestState::RetryWait, RequestState::Cancelled) ||
        !transition_allowed(RequestState::Dead, RequestState::Cancelled) || attempt_no < 0 ||
        from >= RequestState::kCount)
        return std::unexpected(Error::DbError);
    // A claimed request is `sending` and holds a token, so it never matches: a cancel cannot race
    // the sender into a half-sent state. If the sender claims between a caller's read and this
    // statement, the statement matches nothing. A `dead` request matches only when it carries an
    // ordering key: it is the release of a head that holds its key. Its `outcome` stays as it was;
    // only the reason, the state and the time change. A `dead` request without a key blocks
    // nothing and matches nothing. No branch matches a request that still owes the sender's outcome
    // row (`audit_owed`): the row is built from the state and reason this statement would replace,
    // so it has to be stored first (the resolution service does that and then tries again), or a
    // sender that settled the request after the caller's read would have its attempt recorded as
    // an operator cancel. The state and attempt number are the ones the caller read: a request
    // that moved since (a replay of a `dead` head, the sender's move between two queued states)
    // matches nothing, so a cancel never ends a request the caller did not see.
    const auto out = run_transition(
        pool_,
        "UPDATE outbound_request_store.request SET state = 'cancelled', outcome_reason = $2, "
        "updated_at = now() WHERE id = $1::uuid AND NOT audit_owed AND "
        "((state IN ('pending','retry_wait') AND attempt_token IS NULL) OR "
        "(state = 'dead' AND ordering_key IS NOT NULL)) "
        "AND state = $3 AND attempt_no = $4::integer RETURNING state, generation",
        {std::string{id}, std::string{reason::kOperatorCancelled}, std::string{state_name(from)},
         std::to_string(attempt_no)},
        "cancel failed");
    if (out && out->applied) {
        if (metrics_)
            metrics_->counter(kRequestsMetric, {{"state", "cancelled"}}).increment();
        refresh_queued_gauges();
    }
    return out;
}

OutboundRequestStore::Result<TransitionOutcome>
OutboundRequestStore::resolve_delivered(std::string_view id, std::int32_t attempt_no,
                                        std::string_view ref) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    if (!is_uuid_text(id))
        return std::unexpected(Error::BadId);
    if (!transition_allowed(RequestState::NeedsResolution, RequestState::Delivered) ||
        attempt_no < 0 || ref.size() > kMaxExternalRefBytes)
        return std::unexpected(Error::DbError);
    // As for cancel, no resolve statement matches a request that still owes the sender's outcome
    // row (`audit_owed`): that row is built from the state and reason the statement would replace
    // (after a send again the request is `pending`, from which the builder makes no row), so the
    // resolution service stores it first and then tries again. An open check is closed by this
    // statement (both probe times cleared with the state change, as the table requires); a check
    // that is being sent is `sending` and does not match.
    const auto out = run_transition(
        pool_,
        "UPDATE outbound_request_store.request SET state = 'delivered', outcome_reason = $3, "
        "external_ref = $4::text, attempt_token = NULL, claim_expires_at = NULL, "
        "probe_next_at = NULL, probe_deadline = NULL, "
        "updated_at = now() WHERE id = $1::uuid AND NOT audit_owed AND "
        "state = 'needs_resolution' AND attempt_no = $2::integer RETURNING state, generation",
        {std::string{id}, std::to_string(attempt_no), std::string{reason::kOperatorDelivered},
         ref.empty() ? std::optional<std::string>{} : std::optional<std::string>{std::string{ref}}},
        "resolve delivered failed");
    if (out && out->applied) {
        if (metrics_)
            metrics_->counter(kRequestsMetric, {{"state", "delivered"}}).increment();
        refresh_queued_gauges();
    }
    return out;
}

OutboundRequestStore::Result<TransitionOutcome>
OutboundRequestStore::resolve_send_again(std::string_view id, std::int32_t attempt_no,
                                         std::chrono::seconds ttl) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    if (!is_uuid_text(id))
        return std::unexpected(Error::BadId);
    if (ttl < std::chrono::seconds{1} || ttl > kMaxTtl)
        return std::unexpected(Error::BadTtl);
    if (!transition_allowed(RequestState::NeedsResolution, RequestState::Pending) || attempt_no < 0)
        return std::unexpected(Error::DbError);
    // generation + 1 changes the wire key the vendor sees. `attempt_no` keeps counting, so the
    // evidence of the earlier attempts stays unique. `expires_at` is reset: without it the expiry
    // pass would end the request at once. The caller key and the payload digest are not touched.
    // A request whose check is open does not match, and neither does one in which a check found
    // more than one row: a check may still find the record this send made, and a second send
    // would then be a duplicate. This is the only statement that moves a needs_resolution request
    // to `pending`, so a request with an open check is never sent again by this store.
    const auto out = run_transition(
        pool_,
        "UPDATE outbound_request_store.request SET state = 'pending', outcome_reason = $3, "
        "generation = generation + 1, attempt_token = NULL, claim_expires_at = NULL, "
        "next_attempt_at = now(), expires_at = now() + make_interval(secs => "
        "$4::double precision), updated_at = now() WHERE id = $1::uuid AND NOT audit_owed AND "
        "state = 'needs_resolution' AND attempt_no = $2::integer AND probe_deadline IS NULL AND "
        "NOT duplicate_found RETURNING state, generation",
        {std::string{id}, std::to_string(attempt_no), std::string{reason::kOperatorResend},
         std::to_string(ttl.count())},
        "resolve send again failed");
    if (out && out->applied) {
        if (metrics_)
            metrics_->counter(kRequestsMetric, {{"state", "pending"}}).increment();
        refresh_queued_gauges();
    }
    return out;
}

OutboundRequestStore::Result<TransitionOutcome>
OutboundRequestStore::replay_dead(std::string_view id, std::int32_t attempt_no,
                                  std::chrono::seconds ttl) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    if (!is_uuid_text(id))
        return std::unexpected(Error::BadId);
    if (ttl < std::chrono::seconds{1} || ttl > kMaxTtl)
        return std::unexpected(Error::BadTtl);
    if (!transition_allowed(RequestState::Dead, RequestState::Pending) || attempt_no < 0)
        return std::unexpected(Error::DbError);
    TransitionOutcome outcome;
    bool found = true;
    const auto done = in_write_txn(pool_, [&](PGconn* conn, Error& fault) {
        // The enqueue lock first, so the cap check and the move are one step against every enqueue
        // and every other replay. Then the row, locked, so a cancel cannot move it in between.
        const pg::PgResult lock =
            pg::exec_params(conn, kEnqueueLockSql, std::vector<std::string>{});
        if (lock.status() != PGRES_TUPLES_OK)
            return statement_failed(lock, "replay lock failed", fault);
        const pg::PgResult head = pg::exec_params(
            conn,
            "SELECT state, attempt_no, submitter, body_bytes, ordering_key IS NOT NULL, "
            "payload_dropped_at IS NOT NULL, audit_owed, duplicate_found FROM "
            "outbound_request_store.request WHERE id = $1::uuid FOR UPDATE",
            std::vector<std::string>{std::string{id}});
        const auto head_rows = returning_rows(head, "replay read failed", fault);
        if (!head_rows)
            return false;
        if (*head_rows == 0) {
            found = false;
            return true;
        }
        const auto state = state_from_name(text_at(head, 0, 0));
        const auto attempt = int_at(head, 0, 1);
        const auto body_bytes = int_at(head, 0, 3);
        if (*head_rows != 1 || !state || !attempt || !body_bytes) {
            spdlog::error("outbound_request_store: replay read answered an unexpected row");
            fault = Error::DbError;
            return false;
        }
        const bool keyed = text_at(head, 0, 4) == "t";
        const bool dropped = text_at(head, 0, 5) == "t";
        const bool owed = text_at(head, 0, 6) == "t";
        const bool duplicate = text_at(head, 0, 7) == "t";
        // Not applied, before the cap check: the row is left as it was. A request that owes the
        // sender's outcome row is refused as the other operator changes refuse it (the owed row is
        // stored and the flag cleared first). A request on which a check found more than one row
        // is refused too, whichever generation the finding arrived in: a replay is a send again.
        if (*state != RequestState::Dead || *attempt != attempt_no || dropped || owed || duplicate)
            return true;

        // The caps, as for an enqueue. The replayed row is read by the count only when it is keyed
        // (and then for its submitter's figure only), so it is counted once: the global count and
        // the byte sum add it, the submitter's own count does not add it a second time.
        const pg::PgResult cap = pg::exec_params(
            conn, cap_sql().c_str(), std::vector<std::string>{std::string{text_at(head, 0, 2)}});
        if (cap.status() != PGRES_TUPLES_OK)
            return statement_failed(cap, "queue count failed", fault);
        const auto queued = PQntuples(cap.get()) == 1 ? int_at(cap, 0, 0) : std::nullopt;
        const auto queued_bytes = PQntuples(cap.get()) == 1 ? int_at(cap, 0, 1) : std::nullopt;
        const auto queued_mine = PQntuples(cap.get()) == 1 ? int_at(cap, 0, 2) : std::nullopt;
        if (!queued || !queued_bytes || !queued_mine || (keyed && *queued_mine < 1)) {
            spdlog::error("outbound_request_store: the queue count answered an unexpected row");
            fault = Error::DbError;
            return false;
        }
        const std::int64_t mine_without_row = *queued_mine - (keyed ? 1 : 0);
        if (*queued >= kMaxQueuedRequests || *queued_bytes + *body_bytes > kMaxQueuedBytes ||
            mine_without_row >= kMaxQueuedPerSubmitter) {
            fault = Error::QueueFull;
            return false;
        }

        // generation + 1 changes the wire key the vendor sees. `attempt_no` keeps counting, and
        // `expires_at` is reset so the expiry pass does not end the request at once. The ordering
        // key and sequence, the caller key and the payload digest are not touched, and a request
        // whose payload was dropped, that owes the sender's outcome row or on which a check found
        // more than one row never matches.
        const pg::PgResult res = pg::exec_params(
            conn,
            "UPDATE outbound_request_store.request SET state = 'pending', outcome_reason = $3, "
            "generation = generation + 1, attempt_token = NULL, claim_expires_at = NULL, "
            "next_attempt_at = now(), expires_at = now() + make_interval(secs => "
            "$4::double precision), updated_at = now() WHERE id = $1::uuid AND state = 'dead' "
            "AND attempt_no = $2::integer AND payload_dropped_at IS NULL AND NOT audit_owed "
            "AND NOT duplicate_found RETURNING state, generation",
            std::vector<std::optional<std::string>>{std::string{id}, std::to_string(attempt_no),
                                                    std::string{reason::kOperatorReplayed},
                                                    std::to_string(ttl.count())});
        const auto rows = returning_rows(res, "replay failed", fault);
        if (!rows)
            return false;
        if (*rows == 0)
            return true;
        const auto state_after = state_from_name(text_at(res, 0, 0));
        const auto generation = int_at(res, 0, 1);
        if (*rows != 1 || !state_after || !generation) {
            spdlog::error("outbound_request_store: replay answered an unexpected row");
            fault = Error::DbError;
            return false;
        }
        outcome.applied = true;
        outcome.state_after = *state_after;
        outcome.generation = static_cast<std::int32_t>(*generation);
        // From here a failed COMMIT leaves it unknown whether the replay was made: say so, never
        // "failed".
        fault = Error::OutcomeUnknown;
        return true;
    });
    if (!done)
        return std::unexpected(done.error());
    if (!found)
        return std::unexpected(Error::NotFound);
    if (outcome.applied) {
        if (metrics_)
            metrics_->counter(kRequestsMetric, {{"state", "pending"}}).increment();
        refresh_queued_gauges();
    }
    return outcome;
}

OutboundRequestStore::Result<bool>
OutboundRequestStore::payload_dropped(std::string_view id) const {
    if (!open_) {
        count_degrade(metrics_, kReasonStoreNotOpen);
        return std::unexpected(Error::Unavailable);
    }
    if (!is_uuid_text(id))
        return std::unexpected(Error::BadId);
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics_, kReasonPoolTimeout);
        return std::unexpected(Error::Unavailable);
    }
    const pg::PgResult res = pg::exec_params(lease.get(),
                                             "SELECT payload_dropped_at IS NOT NULL FROM "
                                             "outbound_request_store.request WHERE id = $1::uuid",
                                             std::vector<std::string>{std::string{id}});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("outbound_request_store: {}", failure(res, "payload read failed"));
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    if (PQntuples(res.get()) == 0)
        return std::unexpected(Error::NotFound);
    return text_at(res, 0, 0) == "t";
}

OutboundRequestStore::Result<TransitionOutcome>
OutboundRequestStore::resolve_abandon(std::string_view id, std::int32_t attempt_no) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    if (!is_uuid_text(id))
        return std::unexpected(Error::BadId);
    if (!transition_allowed(RequestState::NeedsResolution, RequestState::Abandoned) ||
        attempt_no < 0)
        return std::unexpected(Error::DbError);
    const auto out = run_transition(
        pool_,
        "UPDATE outbound_request_store.request SET state = 'abandoned', outcome_reason = $3, "
        "attempt_token = NULL, claim_expires_at = NULL, probe_next_at = NULL, probe_deadline = "
        "NULL, updated_at = now() WHERE id = $1::uuid "
        "AND NOT audit_owed AND state = 'needs_resolution' AND attempt_no = $2::integer "
        "RETURNING state, generation",
        {std::string{id}, std::to_string(attempt_no), std::string{reason::kOperatorAbandoned}},
        "resolve abandon failed");
    if (out && out->applied) {
        if (metrics_)
            metrics_->counter(kRequestsMetric, {{"state", "abandoned"}}).increment();
        refresh_queued_gauges();
    }
    return out;
}

OutboundRequestStore::Result<std::vector<AttemptEvidence>>
OutboundRequestStore::attempts_for(std::string_view id, const RequestReadScope& scope) const {
    if (!open_) {
        count_degrade(metrics_, kReasonStoreNotOpen);
        return std::unexpected(Error::Unavailable);
    }
    if (!is_uuid_text(id))
        return std::unexpected(Error::BadId);
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics_, kReasonPoolTimeout);
        return std::unexpected(Error::Unavailable);
    }
    // The scope is a condition of the statement, on the submitter of the attempts' request: a
    // request the scope does not admit gives no row, the answer for an unknown id.
    const std::string sql = "SELECT attempt_no, " + ms("send_intent_at") + ", result, " +
                            ms("settled_at") +
                            ", late_result FROM outbound_request_store.attempt WHERE "
                            "request_id = $1::uuid AND ($2::text IS NULL OR EXISTS (SELECT 1 FROM "
                            "outbound_request_store.request r WHERE r.id = $1::uuid AND "
                            "r.submitter = $2)) ORDER BY attempt_no, send_intent_at";
    const pg::PgResult res = pg::exec_params(
        lease.get(), sql.c_str(),
        std::vector<std::optional<std::string>>{std::string{id}, scope.submitter()});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("outbound_request_store: {}", failure(res, "attempts read failed"));
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    std::vector<AttemptEvidence> out;
    for (int row = 0; row < PQntuples(res.get()); ++row) {
        const auto attempt = int_at(res, row, 0);
        const auto intent = int_at(res, row, 1);
        const auto settled =
            is_null(res, row, 3) ? std::optional<std::int64_t>{} : int_at(res, row, 3);
        if (!attempt || !intent || (!is_null(res, row, 3) && !settled)) {
            spdlog::error("outbound_request_store: an attempt row is not what the schema promises");
            count_degrade(metrics_, kReasonQueryError);
            return std::unexpected(Error::DbError);
        }
        AttemptEvidence evidence;
        evidence.attempt_no = static_cast<std::int32_t>(*attempt);
        evidence.send_intent_at_ms = *intent;
        evidence.result = optional_text(res, row, 2);
        evidence.settled_at_ms = settled;
        evidence.late_result = text_at(res, row, 4) == "t";
        out.push_back(std::move(evidence));
    }
    return out;
}

OutboundRequestStore::Result<NeedsResolutionStats>
OutboundRequestStore::needs_resolution_stats() const {
    if (!open_) {
        count_degrade(metrics_, kReasonStoreNotOpen);
        return std::unexpected(Error::Unavailable);
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics_, kReasonPoolTimeout);
        return std::unexpected(Error::Unavailable);
    }
    // The split of `needs_resolution`: a request is HELD (an operator decides) when it has no
    // check or its check is past the deadline, and has an OPEN check while the deadline is still
    // ahead. Every row is in exactly one of the two. A held request waits from the time it last
    // changed, or, when its check ran out, from the deadline (the sweep that ends it may not have
    // run yet, and a request the sweep keeps waiting is overdue from that moment).
    const pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT count(*) FILTER (WHERE probe_deadline IS NULL OR probe_deadline <= now()), "
        "COALESCE(GREATEST(0, floor(EXTRACT(EPOCH FROM (now() - min(CASE WHEN probe_deadline IS "
        "NULL THEN updated_at ELSE probe_deadline END) FILTER (WHERE probe_deadline IS NULL OR "
        "probe_deadline <= now())))))::bigint, 0), "
        "count(*) FILTER (WHERE probe_deadline > now()) "
        "FROM outbound_request_store.request WHERE state = 'needs_resolution'",
        std::vector<std::string>{});
    const auto count = res.status() == PGRES_TUPLES_OK && PQntuples(res.get()) == 1
                           ? int_at(res, 0, 0)
                           : std::nullopt;
    const auto age = count ? int_at(res, 0, 1) : std::nullopt;
    const auto open_checks = age ? int_at(res, 0, 2) : std::nullopt;
    if (!count || !age || !open_checks) {
        spdlog::error("outbound_request_store: {}", failure(res, "needs_resolution stats failed"));
        count_degrade(metrics_, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    return NeedsResolutionStats{*count, *age, *open_checks};
}

void OutboundRequestStore::refresh_resolution_gauges() const {
    if (!metrics_)
        return;
    const auto stats = needs_resolution_stats();
    if (!stats)
        return;
    metrics_->gauge(kNeedsResolutionMetric).set(static_cast<double>(stats->count));
    metrics_->gauge(kNeedsResolutionAgeMetric).set(static_cast<double>(stats->oldest_age_seconds));
    metrics_->gauge(kProbesOpenMetric).set(static_cast<double>(stats->open_checks));
}

void OutboundRequestStore::refresh_due_gauge() const {
    if (!metrics_)
        return;
    if (!open_) {
        count_degrade(metrics_, kReasonStoreNotOpen);
        return;
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics_, kReasonPoolTimeout);
        return;
    }
    // The due test of the claim, without its owed-row exclusion: a `retry_wait` request that
    // still owes its outcome audit row is counted although the claim skips it, and so is a
    // `needs_resolution` request whose check is due and not past its deadline (its age runs from
    // `probe_next_at`), owed row or not. A paused connection gives its due checks back with a
    // later `probe_next_at`, as it gives back a send with a later `next_attempt_at`. Every row
    // counted has its due time <= now(), so the age is never negative; no row gives NULL, read
    // as 0.
    const pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT COALESCE(floor(EXTRACT(EPOCH FROM (now() - min(CASE WHEN state = "
        "'needs_resolution' THEN probe_next_at ELSE next_attempt_at END))))::bigint, 0) "
        "FROM outbound_request_store.request WHERE (state IN ('pending','retry_wait') "
        "AND next_attempt_at <= now() AND expires_at > now()) OR (state = 'needs_resolution' "
        "AND probe_next_at <= now() AND now() < probe_deadline)",
        std::vector<std::string>{});
    const auto age = res.status() == PGRES_TUPLES_OK && PQntuples(res.get()) == 1
                         ? int_at(res, 0, 0)
                         : std::nullopt;
    if (!age) {
        spdlog::error("outbound_request_store: {}", failure(res, "oldest due age failed"));
        count_degrade(metrics_, kReasonQueryError);
        return;
    }
    metrics_->gauge(kOldestDueAgeMetric).set(static_cast<double>(*age));
}

void OutboundRequestStore::refresh_liveness_gauges() const {
    refresh_depth_gauges();
    refresh_due_gauge();
}

std::string encode_list_cursor(const ListCursor& cursor) {
    return std::to_string(cursor.created_at_ms) + "." + cursor.id;
}

std::optional<ListCursor> parse_list_cursor(std::string_view text) {
    const auto dot = text.find('.');
    if (dot == std::string_view::npos || dot == 0 || dot > 15)
        return std::nullopt;
    const std::string_view digits = text.substr(0, dot);
    const std::string_view id = text.substr(dot + 1);
    if (digits.size() > 1 && digits.front() == '0')
        return std::nullopt;
    std::int64_t value = 0;
    for (const char c : digits) {
        if (c < '0' || c > '9')
            return std::nullopt;
        value = value * 10 + (c - '0');
    }
    if (!is_uuid_text(id))
        return std::nullopt;
    for (const char c : id) {
        if (c >= 'A' && c <= 'F')
            return std::nullopt;
    }
    return ListCursor{value, std::string{id}};
}

} // namespace yuzu::server::outbound
