#pragma once

/// @file outbound_request_store.hpp
/// The Postgres store of queued outbound requests (PR 1.5): schema `outbound_request_store`,
/// tables `request`, `attempt`, `dedup_tombstone` and `retention_meta`. It follows the server
/// store contract (ADR-0012): the constructor fails closed (is_open() false) and every read
/// reports a database error as an error, never as "not found" or an empty list (ADR-0036). Its own
/// decisions are in docs/adr/0078-outbound-request-store.md.
///
/// Every timestamp is authored by Postgres (`now()`); no process clock value is bound into any
/// statement, and the interface has no parameter that could carry one.
///
/// Read scope: `get`, `list`, `head_of` and `attempts_for` take a RequestReadScope
/// (outbound_request_read_scope.hpp) with no default. It is a condition of the statement itself, so
/// a request of another submitter is never fetched, and `NotFound` (an empty list for
/// `attempts_for`) is the answer for it, as for an unknown id. An internal caller that needs every
/// submitter's request (the resolution service's cancel, resolve and replay, gated by
/// `OutboundRequest:Write`) passes `RequestReadScope::all()` by name. `payload_dropped` takes no
/// scope: it reads one column, and a caller that serves a person reads the request with a scope
/// first.
///
/// Operator writes (PR 1.9): cancel, resolve_delivered, resolve_send_again, resolve_abandon, each
/// one guarded UPDATE, plus head_of, attempts_for and needs_resolution_stats reads. replay_dead
/// (PR 2.4) is the same kind of write for a `dead` request, run with the queue-cap check in one
/// transaction.
///
/// The check of an unclear send (migration 6): a request of a definition that finds its record by
/// its key is not left to an operator when its send is unclear. It waits in `needs_resolution` with
/// an open check (`probe_deadline` set), due after the definition's settle delay; the sender claims
/// it like a send (`claim_next`, the claim marked `claim_is_probe`), sends the definition's read,
/// and ends or repeats the check with `settle`. The deadline is the settle delay plus kProbeLimit,
/// fixed once when the unclear send is recorded, on the database's clock, and never moved.
/// Nothing in this store moves a request with an open check to `pending`, `retry_wait` or `dead`:
/// the check claim ends in `needs_resolution`, or in `delivered` when the check found one row (an
/// operator can also end the request as `delivered` or `abandoned`),
/// and `resolve_send_again` is refused while a check is open. Once a check found more than one row
/// `resolve_send_again` and `replay_dead` are both refused, whatever state the request is in.
///
/// The duplicate look (migration 7): after an unclear send a class C request is sent again only by
/// an operator (`send_again`, `replay`), and each generation carries a key of its own, so the
/// vendor may hold more than one record. `effect_sends` counts the send claims that stored a check
/// delay with their intent, less the ones that ended as not sent; an automatic retry counts too. A
/// `delivered` request with two or more is read once more, an hour after its last change, once for
/// each generation, by next_duplicate_look and record_duplicate_step. The look's own columns
/// (`dup_next_at`, `dup_generation`, `dup_rows`, `dup_result`) are the only ones a step writes,
/// except that a look that finds more than one record also sets `duplicate_found`: never the state,
/// the reason, the reference, `updated_at` or `audit_owed`, so the retention windows run from the
/// delivery.
///
/// Writes here: enqueue (a new `pending` request, deduplicated by caller key, under a global queue
/// cap), expire_due (a `pending` or `retry_wait` request past its expiry becomes `expired`) and,
/// for the sender (PR 1.6), claim_next, record_send_intent, settle, release_unsent,
/// record_late_result, reclaim_expired, end_overdue_probes, record_duplicate_step and
/// mark_audit_written. Each of those
/// but record_late_result and mark_audit_written embeds the leader epoch fence
/// (LeaderElector::epoch_fence_sql) in its write, so a former leader changes nothing; a zero-row
/// answer there means "fenced out or stale", never an error. The `attempt` table holds one row per
/// send intent and is written by the sender only.
///
/// Ordering keys (PR 2.3, migration 5): a request may carry an `ordering_key`. Yuzu does not start
/// sending a keyed request until every earlier request of its key (same connection, same submitter)
/// has ended: `claim_next` skips a keyed request while an earlier one of its scope is `pending`,
/// `sending`, `retry_wait`, `needs_resolution` or `dead` (kOrderingBlockingStatesSql). `dead` and
/// `needs_resolution` hold the key until an operator acts, except that a check that finds the
/// record of a class C request ends it `delivered`, which releases the key; the operator's cancel
/// releases a keyed `dead` request. A `retry_wait` request that still owes its earlier attempt's
/// outcome audit row is not claimed until the row is stored, so a keyed one held this way holds its
/// key like any earlier request of the key. The order is the `ordering_seq` the store takes from a
/// sequence inside the enqueue transaction, while the enqueue lock is held to the commit, so a
/// later sequence number is a later commit. The number taken is never at or below one held by a
/// request committed when the insert ran: it is the larger of the sequence's next number and one
/// more than the highest stored number, and the sequence is moved forward when the second was
/// larger. Not promised: that the vendor sees requests in that order while an earlier ambiguous
/// attempt may still be in flight. Two submitters' requests for one record are not ordered against
/// each other (a design limit); a key is the scope of one submitter on one connection.
///
/// Dropping a payload: the retention pass (outbound_request_retention.hpp) empties `variables` of
/// an ended request and sets `payload_dropped_at` (migration 4), leaving every other column, the
/// `updated_at` included, as it was. A keyed `dead` request is not dropped, nor pruned, until it is
/// released. A database CHECK lets `payload_dropped_at` be set only in an
/// ended state, so a request whose payload is gone can never be `pending`, `retry_wait` or
/// `sending`, and the sender can never claim it. The store has no write that drops a payload.
///
/// Deleting a request: a row trigger (`request_keep_tombstone`, BEFORE DELETE, one row at a time)
/// copies the caller key, payload digest, request id, final state, outcome, reason and vendor
/// reference of a keyed request in a terminal state into `dedup_tombstone`, in the same statement
/// and transaction as the delete, and the `attempt` rows of the request go with it (ON DELETE
/// CASCADE). The tombstone keeps no variables, submitter, token id or connection id. The store
/// itself never deletes a request: the retention pass (outbound_request_retention.hpp) does.
/// `enqueue` and `find_by_key` answer a key from the live request first and from its tombstone
/// second, in one statement.
///
/// Logs hold the first line of the database's error text and fault names; never a variable, a
/// caller key or a body.

#include <cstddef>
#include <cstdint>
#include <chrono>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "outbound_request.hpp"
#include "outbound_request_read_scope.hpp"
#include "outbound_request_types.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::pg {
class PgPool;
}

namespace yuzu::server::outbound {

/// The states in which a request holds its ordering key: a later request of the same connection,
/// submitter and ordering key is not claimed while an earlier one is in any of them. `dead` and
/// `needs_resolution` are in the list because neither is final for ordering: an operator ends them
/// (a release, a resolution or a replay), or the check of a class C request finds the record and
/// marks it `delivered`; until then the key is held. The one spelling of the list: the claim and
/// the `blocked_by` read take it from here, as a comma-separated list of quoted state names to put
/// between parentheses. Migration 5 built its partial index from a frozen copy of this text and
/// does not read this constant, so a later change here cannot move the recorded hash of that
/// migration; a later change needs a new migration that recreates the index. A test pins the copy
/// to this text today.
inline constexpr const char* kOrderingBlockingStatesSql =
    "'pending','sending','retry_wait','needs_resolution','dead'";

/// The rows the queue count reads: the four queued states and a `dead` request that carries an
/// ordering key (it holds its key, and is never pruned, until an operator releases it). The four
/// queued states count toward the global count cap, the global byte cap and their submitter's own
/// cap; an unreleased keyed `dead` request counts toward its own submitter's cap only; an unkeyed
/// `dead` request counts toward none. Migration 5 built the per-submitter partial index from a
/// frozen copy of this text, which serves the per-submitter count as it is, and does not read this
/// constant (same rule as above); a test pins the copy to this text today.
inline constexpr const char* kCountsTowardCapSql =
    "state IN ('pending','sending','retry_wait','needs_resolution') "
    "OR (state = 'dead' AND ordering_key IS NOT NULL)";

/// The retention timestamp of a `request` row, as SQL over its own columns, in milliseconds since
/// the epoch of the database's clock: the last change (`updated_at`, authored by the database) of
/// a row that has ended and owes no audit row, and NULL for every other row, so a request that has
/// not ended, or whose audit row is still owed, is never selected, counted or deleted by the
/// retention pass. A `dead` request that carries an ordering key is not an ended request for this
/// purpose: it holds its key until an operator releases it (it then becomes `cancelled` and ages
/// like the others), so it is NULL here at every age. A `dead` request without a key blocks
/// nothing and ages like any ended request. The pass takes it as the guarded delete's timestamp.
/// Migration 5 builds the `request_prune_idx` partial index from a frozen copy of this text, and
/// migration 3 built its own from a frozen copy of the text it applied (a different one). Neither
/// reads this constant, so no later change moves a recorded migration hash; a later change needs a
/// new migration that recreates the index. The planner uses the index for a range on this
/// expression only when the two expressions are equal, so a test pins this text and holds the copy
/// of migration 5 equal to it.
inline constexpr const char* kPrunableAtSql =
    "CASE WHEN (state IN ('delivered','cancelled','expired','abandoned') "
    "OR (state = 'dead' AND ordering_key IS NULL)) "
    "AND NOT audit_owed AND NOT submit_audit_owed "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END";

/// The payload-drop timestamp of a `request` row, in the same form as kPrunableAtSql: the last
/// change (`updated_at`) of a request that has ended and whose variables are still held
/// (`payload_dropped_at` is NULL), and NULL for every other row. A request that has not ended is
/// never selected, and a request whose payload was dropped is not selected again, so the drop
/// pass ends. A `dead` request that carries an ordering key is never selected, as for
/// kPrunableAtSql: a request that holds its key keeps its payload, which a replay needs. An owed
/// audit row does not hold a payload back: the audit rows carry no variable values, and the row
/// itself still waits for its flag in kPrunableAtSql. The pass takes it as the guarded update's
/// timestamp; migration 5 builds the `request_payload_drop_idx` partial index from a frozen copy of
/// this text. As for kPrunableAtSql, a later change needs a new migration that recreates the index.
inline constexpr const char* kPayloadDroppableAtSql =
    "CASE WHEN (state IN ('delivered','cancelled','expired','abandoned') "
    "OR (state = 'dead' AND ordering_key IS NULL)) "
    "AND payload_dropped_at IS NULL "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END";

/// The count behind the gauge yuzu_server_outbound_retention_payloads_overdue: ended requests whose
/// variables are still held (kPayloadDroppableAtSql is not NULL), not already empty, and that ended
/// more than `$1` milliseconds ago (the caller binds kPayloadOverdueAfterMs). The two tests on the
/// expression are the same text as migration 5's index predicate and a range on it, which is built
/// to let the planner use `request_payload_drop_idx` and read only the rows past the threshold; the
/// test on the length of `variables` is a filter on those rows. A test asserts only that the
/// index is usable for this statement (its name appears in the plan with sequential scans
/// disabled, on a small table); the plan on a large table is design, not observed. One bigint
/// comes back.
[[nodiscard]] std::string payload_overdue_count_sql();

class OutboundRequestStore {
public:
    template <class T> using Result = std::expected<T, RequestError>;

    /// Migrates the schema and probes it. is_open() is false when the pool gives no connection, the
    /// migration fails or the probe finds a table, column, type, default or index missing.
    explicit OutboundRequestStore(pg::PgPool& pool);

    OutboundRequestStore(const OutboundRequestStore&) = delete;
    OutboundRequestStore& operator=(const OutboundRequestStore&) = delete;
    OutboundRequestStore(OutboundRequestStore&&) = delete;
    OutboundRequestStore& operator=(OutboundRequestStore&&) = delete;
    ~OutboundRequestStore() = default;

    [[nodiscard]] bool is_open() const noexcept { return open_; }

    /// Wire the request counter and the queue gauges. Call before any write.
    void set_metrics(yuzu::MetricsRegistry* metrics);

    /// One transaction: when the caller key was used before, the first request is returned with
    /// `existing` (same payload digest, even when the queue is full) or KeyConflict (another one);
    /// the first request is the live one, or, once it has been deleted, its tombstone (its id and
    /// final state, read in the same statement); otherwise a new `pending` request is inserted
    /// unless the queue is over its cap (QueueFull). A request with an ordering key takes the next
    /// `ordering_seq` in the same transaction, under the enqueue lock: above every committed one
    /// even when the sequence was left behind them, in which case the sequence is moved forward
    /// too. A keyed `dead` request counts toward its own submitter's cap until it is released, and
    /// toward neither the global count cap nor the global byte cap (the four queued states count
    /// toward all three). Busy when the enqueue lock or a statement waited past its bound; DbError
    /// when a statement failed or the answer of the insert or the COMMIT is not known (read the
    /// request to see whether it was stored).
    [[nodiscard]] Result<EnqueueOutcome> enqueue(const NewRequest& request);

    /// The request with `id` (a uuid) that `scope` admits, or NotFound. A request of another
    /// submitter is NotFound, the same answer as an id nothing has: the scope is a condition of
    /// the SELECT, so a hidden row is never fetched or parsed (not even to learn that it cannot be
    /// parsed). DbError when the query failed; UnreadableRow when it returned the row and the row
    /// fails the checked parse (the only call that answers it). `with_variables` also reads the
    /// canonical variable bytes, which can hold Personal-class values; they are empty once the
    /// request's payload has been dropped. `blocked_by` is filled here and nowhere else: for a
    /// `pending` or `retry_wait` request that carries an ordering key, the id of the earliest
    /// earlier request of its connection, submitter and key that is in a blocking state; empty for
    /// any other request.
    [[nodiscard]] Result<RequestRecord> get(std::string_view id, const RequestReadScope& scope,
                                            bool with_variables = false) const;
    /// Up to `limit` (at most kMaxRequestPage) requests in `state`, oldest first. Never variables.
    [[nodiscard]] Result<std::vector<RequestRecord>> list_by_state(RequestState state,
                                                                   std::size_t limit) const;
    [[nodiscard]] Result<QueueCounts> count_queue() const;
    /// Read-only: the queued requests (pending, sending, retry_wait, needs_resolution) counted per
    /// connection and state, in one statement, ordered by connection id. A connection with no
    /// queued request has no row. Takes no lock and writes nothing; the answer is a snapshot that
    /// can be out of date by the time the caller reads it. Unavailable when the store is closed or
    /// the pool waited past its bound; DbError when the statement failed or an answer is not a
    /// state and a whole count (a count is never guessed). `checking` counts the requests of
    /// `needs_resolution` whose deadline is still ahead, as needs_resolution_stats does.
    [[nodiscard]] Result<std::vector<ConnectionQueueCounts>> count_by_connection() const;

    /// Up to `limit` (clamped to 1..kMaxListPage) requests, newest first on (created_at_ms, id),
    /// that `scope` admits and that match `filter`, after `after` when given. Never variables. The
    /// scope is a condition of the SELECT, applied before the order and the limit, so a page of
    /// one submitter is full whatever other submitters have queued, and the next cursor is that
    /// submitter's own last row. The rows and the cursor use the same millisecond-truncated
    /// creation time, so a page boundary never repeats or skips a row. An unreadable row fails
    /// the whole call, as DbError (only `get` tells the two faults apart).
    [[nodiscard]] Result<ListPage> list(const RequestReadScope& scope, const ListFilter& filter,
                                        const std::optional<ListCursor>& after,
                                        std::size_t limit) const;

    /// Read-only: the request stored under (`namespace_key`, `caller_key`), or nullopt. A request
    /// that has been deleted answers from its tombstone (its id, final state and payload digest),
    /// read in the same statement as the live row, so a deletion between two reads can never make
    /// both miss. Takes no lock and writes nothing; the answer can be out of date by the time the
    /// caller acts on it.
    [[nodiscard]] Result<std::optional<KeyHit>> find_by_key(const Sha256Digest& namespace_key,
                                                            std::string_view caller_key) const;

    /// Read-only: would `requests` new requests from `submitter`, `body_bytes` rendered bytes in
    /// all, fit under the global and per-submitter caps now? QueueFull when not. Advisory (no
    /// lock): `enqueue` decides.
    [[nodiscard]] Result<bool> has_room(std::string_view submitter, std::int64_t body_bytes,
                                        std::int64_t requests = 1) const;

    /// Sets `submit_audit_owed` of a request, in any state, so the reconciler writes its submit
    /// success row. `enqueue` already sets it in the insert of a new request, so this is only
    /// needed to raise it again. It is a column of its own: the sender's `audit_owed` flag and its
    /// attempt guard are never read or changed by it or by mark_submit_audit_written. false when
    /// the flag is set already or no row has that id. Not fenced: it only raises a flag.
    [[nodiscard]] Result<bool> mark_audit_owed(std::string_view id);

    /// Clears `submit_audit_owed` once the submit success row is stored (by the enqueue service or
    /// the reconciler). false when it was not set. Not fenced: it only lowers a flag, and touches
    /// no other column.
    [[nodiscard]] Result<bool> mark_submit_audit_written(std::string_view id);

    /// Moves up to `limit` pending or retry_wait requests whose `expires_at` has passed to
    /// `expired` (reason `expired_unsent`, or the stored reason while `audit_owed` is set) and
    /// returns their ids. A `sending` request is never touched. The clock is the database's.
    [[nodiscard]] Result<std::vector<std::string>> expire_due(std::size_t limit);

    // --- the sender's writes (PR 1.6). Every timestamp is the database's; `ttl` and the delays
    // --- are durations the database adds to its own `now()`.

    /// Claims the oldest due `pending` or `retry_wait` request that has not expired, or the check
    /// of a `needs_resolution` request that is due, of a connection that has no request `sending`:
    /// state `sending`, a new attempt token, `attempt_no` plus one, a claim that ends `ttl` from
    /// now. Returns it WITH its variables (the sender is their only reader), or nullopt when none
    /// is due or the fence is lost. Sends and checks share one due-time order (`next_attempt_at` of
    /// a send, `probe_next_at` of a check), so neither starves the other. A check is due when its
    /// request is `needs_resolution`, owes no outcome audit row, `probe_next_at` has passed and
    /// `probe_deadline` has not. It ignores `expires_at` (a check is a read) and the ordering-key
    /// rule (the request is the head of its key itself), and obeys the one-sending rule and the
    /// excluded connections. The claim of a check has `claim_is_probe` set; a send claim has it
    /// clear. At most one request
    /// per connection is ever `sending`: the claim takes a short transaction under a claim lock
    /// (Busy when that wait or a statement passes its bound). A `sending` row whose claim has
    /// expired still counts, because its sender may still be sending: the connection is used
    /// again only after `reclaim_expired` has resolved it. A request with an ordering key is not
    /// claimed while an earlier request of its connection, submitter and key is `pending`,
    /// `sending`, `retry_wait`, `needs_resolution` or `dead`. A request of a connection id in
    /// `excluded_connections` is never claimed, so it keeps its `attempt_no` and its place; an
    /// empty set excludes nothing. The caller names the connections it is holding work back for;
    /// the store applies no policy of its own to them. A `retry_wait` request whose outcome audit
    /// row is still owed (`audit_owed`) is not claimed until that row is stored (the sender's own
    /// write, the reconciler, or an operator action that writes it first): a claim would end in a
    /// settle that replaces the state and reason the row is built from. The retry therefore waits
    /// at least until the reconciler's pass after its minimum age, and for as long as the row
    /// cannot be stored; a keyed request held this way still holds its key. A `pending` request
    /// is claimed whatever its flag says (no statement of this store leaves one owed). Nothing is
    /// sent twice and no request is left `sending` by the wait.
    [[nodiscard]] Result<std::optional<RequestRecord>>
    claim_next(const LeaderFence& fence, std::chrono::seconds ttl = kClaimTtl,
               std::span<const std::int64_t> excluded_connections = {});
    /// Makes the send intent durable: inserts the `attempt` row of this claim. true means the row
    /// was inserted and the send may follow; false means the token is not current, the claim has
    /// expired or the fence is lost, so nothing may be sent. This insert is the authoritative
    /// check. In the same statement a send claim stores `probe_delay` (the settle delay of a
    /// definition that finds its record by its key; nullopt for every other send) so that a claim
    /// lost after this point can still open its check, and the claim of a check counts itself in
    /// `probe_checks`. A delay on a check claim is ignored; a negative one, or one over one day,
    /// is DbError.
    [[nodiscard]] Result<bool>
    record_send_intent(std::string_view id, std::string_view token, const LeaderFence& fence,
                       std::optional<std::chrono::seconds> probe_delay = std::nullopt);
    /// Ends the claim after a send: the new state, `audit_owed` set, the attempt's result stored,
    /// and for a delivery the vendor's reference (never empty, at most kMaxExternalRefBytes; a
    /// reference on any other state is refused), in one transaction. A settle of a send claim takes
    /// `ProbeStep::None` or `Open`, one of a check claim `Again` or `End`; a combination the spec
    /// does not allow (see SettleSpec) is DbError before any SQL. `Open`: the check is due
    /// `probe_delay` from now and ends for good `probe_delay` plus kProbeLimit from now, with no
    /// check sent yet. `Again`: due `probe_delay` from now, never later than the deadline, which
    /// is kept. `End`: the check is closed. The claim marks are always cleared. false means stale
    /// (the token is not current, the request is not `sending`, the claim is of the other kind,
    /// or the fence is lost): nothing changed, and the caller records the result with
    /// record_late_result.
    [[nodiscard]] Result<bool> settle(std::string_view id, std::string_view token,
                                      const SettleSpec& spec, const LeaderFence& fence);
    /// Ends a claim that sent nothing (no attempt row): `sending` to retry_wait or dead, or, for
    /// the claim of a check, to needs_resolution (the only place a check goes). A give-back to
    /// retry_wait keeps the stored reason while `audit_owed` is set (a claimed request carries the
    /// flag only if it was claimed from `pending` with the flag set); dead writes its own. A check
    /// given back keeps its reason and flag and is due `delay` from now (never past its
    /// deadline); with `probe_end` it is closed with the spec's reason, and `audit_owed` set when
    /// the spec says so. `retry_wait` and `dead` match only a send claim, `needs_resolution` only
    /// a check claim. false as for settle.
    [[nodiscard]] Result<bool> release_unsent(std::string_view id, std::string_view token,
                                              const ReleaseSpec& spec, const LeaderFence& fence);
    /// Stores the result of an attempt whose settle was refused as stale. Evidence only: it is not
    /// fenced (it must record a former leader's result) and never overwrites a result. It changes
    /// no request, with one exception: a result of reason::kProbeFoundMany (a check that found
    /// more than one row) also sets `duplicate_found`, in the same transaction and only when this
    /// call stored the result, so a send_again is refused for good as after a check that ended on
    /// that finding; the request row is locked first and nothing else on it changes (not its
    /// state, reason, times or audit flag). A late result of one row stays on the attempt only.
    /// false when the attempt row has a result already or does not exist.
    [[nodiscard]] Result<bool> record_late_result(std::string_view id, std::string_view token,
                                                  std::string_view result);
    /// Takes back up to `limit` claims that have expired. With an attempt row for the token the
    /// request goes to `needs_resolution` (reason claim_lost_after_intent, `audit_owed` set, the
    /// attempt result left NULL); without one it goes to `retry_wait`, due now (reason
    /// claim_lost_before_intent). Never to `pending`. As for `release_unsent`, the retry_wait
    /// reason stored is kept while `audit_owed` is set. A send claim with an attempt row and a
    /// stored probe delay opens its check as `settle` with `Open` does. A check claim goes back
    /// to `needs_resolution` with its check still open and due now: with an attempt row the reason
    /// is probe_lost and `audit_owed` is set, without one the reason and flag are unchanged.
    [[nodiscard]] Result<ReclaimCounts> reclaim_expired(std::size_t limit,
                                                        const LeaderFence& fence);
    /// Ends up to `limit` checks whose deadline has passed, whatever state the connection is in:
    /// `needs_resolution` rows with `probe_deadline` at or before the database's now() lose their
    /// check, get `audit_owed` set and the reason probe_timed_out, except that a row that owes an
    /// outcome row keeps its reason when the reason is not the check's own (the reason of the
    /// unclear send: a reason of the sweep's would replace the one its owed row is built from). A
    /// row that owes with probe_retry or probe_lost, which say the check is still open, gets
    /// probe_timed_out, and its owed row is written with that reason. Fenced, and a row
    /// another transaction holds is left for the next call. A check in flight (`sending`) is not
    /// touched: it finishes, and a lost one is reclaimed. Returns how many checks ended.
    [[nodiscard]] Result<std::size_t> end_overdue_probes(std::size_t limit,
                                                         const LeaderFence& fence);
    /// The delivered request whose duplicate look is due first, or nullopt. Due: `delivered`, a
    /// class C mutation sent at least twice (a send that ended as not sent is not counted)
    /// (`effect_sends`), no duplicate recorded, no look finished, and kDuplicateLookDelay past the
    /// delivery (or past the time a step set). A connection in `excluded_connections`, or with a
    /// `sending` request, is left out, except that an `overdue` look is given whatever its
    /// connection: nothing is read for it. Reads only, under the epoch fence: a caller that is not
    /// the leader gets nullopt. Nothing is claimed; record_duplicate_step guards each write.
    [[nodiscard]] Result<std::optional<DuplicateLook>>
    next_duplicate_look(const LeaderFence& fence,
                        std::span<const std::int64_t> excluded_connections) const;
    /// Stores one step of a look (see DuplicateStep), under the epoch fence. Finish with
    /// `Duplicate` also sets `duplicate_found`. It never changes the state, the reason, the
    /// reference, `updated_at` or `audit_owed`. false when the request is not `delivered`, its look
    /// is finished, a duplicate is recorded, the step is for another generation or the fence no
    /// longer holds. A step with fields that do not fit its kind is DbError.
    [[nodiscard]] Result<bool> record_duplicate_step(const LeaderFence& fence, std::string_view id,
                                                     const DuplicateStep& step);
    /// Clears `audit_owed` of the attempt `attempt_no` once its audit row is stored, but only while
    /// the request still holds the reason the row was built from (`outcome_reason`, 1 to 128
    /// characters; an empty or longer one is DbError). false when the flag was not set, is
    /// another attempt's, or the request holds another reason since: the sweep of an overdue check
    /// changes the reason of a request that owes a row, and the flag then stays set for the row of
    /// the reason it holds. Not fenced: it only lowers a flag.
    [[nodiscard]] Result<bool> mark_audit_written(std::string_view id, std::int32_t attempt_no,
                                                  std::string_view outcome_reason);
    /// Requests whose outcome audit row is still owed (the `audit_owed` flag is set).
    [[nodiscard]] Result<std::int64_t> count_audit_owed() const;
    /// The age in whole seconds (the database's `now()` minus `updated_at`) of the oldest request
    /// whose outcome audit row is owed (`audit_owed`) and that is not `sending`, in any other
    /// state (`pending` included); 0 when there is none. The submit flag is not read. A failed
    /// read is counted as a read degrade, as for `count_audit_owed`.
    [[nodiscard]] Result<std::int64_t> oldest_audit_owed_age_seconds() const;
    /// Up to `limit` (at most kMaxRequestPage) requests with an audit row owed (either flag),
    /// oldest first: not `sending`, and last changed at least `min_age` ago by the database's
    /// clock. Never with variables. A row the checked parser refuses is counted, not returned.
    [[nodiscard]] Result<AuditOwedPage> list_audit_owed(std::size_t limit,
                                                        std::chrono::seconds min_age) const;

    /// Re-reads the queue counts and sets the depth gauges of all nine states and the byte gauge,
    /// sets the resolution gauges (refresh_resolution_gauges), and sets the overdue-payload gauge
    /// yuzu_server_outbound_retention_payloads_overdue (ended requests that still hold their
    /// variables more than kPayloadOverdueAfter after they ended; each read is separate, and a
    /// read that fails leaves its own gauge as it was: a store that is not open or a pool that
    /// times out counts the read-degrade counter and logs nothing, and a query error counts it and
    /// logs a line: a warning for the overdue read, an error for the others). The periodic refresh
    /// (refresh_liveness_gauges) and the retention pass call it, the pass after it has deleted
    /// rows, because the gauges of the ended states fall then. The writes of this store do not:
    /// they refresh only the queued states (see refresh_queued_gauges), so the gauge of an ended
    /// state follows an event at the next periodic refresh, not at once. Does nothing without
    /// metrics, and keeps the old values when the read fails.
    void refresh_depth_gauges() const;

    // --- operator actions (PR 1.9). Each is ONE guarded UPDATE; every timestamp is the database's
    // --- and `ttl` is a duration it adds to its own now(). None reads, parses or changes the
    // --- variables, so each works on a row the claimer cannot parse. None is fenced by the leader
    // --- epoch: an operator write is not a sender settle, and a claimed row never matches.
    // --- A zero-row answer is `applied = false`, never an error; the caller reads the request
    // --- again (head_of) to learn which guard it failed.

    /// The columns an operator action classifies a request by, or NotFound. Plain column reads:
    /// works on a row `get` would refuse as unparsable. `scope` is a condition of the SELECT: a
    /// request it does not admit is NotFound, as an unknown id is.
    [[nodiscard]] Result<RequestHead> head_of(std::string_view id,
                                              const RequestReadScope& scope) const;

    /// A request in `from` with attempt number `attempt_no`, the state and attempt the caller
    /// read: `pending` or `retry_wait` with no claim token -> `cancelled`, reason
    /// operator_cancelled. A `dead` request that carries an ordering key also moves to `cancelled`
    /// (the release of a blocking head; its `outcome` is kept). A `dead` request without a key
    /// blocks nothing and never matches, and neither does a `sending` row, so a cancel cannot race
    /// the sender into a half-sent state. A request that still owes the sender's outcome row
    /// (`audit_owed`) never matches in any of these states, and this statement never changes the
    /// flag: whoever stores that row clears it (mark_audit_written), and the caller then makes the
    /// cancel again (the resolution service does both). The three resolve statements below and
    /// replay_dead refuse such a request the same way. A request that is no longer in `from` with
    /// that attempt (a `dead` head an operator replayed since, a retry that moved on) matches
    /// nothing, so the cancel never ends a request in a state the caller did not read. A `from` the
    /// statement does not start from (`sending`, a settled state) matches nothing: `applied =
    /// false`. A negative `attempt_no` or a `from` that is not a state is DbError.
    [[nodiscard]] Result<TransitionOutcome> cancel(std::string_view id, RequestState from,
                                                   std::int32_t attempt_no);
    /// `needs_resolution` with `attempt_no` -> `delivered`, reason operator_delivered; a non-empty
    /// `ref` (at most kMaxExternalRefBytes) is stored as the external reference. An open check is
    /// closed by it (a check being sent is `sending` and never matches). A request that
    /// still owes the sender's outcome row (`audit_owed`) does not match, and the flag is never
    /// changed here (see cancel).
    [[nodiscard]] Result<TransitionOutcome>
    resolve_delivered(std::string_view id, std::int32_t attempt_no, std::string_view ref);
    /// `needs_resolution` with `attempt_no` -> `pending`, reason operator_resend: generation plus
    /// one (so the wire key changes), claim fields cleared, due now, `expires_at` = now + `ttl`
    /// (1 second to kMaxTtl). `attempt_no` keeps counting. The caller key and payload digest are
    /// unchanged. This is the one place the engine knowingly allows a second effect. A request
    /// whose check is open, or in which a check found more than one row, does not match. A request
    /// that still owes the sender's outcome row (`audit_owed`) does not match, and the flag is
    /// never changed here (see cancel).
    [[nodiscard]] Result<TransitionOutcome>
    resolve_send_again(std::string_view id, std::int32_t attempt_no, std::chrono::seconds ttl);
    /// `dead` with `attempt_no` and a payload still held -> `pending`, reason operator_replayed:
    /// generation plus one (so the wire key changes), claim fields cleared, due now, `expires_at` =
    /// now + `ttl` (1 second to kMaxTtl). `attempt_no` keeps counting. The ordering key and the
    /// ordering sequence are not touched, so a replayed keyed head stays the head of its key. The
    /// request counts toward the queue caps again, so the queue-cap check runs in the same
    /// transaction as the UPDATE, under the lock `enqueue` takes: QueueFull when the global count,
    /// the byte sum or the submitter's own count would pass its cap. The row is counted once: a
    /// keyed `dead` request already counts toward its submitter's cap, an unkeyed one toward none.
    /// A request that is not `dead`, whose attempt number differs, whose payload was dropped or
    /// that still owes the sender's outcome row (`audit_owed`; the flag is never changed here, see
    /// cancel) or on which a check found more than one row (`duplicate_found`, which a late answer
    /// can set on a request already sent again) answers `applied = false` and is left as it was,
    /// with no cap check (the caller reads `head_of` and `payload_dropped` to tell which). NotFound
    /// when no request has the id; Busy when the lock or a statement waited past its bound.
    [[nodiscard]] Result<TransitionOutcome>
    replay_dead(std::string_view id, std::int32_t attempt_no, std::chrono::seconds ttl);
    /// Whether the request's payload has been dropped (`payload_dropped_at` is set). NotFound for
    /// an unknown id. Reads no variables.
    [[nodiscard]] Result<bool> payload_dropped(std::string_view id) const;
    /// `needs_resolution` with `attempt_no` -> `abandoned`, reason operator_abandoned. Frees the
    /// request's share of the queue cap. The caller key is kept. An open check is closed by it. A
    /// request that still owes the sender's outcome row (`audit_owed`) does not match, and the
    /// flag is never changed here (see cancel).
    [[nodiscard]] Result<TransitionOutcome> resolve_abandon(std::string_view id,
                                                            std::int32_t attempt_no);

    /// The attempts of a request, oldest first: evidence for an operator, never vendor text. An
    /// unknown id gives an empty list; the caller reads the request to tell NotFound. `scope` is a
    /// condition of the SELECT, on the submitter of the request: a request it does not admit gives
    /// the empty list, as an unknown id does.
    [[nodiscard]] Result<std::vector<AttemptEvidence>> attempts_for(std::string_view id,
                                                                    const RequestReadScope& scope) const;

    /// How many requests wait in `needs_resolution` for an operator and how long the oldest has
    /// waited, and how many wait there with an open check, one whose deadline is still ahead
    /// (counted in neither of the first two). A check past its deadline is held, and its age runs
    /// from the deadline, so a sweep that has not ended it does not hide it.
    [[nodiscard]] Result<NeedsResolutionStats> needs_resolution_stats() const;
    /// Sets yuzu_server_outbound_needs_resolution,
    /// yuzu_server_outbound_needs_resolution_oldest_age_seconds and
    /// yuzu_server_outbound_probes_open from needs_resolution_stats (left
    /// as they were when the read fails). Every state change here calls it; a periodic caller
    /// keeps the age current while nothing changes. No-op without set_metrics.
    void refresh_resolution_gauges() const;
    /// The periodic refresh of every gauge a quiet replica would otherwise leave stale: the depth
    /// and byte gauges and the resolution gauges (refresh_depth_gauges), then
    /// yuzu_server_outbound_oldest_due_age_seconds, the age of the oldest request that is due
    /// and has not expired, or of the check that is due and before its deadline (0 when none is
    /// due). Read-only: no replica needs to have written
    /// anything. A gauge whose read fails keeps its old value. No-op without set_metrics.
    void refresh_liveness_gauges() const;

private:
    /// What the store's own writes call after a state change: re-reads only the four queued states
    /// (pending, sending, retry_wait, needs_resolution; the states that count toward the queue
    /// cap), sets their depth gauges and the byte gauge, then the resolution gauges. The gauges of
    /// the five ended states are left as they were, so a write never counts the ended rows, which
    /// are many once they are kept for months. Does nothing without metrics, and keeps the old
    /// values when the read fails.
    void refresh_queued_gauges() const;

    /// The per-state counts behind count_queue and refresh_queued_gauges: every state, or, when
    /// `queued_only`, only the queued states (the ended states then read as 0).
    [[nodiscard]] Result<QueueCounts> read_counts(bool queued_only) const;

    /// Sets the oldest-due-age gauge. Only `pending` and `retry_wait` requests whose
    /// next_attempt_at has passed and whose expires_at has not count: a paused connection's
    /// requests and a request given back after a throttle or a refused credential are dated in
    /// the future, and an expired one is not work. The queued requests of a connection held by a
    /// quota group hold keep their due time and are counted.
    void refresh_due_gauge() const;

    /// Sets yuzu_server_outbound_retention_payloads_overdue from payload_overdue_count_sql. A read
    /// that fails keeps the old value. Called by refresh_depth_gauges only: the writes of this
    /// store do not count the ended rows. No-op without set_metrics.
    void refresh_payload_overdue_gauge() const;

    pg::PgPool& pool_;
    yuzu::MetricsRegistry* metrics_{nullptr};
    bool open_{false};
};

} // namespace yuzu::server::outbound
