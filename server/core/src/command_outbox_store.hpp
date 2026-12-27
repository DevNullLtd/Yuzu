#pragma once

/// @file command_outbox_store.hpp
/// WS-3 slice 3.3 (ADR-2002 §6): the durable **transactional command outbox**
/// behind leader-driven background dispatch. A side-effecting background producer
/// commits a `pending` outbound-command row; a leader-gated delivery loop drives
/// `pending → sent`; a crash between the commit and the wire send re-drives from
/// `pending`. The receiver (the agent) dedups on `command_id` (WS-0, durable), so
/// an at-least-once re-drive is **effectively-once**, never exactly-once — a
/// duplicate wire send is absorbed at the endpoint.
///
/// TWO PRODUCER SHAPES — do not conflate them (arch-F2):
///   * `claim_and_enqueue_on(conn, ...)` commits the `pending` row in the SAME
///     transaction as the producer's own state transition (true
///     claim-before-side-effect atomicity) — for a future producer whose state
///     ALSO lives in Postgres and can share a txn.
///   * `claim_and_enqueue(...)` autocommits on its own bounded lease. The FIRST
///     consumer, `ScheduleRunner`, uses THIS: its state transition
///     (`ScheduleEngine::advance_schedule`) is a SEPARATE write, so cross-txn
///     atomicity is impossible. Correctness there rests entirely on the
///     `occurrence_id` PRIMARY KEY being idempotent — a crash-before-advance
///     re-fire recomputes the identical key and reads `AlreadyEnqueued`, so no
///     second occurrence is produced (see `schedule_runner.hpp`). Do NOT assume
///     enqueue and the producer's transition are atomic for that consumer.
///
/// THE TWO STRUCTURAL GUARANTEES (read before touching the SQL — they are the
/// whole point of this store, and an adversarial review of the plan made both
/// load-bearing):
///
///  1. **The occurrence key is a PRIMARY KEY (a UNIQUE constraint).** It — not
///     the epoch fence, not `FOR KEY SHARE` — is the PRIMARY guard against a
///     duplicate occurrence. Two racing leaders (a paused ex-leader that has
///     not yet noticed its lock moved, and the new leader) that both compute
///     the SAME `occurrence_id` for the same logical occurrence will each
///     attempt the enqueue; the second `INSERT ... ON CONFLICT DO NOTHING`
///     commits zero rows. The producer reads that as `AlreadyEnqueued` — an
///     idempotent success, NOT a failure — because the occurrence is durably
///     present exactly once. This closes the residual in-flight epoch-race
///     window (a handover committing after the guarded statement's snapshot)
///     that the epoch fence alone cannot: with the unique key the loser simply
///     no-ops instead of double-inserting.
///
///  2. **The epoch fence is the defense-in-depth ATTEMPT gate.** Every claim
///     (`claim_and_enqueue`, `mark_sent`, `mark_failed`, `reschedule`) embeds
///     `LeaderElector::epoch_fence_sql(lock_name, epoch)` INTO its writing
///     statement, so the leader epoch is verified ATOMICALLY with the write
///     (never a check-then-act boolean read — see the primitive's header). A
///     stale ex-leader's cached epoch is below the current one, so its guarded
///     write admits zero rows. On the single-replica deployment the sole
///     replica is always the leader, so the fence never rejects anything and
///     this store behaves as a plain durable queue.
///
/// ISOLATION CONTRACT (`leader_elector.hpp`, `epoch_fence_sql` doc). The fence
/// is a scalar subquery over `leader_elector.leader_state`, read under the
/// writing statement's transaction snapshot. Every method here runs its
/// guarded write as the FIRST data statement of its transaction (a single
/// autocommit statement, or the first statement inside a `with_txn`), never
/// after an earlier statement in a REPEATABLE READ / SERIALIZABLE transaction
/// whose snapshot predates a concurrent handover. Because guarantee (1) makes
/// the unique key the primary guard, `FOR KEY SHARE` on the fence row is NOT
/// required for the first consumer (`ScheduleRunner`); the fence is belt to the
/// unique key's braces.
///
/// TWO DISPATCH PLANES (ADR-2002 Decision 1). This store is for LEADER-DRIVEN
/// BACKGROUND dispatch ONLY. An operator-triggered SYNCHRONOUS dispatch runs on
/// whichever active-active replica received the request (frequently a
/// non-leader) and is arbitrated by its own per-occurrence durable CAS — it
/// MUST NOT enqueue here with an epoch fence, or it regresses the active-active
/// operator plane.
///
/// Posture (ADR-0012 §1): AUTHORITATIVE / fail-hard. The outbox IS the source
/// of truth for what background dispatch is owed; `list_pending` feeds a
/// dispatch decision, so a degraded read returns a TYPE-DISTINGUISHABLE
/// `unexpected(db_error)`, never a silently-empty vector that reads as "nothing
/// owed" (which would silently drop every scheduled fire).
///
/// REDELIVERY HORIZON (#3678). A re-drive re-sends the STABLE `command_id`, and the agent's dedup
/// ring forgets a terminal command after `kAgentDedupRingRows` newer ones, so a re-drive that old
/// would RE-EXECUTE. Three nullable columns record where the dispatch counters stood before a
/// row's FIRST delivery attempt (`dispatch_position.hpp`): `dispatch_seq_first_sent` (the shared
/// sequence), `dispatch_unrecorded_first_sent` (the stamping process's own unrecorded-dispatch
/// count) and `dispatch_stamp_epoch` (the leader epoch of the stamping term, which says whether a
/// later reader is the SAME process, so the local counts can be differenced, or another). They
/// are written together by `stamp_first_send` (epoch-fenced, NULL-only: the first stamp wins and
/// the origin never moves forward). The delivery loop dead-letters (`mark_failed`,
/// `redelivery_horizon_exceeded` or `redelivery_sequence_regressed`) a re-drive whose estimate
/// reaches `kMaxOutboxRedeliveryHorizonCommands`. This store does not decide that -- it only
/// carries the stamp; the rule is `CommandOutboxDelivery` rule R4. It is the dispatch-count cap
/// of #4167; the time cap and the attempts cap are still open there.
///
/// SPENT-TICKET LEDGER (#6096). `ScheduleRunner` reads each row's `approval_id` back
/// (`occurrences_for_approval`) to decide that an approved scheduled ticket was already used.
/// Any FUTURE outbox reaper must therefore retain rows at least as long as the 7-day ticket
/// lifetime (`kApprovalTicketTtlSeconds`): a reaped row makes a spent ticket look unspent.
///
/// This store is a DUMB durable queue: it owns the idempotency key, the epoch
/// fence, the state machine, and the pending index — NOT the encoding of
/// `parameters` / `agent_ids` / `scope_expr`, which are opaque producer-owned
/// strings the delivery consumer round-trips verbatim. Born-on-Postgres
/// (ADR-0009 fresh-start): no legacy SQLite file, no backfill.

// Real header, not a forward-declare — pulls libpq's `PGconn` (needed by
// `claim_and_enqueue_on`) and `pg::PgMigration`, exactly as `leader_elector.hpp`
// does; the same rationale as `pg_migration_runner.hpp`'s own include note.
#include "pg/pg_migration_runner.hpp"

#include <chrono>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <vector>

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::pg {
class PgPool;
}

namespace yuzu::server {

/// Outcome of an epoch-fenced idempotent enqueue.
enum class OutboxEnqueueOutcome {
    Enqueued,        ///< This call committed the `pending` row.
    AlreadyEnqueued, ///< The occurrence was already present (idempotency race
                     ///< won by another attempt/leader) — an idempotent SUCCESS,
                     ///< the producer should advance its own state as if it had
                     ///< enqueued. NEVER a failure.
    FencedOut,       ///< The epoch fence rejected this write (a stale ex-leader).
                     ///< The occurrence is NOT present; the true leader owns it.
    Degraded,        ///< Store not open / lease timeout / query error — the
                     ///< producer MUST fail closed (not advance), so a retry
                     ///< re-attempts the enqueue.
};

/// Typed read failure (ADR-0036 type-distinguishable authoritative read).
enum class CommandOutboxError {
    store_unavailable, ///< not open / pool exhausted — the store cannot answer
    db_error,          ///< a query against an open store failed
};

/// A producer's request to enqueue one outbound command occurrence. All string
/// fields except the keys are opaque to this store (producer/consumer encoding).
struct OutboxEnqueueRequest {
    std::string occurrence_id;  ///< STABLE per-occurrence idempotency key (PK). The
                                ///< producer must derive it deterministically from the
                                ///< occurrence (e.g. schedule_id + occurrence anchor) so
                                ///< two racing leaders compute the identical value.
    std::string command_id;     ///< STABLE wire command id the agent dedups on (WS-0).
    std::string source;         ///< Producing subsystem, e.g. "schedule_runner".
    std::string plugin;
    std::string action;
    std::string scope_expr;     ///< Targeting scope expression (opaque).
    std::string agent_ids;      ///< Explicit target id list, producer-encoded (opaque).
    std::string parameters;     ///< Dispatch parameters, producer-serialized (opaque).
    std::string execution_id;   ///< Executions-ladder correlation id.
    std::string principal;      ///< Arming principal identity — the delivery consumer
                                ///< RE-RESOLVES the caller/authority from this at send
                                ///< time (never a serialized DispatchCaller — that would
                                ///< re-create the #1398 provenance-forgery hazard).
    std::string approval_id;    ///< Non-empty iff this occurrence cleared an approval gate at
                                ///< enqueue time. The delivery consumer stamps
                                ///< `DispatchCaller::approval_provenance = Ticket` from it, so a
                                ///< re-authorized AlwaysApproval/AdminOrApproval action still
                                ///< passes the #1398 ExecuteGate at send time (the approval that
                                ///< admitted it already happened; the caller's *authority* is
                                ///< re-checked fresh, the *approval provenance* is carried).
    /// Four-eyes P3: when set, the claim is fenced on THIS epoch instead of the epoch the
    /// enqueue seam reads when it claims. ScheduleRunner sets it for an approval-gated fire, to
    /// the leader term it read before its ticket and ledger reads, so a change of leader after
    /// those reads (even one that comes back to this replica) fences the claim out and the
    /// ticket is judged again on the next tick. Unset (every other producer): unchanged.
    std::optional<std::int64_t> fence_epoch;
};

/// A pending occurrence handed to the leader-gated delivery loop.
struct OutboxCommand {
    std::string occurrence_id;
    std::string command_id;
    std::string source;
    std::string plugin;
    std::string action;
    std::string scope_expr;
    std::string agent_ids;
    std::string parameters;
    std::string execution_id;
    std::string principal;
    std::string approval_id; ///< see OutboxEnqueueRequest::approval_id
    int attempts{0};
    /// #3678: where the dispatch counters stood before this row's FIRST delivery attempt
    /// (`dispatch_position.hpp`); nullopt = never stamped. A redrive compares the counters now
    /// against these to enforce the redelivery horizon. `dispatch_seq_first_sent` is the shared
    /// sequence; the other two let a reader decide whether the stamping process's own unrecorded
    /// count is comparable with its own (same leader epoch) or not.
    std::optional<std::int64_t> dispatch_seq_first_sent;
    std::optional<std::int64_t> dispatch_unrecorded_first_sent;
    std::optional<std::int64_t> dispatch_stamp_epoch;
};

class CommandOutboxStore {
public:
    /// Lease-acquire write deadline (ADR-0012 §2): this store is a
    /// leader-driven background surface (a scheduler tick, a delivery loop)
    /// with no operator waiting on a request, so the deadline is modest and
    /// the caller always has its own next tick to retry. #4982 round 6
    /// (Kimi K3): also the deadline `CommandDeliveryFinalizationOwner`'s own
    /// write uses — that class's write runs on THIS store's pool (it shares
    /// this store's cross-schema write reasoning exactly), so it references
    /// this ONE symbol rather than carrying its own independently-declared
    /// copy that a future tuning change could silently desync.
    static constexpr std::chrono::milliseconds kWriteTimeout{2000};

    /// Borrows the shared pool; runs the `command_outbox_store` schema migration
    /// on a pinned construction lease. `is_open()` is false if the lease was
    /// empty or the migration failed (a fatal startup error at the wiring site,
    /// per the PG store playbook §6). Born-on-Postgres: no `migrate_from_sqlite`.
    explicit CommandOutboxStore(pg::PgPool& pool);

    CommandOutboxStore(const CommandOutboxStore&) = delete;
    CommandOutboxStore& operator=(const CommandOutboxStore&) = delete;

    [[nodiscard]] bool is_open() const noexcept { return open_; }

    /// Wire a metrics sink for degrade counters (set-before-traffic).
    void set_metrics(yuzu::MetricsRegistry* metrics) noexcept { metrics_ = metrics; }

    /// Enqueue one occurrence on a CALLER-SUPPLIED connection, so the `pending`
    /// row commits in the SAME transaction as the producer's own state
    /// transition (claim-before-side-effect). `conn` must be inside an open
    /// transaction owned by the caller (e.g. a `PgPool::with_txn` body), and the
    /// guarded INSERT must be the FIRST data statement of that transaction (see
    /// the isolation contract in the file header). The epoch fence
    /// (`leader_lock_name` + `leader_epoch`) is embedded into the INSERT. This
    /// call does NOT commit — the caller's transaction owns commit/rollback, so
    /// the enqueue and the transition are atomic.
    ///
    /// Returns `Enqueued` / `AlreadyEnqueued` / `FencedOut` (see the enum). A
    /// query error returns `Degraded` and the caller must roll back and fail
    /// closed.
    [[nodiscard]] OutboxEnqueueOutcome claim_and_enqueue_on(PGconn* conn,
                                                            const OutboxEnqueueRequest& req,
                                                            const std::string& leader_lock_name,
                                                            std::int64_t leader_epoch);

    /// Convenience wrapper: enqueue on the store's own bounded, autocommitted
    /// lease (one statement, so atomic on its own). For a producer whose state
    /// transition is already durable, or for tests. Same fence + idempotency
    /// semantics as `claim_and_enqueue_on`.
    [[nodiscard]] OutboxEnqueueOutcome claim_and_enqueue(const OutboxEnqueueRequest& req,
                                                         const std::string& leader_lock_name,
                                                         std::int64_t leader_epoch);

    /// The pending occurrences due for delivery (`state='pending'` and
    /// `next_attempt_at <= now()`), oldest first, capped at `limit`. AUTHORITATIVE:
    /// a degraded read is `unexpected(db_error)`, never an empty vector (which the
    /// delivery loop would read as "nothing owed" and silently drop every
    /// scheduled fire). Not epoch-fenced — it is a read; the fence gates the
    /// subsequent state-changing claim.
    [[nodiscard]] std::expected<std::vector<OutboxCommand>, CommandOutboxError>
    list_pending(int limit = 100) const;

    /// The number of `pending` occurrences (the delivery backlog), for the
    /// `yuzu_server_command_outbox_pending` observability gauge (sre-F2/WS-11): a
    /// stuck delivery loop (leadership never acquired, degraded gate) shows flat
    /// event counters, so a backlog gauge is the only signal that scheduled
    /// dispatch has silently stopped. `nullopt` on a degraded read (the caller
    /// leaves the gauge unchanged rather than publishing a false 0). Cheap — a
    /// count over the partial `outbox_ready_idx`.
    [[nodiscard]] std::optional<std::int64_t> count_pending() const;

    /// Epoch-fenced `pending → sent`. Records that the occurrence was delivered
    /// so the delivery loop stops re-driving it. A stale ex-leader's mark is
    /// fenced out (0 rows) and the row stays `pending` for the true leader to
    /// re-drive — harmless, because the receiver deduped the duplicate wire send
    /// on `command_id`. `true` = transitioned, `false` = not (already terminal,
    /// fenced out, or no such row); `unexpected` = store degraded.
    [[nodiscard]] std::expected<bool, CommandOutboxError>
    mark_sent(const std::string& occurrence_id, const std::string& leader_lock_name,
              std::int64_t leader_epoch);

    /// #4982 round 3: the ATOMIC sibling of `mark_sent` for a genuine dispatch
    /// (`outcome.sent > 0`) — transitions the fenced `pending → sent` outbox row
    /// AND records the execution's real dispatch target count
    /// (`execution_tracker.executions.agents_targeted`) in ONE transaction,
    /// cross-schema, on this store's own pool (the same single Postgres
    /// instance/database `ExecutionTracker::reap_stuck_running_executions`'s
    /// own cross-schema `NOT EXISTS command_outbox_store.outbox` read already
    /// relies on — see that method's candidate predicate).
    ///
    /// #4982 round 5: the guarded transaction itself now lives in
    /// `CommandDeliveryFinalizationOwner::mark_sent_with_target`
    /// (command_delivery_finalization_owner.{hpp,cpp}) — the ADR-0012 §3
    /// cross-schema query owner, following `RbacAdminAuthorityOwner`'s own
    /// established shape. This method is now a THIN delegating forward (see
    /// the .cpp); the behavioral contract documented below is unchanged.
    ///
    /// CLOSES a real, empirically-reproduced race: calling `mark_sent` and
    /// `ExecutionTracker::set_agents_targeted` as two SEPARATE autocommit
    /// statements left a window, between the two commits, where the outbox row
    /// already read `state='sent'` (so the reaper's `NOT EXISTS (... state =
    /// 'pending')` clause no longer excluded it) while `agents_targeted` was
    /// STILL 0 — the reaper's `status='running' AND agents_targeted=0` half of
    /// its candidate predicate then matched a command that was, in truth, still
    /// being actively delivered/executed, and force-cancelled it with no kill
    /// RPC ever sent. Folding both writes into one transaction removes the
    /// window entirely: by the time any reader can observe `state='sent'`,
    /// `agents_targeted` is already its real, positive value in the SAME
    /// commit, so the reaper's `agents_targeted=0` clause naturally excludes
    /// the row.
    ///
    /// Returns `true` iff THIS call owns the transition and BOTH writes
    /// committed — the caller then finalizes as a normal successful delivery.
    /// Returns `false` iff the outbox row was already terminal or this replica
    /// was fenced out (same "not ours" semantics as `mark_sent`) — no write
    /// happened, the row is untouched. A DB/lease failure on EITHER statement
    /// rolls the WHOLE transaction back, INCLUDING the `sent` transition — the
    /// occurrence stays `pending` and is re-driven next tick (safe: the wire
    /// send already happened, and the agent's `command_id` dedup, WS-0,
    /// absorbs the harmless re-send) — never a partially-applied state where
    /// `mark_sent` committed but `agents_targeted` did not.
    [[nodiscard]] std::expected<bool, CommandOutboxError>
    mark_sent_with_target(const std::string& occurrence_id, const std::string& leader_lock_name,
                          std::int64_t leader_epoch, const std::string& execution_id,
                          int agents_targeted);

    /// Epoch-fenced `pending → failed` — a PERMANENT failure (e.g. the arming
    /// principal's authority was revoked between enqueue and delivery, so the
    /// re-resolved caller is denied). Terminal; not re-driven. Same return
    /// contract as `mark_sent`.
    [[nodiscard]] std::expected<bool, CommandOutboxError>
    mark_failed(const std::string& occurrence_id, const std::string& leader_lock_name,
                std::int64_t leader_epoch, const std::string& reason);

    /// #3678: epoch-fenced, NULL-only stamp of the dispatch counters on a `pending` row (shared
    /// sequence, the stamping process's unrecorded count, and the leader epoch), committed BEFORE
    /// the row's first wire send. First stamp wins: returns `true` iff THIS call wrote it, `false`
    /// if the row was already stamped, already terminal, or this replica was fenced out (all "not
    /// ours" -- the caller must not send). A negative argument is refused as `db_error`.
    [[nodiscard]] std::expected<bool, CommandOutboxError>
    stamp_first_send(const std::string& occurrence_id, const std::string& leader_lock_name,
                     std::int64_t leader_epoch, std::int64_t shared_seq, std::int64_t unrecorded);

    /// Epoch-fenced transient retry: keep the occurrence `pending`, bump
    /// `attempts`, and push `next_attempt_at` out by `delay` (so a transient
    /// delivery failure — a degraded dispatch chokepoint — backs off instead of
    /// hot-looping). Same return contract as `mark_sent`.
    ///
    /// `clear_first_send_stamp` (#3678) also NULLs the three stamp columns in the same fenced
    /// write, but ONLY if the stored stamp epoch equals `leader_epoch`. Pass `true` only when the
    /// attempt that wrote the stamp provably reached no agent (it wrote the stamp in this very
    /// call and `sent == 0`): a stamp that predates the call may guard an earlier attempt that
    /// really sent, and the epoch guard additionally refuses to clear another term's stamp.
    [[nodiscard]] std::expected<bool, CommandOutboxError>
    reschedule(const std::string& occurrence_id, const std::string& leader_lock_name,
               std::int64_t leader_epoch, std::chrono::seconds delay,
               bool clear_first_send_stamp = false);

    /// Every occurrence key committed for approval ticket `approval_id` (#6096; order is not
    /// promised). This is the schedule runner's SPENT-TICKET LEDGER: an
    /// approved scheduled ticket that already has an outbox row for a different occurrence
    /// has been used, whatever its `consumed_at` says (an old-binary leader that fired it
    /// without settling it, or a skip-advance that passed over a failed retire). A clock-free
    /// read by the `outbox_approval_idx` partial index. A degraded read is an error, never an
    /// empty vector (an empty answer reads as "unspent" and would let a spent ticket fire).
    /// Refuses an empty id. RETENTION REQUIREMENT: because the runner now reads `approval_id`
    /// as that ledger, any FUTURE outbox reaper must retain rows at least as long as the
    /// 7-day approval-ticket lifetime (`kApprovalTicketTtlSeconds`), or a reaped row makes a
    /// spent ticket look unspent.
    [[nodiscard]] std::expected<std::vector<std::string>, std::string>
    occurrences_for_approval(const std::string& approval_id) const;

    /// Does an outbox row exist for `occurrence_id` (primary-key lookup, no clock)? The
    /// runner uses it to tell "this occurrence already ran" (retire ok, advance failed) from
    /// "never ran". A degraded read is an error, not `false`.
    [[nodiscard]] std::expected<bool, std::string>
    occurrence_exists(const std::string& occurrence_id) const;

    /// The schema migrations for this store (versions 1 through 4). Exposed for tests and
    /// the migration ladder.
    static const std::vector<pg::PgMigration>& migrations();

private:
    /// Shared implementation of the fenced state transition used by
    /// `mark_sent` / `mark_failed` / `reschedule`.
    [[nodiscard]] std::expected<bool, CommandOutboxError>
    fenced_transition(const char* sql, const std::vector<std::string>& params,
                      const char* op_label);

    void count_degrade(const char* op, const char* reason) const;

    pg::PgPool& pool_;
    bool open_{false};
    yuzu::MetricsRegistry* metrics_{nullptr};
};

} // namespace yuzu::server
