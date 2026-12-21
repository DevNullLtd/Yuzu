#pragma once

/// @file policy_store.hpp
/// Compliance definition + status store (ADR-0056, schema `policy_store`) —
/// six operator-authored tables (`policy_fragments`/`policies`/
/// `policy_inputs`/`policy_triggers`/`policy_groups`/`policy_status`) plus one
/// new, purely operational table (`policy_dispatch_state`) that exists only
/// to make `PolicyEvaluator`'s dispatch decision safe across replicas.
///
/// Substrate contract (ADR-0008): the store holds a `pg::PgPool&` (not a
/// `sqlite3*`), runs its schema migration at construction on a pinned lease,
/// and schema-qualifies every runtime statement (`policy_store.policies`) —
/// pooled connections carry no per-store search_path. Mutate-and-return uses
/// `RETURNING` (the #1033-banning idiom), never `sqlite3_changes()`.
///
/// Posture (ADR-0012 §1, split by table class — see ADR-0056 "Posture"):
/// operator-authored intent (fragments/policies/inputs/triggers/groups) is
/// AUTHORITATIVE/fail-hard; reads that feed `PolicyEvaluator`'s dispatch
/// claim, a compliance percentage, or a remediation target list are
/// degrade-distinguishable (`PolicyReadError::kDegraded`, never a silent
/// empty) per ADR-0036 — collapsing "the DB could not answer" into "there is
/// nothing to do" on any of those paths reads as false fleet compliance or a
/// remediation that silently fixes nobody. `policy_dispatch_state` is
/// internal-only, never read outside `claim_due_policies`.
///
/// `create_fragment`/`create_policy` write once — there is no update path for
/// a fragment or a policy's own detail rows (only `enable_policy`/
/// `disable_policy`, the entire `policy_status` table, and three columns of a
/// fragment, `instruction_pairs` with its `approved_by`/`approved_at`, which
/// `reapprove_fragment` replaces, mutate after creation). `reapprove_fragment`
/// is the only writer of those columns
/// besides `create_fragment`, runs only from an authorised operator route and
/// never from the evaluator, and leaves the fragment's YAML and every other
/// column untouched. This is why the backfill IDENTITY/LIFECYCLE partition in
/// ADR-0056 is unusually clean: five tables are pure write-once IDENTITY, one
/// column pair (`policies.enabled`/`updated_at`) is LIFECYCLE, and
/// `policy_status` is fully LIFECYCLE.

#include "compliance_types.hpp"
#include "pg/pg_pool.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace yuzu::server {

// ── Data types (moved verbatim to compliance_types.hpp, ADR-0031 WS-A4 —
// PolicyTrigger/PolicyInput/PolicyGroupBinding/PolicyFragment/Policy/
// PolicyQuery/FragmentQuery/PolicyAgentStatus/ComplianceSummary/
// FleetCompliance/PolicyReadError; re-exposed here via the include above so
// every existing includer keeps seeing them transitively) ──────────────────

/// Prefix for a genuine DB/lease failure on a mutator, so callers (route
/// handlers) can classify 503 (this prefix) vs 400/404/409 (a validation or
/// not-found message, or `kConflictPrefix` from store_errors.hpp) without
/// string-matching arbitrary text. Mirrors `kSwDeployDbErrorPrefix`.
inline constexpr std::string_view kPolicyDbErrorPrefix = "db_error: ";

/// Governance (2026-08-24): originally defined above but never checked
/// anywhere — every mutator route mapped a degraded-store error the same as a
/// validation error (400), leaking the raw internal string into the
/// response body. Mirrors `is_conflict_error`/`strip_conflict_prefix` in
/// store_errors.hpp.
inline bool is_db_error(std::string_view msg) {
    return msg.rfind(kPolicyDbErrorPrefix, 0) == 0;
}

inline std::string_view strip_db_error_prefix(std::string_view msg) {
    if (!is_db_error(msg))
        return msg;
    return msg.substr(kPolicyDbErrorPrefix.size());
}

// ── PolicyStore ──────────────────────────────────────────────────────────────

/// One policy that uses a fragment, as `PolicyStore::policies_using_fragments` answers it: just
/// the three columns a refusal names, no trigger/input/binding rows.
struct FragmentUse {
    std::string fragment_id;
    std::string policy_id;
    std::string policy_name; ///< may be empty
};

class PolicyStore {
public:
    explicit PolicyStore(pg::PgPool& pool);

    PolicyStore(const PolicyStore&) = delete;
    PolicyStore& operator=(const PolicyStore&) = delete;

    [[nodiscard]] bool is_open() const noexcept { return open_; }

    // ── Fragments ────────────────────────────────────────────────────────
    /// WP06 F4: `instruction_pairs` and `approved_by` are REQUIRED and have no default, so a new
    /// storing path cannot forget to say what its author was authorised for, or who that author
    /// is. `instruction_pairs` is the JSON snapshot described on `PolicyFragment::instruction_pairs`;
    /// it must cover every instruction the YAML names (a fragment that names none takes ""), and a
    /// non-empty snapshot is refused without an approver. The approval time is the store's clock.
    [[nodiscard]] std::expected<std::string, std::string>
    create_fragment(const std::string& yaml_source, const std::string& instruction_pairs,
                    const std::string& approved_by);

    /// What `reapprove_fragment` did.
    enum class ReapproveOutcome : uint8_t {
        Updated,   ///< the snapshot was replaced
        Unchanged, ///< nothing to do: the stored snapshot already equals the new one, or the fragment names no instruction
        Stale,     ///< the stored snapshot is not the one the caller read: someone else re-approved first
        NotFound,  ///< no such fragment when it was read (one deleted after the read is `Stale`)
    };

    /// WP06 F4 (D4, F7): replace a fragment's authorised-pair snapshot. The ONLY way a snapshot
    /// changes after creation, and never from a tick or the evaluator: it is called by the
    /// authorised re-approve route, after the approver was authorised for every instruction the
    /// fragment names and `new_pairs` was built from what they were told. Nothing here backfills.
    ///
    /// `new_pairs` must satisfy exactly the rule `create_fragment` enforces (every named instruction
    /// covered, two non-empty string fields each, never a joined string): a refusal is `unexpected`
    /// and writes nothing. It is a compare-and-set against `expected_pairs`, the value the caller
    /// read before it authorised: a snapshot that changed in between is `Stale` and is NOT
    /// overwritten, so an approver who read an old state cannot clobber a newer approval. Replacing
    /// a snapshot with an equal one is `Unchanged` and writes nothing, so a repeated call is a
    /// no-op. The fragment's YAML and every other column are untouched; on an `Updated`,
    /// `updated_at` and `approved_at` move and `approved_by` becomes the new approver (required);
    /// an `Unchanged` keeps the previous approver.
    [[nodiscard]] std::expected<ReapproveOutcome, std::string>
    reapprove_fragment(const std::string& fragment_id, const std::string& expected_pairs,
                       const std::string& new_pairs, const std::string& approved_by);
    [[nodiscard]] std::expected<std::vector<PolicyFragment>, PolicyReadError>
    query_fragments(const FragmentQuery& q = {}) const;
    [[nodiscard]] std::expected<std::optional<PolicyFragment>, PolicyReadError>
    get_fragment(const std::string& id) const;
    [[nodiscard]] bool delete_fragment(const std::string& id);
    /// Ids of the fragments whose check, fix or post-check names `instruction_id` (an instruction
    /// DEFINITION id), at most `limit` of them. The evaluator resolves those three fields by
    /// definition id, so a fragment pointing at a deleted definition silently stops maturing
    /// verdicts. `exclude_ids` are left out INSIDE the query, so an excluded row never takes one
    /// of the `limit` slots. `kDegraded` = the question could not be answered; it is never an
    /// empty list.
    [[nodiscard]] std::expected<std::vector<std::string>, PolicyReadError>
    fragments_referencing_instruction(
        const std::string& instruction_id, int limit,
        const std::unordered_set<std::string>& exclude_ids = {}) const;
    /// The same question for ANY of `instruction_ids` at once (one read for the whole list); each
    /// fragment is listed once however many of the ids its three fields name. An empty list
    /// answers an empty vector without a read. `fragments_referencing_instruction` above is the
    /// one-element call of this method.
    [[nodiscard]] std::expected<std::vector<std::string>, PolicyReadError>
    fragments_referencing_instructions(
        const std::vector<std::string>& instruction_ids, int limit,
        const std::unordered_set<std::string>& exclude_ids = {}) const;
    /// The policies that use any of `fragment_ids`, at most `per_fragment_limit` for each fragment
    /// (ordered by name, then id as a stable tiebreak; `query_policies` orders by name only), in
    /// ONE read of the policy rows only (no trigger/input/binding detail is loaded, so a bad
    /// detail row cannot fail it). A
    /// fragment no policy uses is simply absent. An empty list answers an empty vector without a
    /// read. `kDegraded` = the question could not be answered; it is never an empty list.
    [[nodiscard]] std::expected<std::vector<FragmentUse>, PolicyReadError>
    policies_using_fragments(const std::vector<std::string>& fragment_ids,
                             int per_fragment_limit) const;

    /// Extract the operator-facing fragment name from a YAML source string
    /// without parsing the entire fragment. Used by route handlers that
    /// need to attribute denial audits before calling create_fragment().
    /// Returns the displayName, falling back to name, falling back to id,
    /// finally falling back to "" if none are present. Defined as a static
    /// helper because route layers should not own YAML parsing themselves.
    static std::string peek_fragment_name(const std::string& yaml_source);

    /// The `id:` a fragment's YAML gives (the id `create_fragment` stores it under), or "" when it
    /// gives none and the store generates one. Lets a product pack match a Policy to a fragment
    /// in the same pack before either is stored.
    static std::string peek_fragment_id(const std::string& yaml_source);

    /// One instruction id a fragment's YAML names, with the section that names it. Two strings,
    /// so a named struct and not a pair: a swapped (role, id) must not compile quietly.
    struct PeekedInstruction {
        std::string role; ///< "check", "fix" or "postCheck"
        std::string id;
    };

    /// The instructions a fragment's YAML names, in the order check, fix, postCheck, empty ones
    /// skipped, without parsing or validating the whole fragment. Used by the authoring routes
    /// to ask the evaluator whether a pair may be dispatched, and to authorise the author for
    /// each pair, before the fragment is accepted. `role` names the section for an operator-facing
    /// refusal; callers that only need the ids (the dispatch seam ignores the role) read `.id`.
    /// Defined here, beside `peek_fragment_name`, for the same reason: route layers should not
    /// own YAML parsing.
    static std::vector<PeekedInstruction> peek_fragment_instructions(const std::string& yaml_source);

    /// The fragment a policy's YAML names (the `fragment:` value `create_policy` reads), or ""
    /// when it names none. Lets the authoring routes look the fragment up before the policy is
    /// accepted.
    static std::string peek_policy_fragment(const std::string& yaml_source);

    // ── Policies ─────────────────────────────────────────────────────────
    [[nodiscard]] std::expected<std::string, std::string>
    create_policy(const std::string& yaml_source);
    [[nodiscard]] std::expected<std::vector<Policy>, PolicyReadError>
    query_policies(const PolicyQuery& q = {}) const;
    [[nodiscard]] std::expected<std::optional<Policy>, PolicyReadError>
    get_policy(const std::string& id) const;
    [[nodiscard]] std::expected<void, std::string> enable_policy(const std::string& id);
    [[nodiscard]] std::expected<void, std::string> disable_policy(const std::string& id);
    [[nodiscard]] bool delete_policy(const std::string& id);

    // ── Compliance tracking ──────────────────────────────────────────────
    /// `expected_gen` (HA WS-3 3.4): when set, this write is FENCED on the
    /// caller's remediation claim generation — a plain UPDATE guarded by
    /// `remediation_claim_gen = expected_gen`, so a stale claim-holder whose
    /// row a sibling has already reclaimed (bumping the gen) writes NOTHING
    /// instead of stomping the reclaimer's live status. A zero-row fenced
    /// write is a benign no-op (logged + counted via yuzu_server_policy_
    /// remediation_fence_skip_total), NOT an error. When unset (the ordinary
    /// detection path, which may be the FIRST-ever write for a pair) it is the
    /// unconditional UPSERT. `expected_gen` MUST NEVER be 0 — 0 is the DEFAULT
    /// no-claim / pre-v3 sentinel `nextval` never mints, so a fenced write with
    /// 0 would match every unclaimed row; the evaluator passes a real gen or
    /// `nullopt`, gating on `claim_gen != 0`, never 0. Both paths author
    /// last_check_at/last_fix_at from Postgres NOW() so the stranded-fixing
    /// sweep never compares a replica clock against a DB clock (review B2).
    ///
    /// Returns TRUE iff a row was written. For the unfenced path that is
    /// always true (the UPSERT always writes). For the fenced path FALSE is
    /// the benign zero-row no-op — the caller's claim generation no longer
    /// owns the row — and the remediation-path caller counts it
    /// (yuzu_server_policy_remediation_fence_skip_total). `unexpected` is
    /// reserved for a genuine store failure, never a fence miss.
    [[nodiscard]] std::expected<bool, std::string>
    update_agent_status(const std::string& policy_id, const std::string& agent_id,
                        const std::string& status, const std::string& check_result = "",
                        std::optional<int64_t> expected_gen = std::nullopt);

    /// What `mark_blocked` did. `changed` is the number of rows whose status or
    /// `check_result` actually changed (zero when the same refusal is recorded again, even
    /// though its `last_check_at` is refreshed).
    /// `fenced_out` is the number of requested targets a FENCED call did not match because
    /// their claim generation no longer owns the row (a sibling reclaimed it); it is always
    /// zero for the unfenced check-phase write. The two are separate on purpose: "nothing
    /// changed" and "lost the fence" must not look the same.
    struct MarkBlockedResult {
        int64_t changed{0};
        int64_t fenced_out{0};
        /// UNCLAIMED-ONLY mode: the requested targets whose existing row the guard left alone
        /// (status `fixing`, a live remediation claim, or the retry cap reached). Always zero
        /// in the other two modes.
        int64_t left_alone{0};
        /// UNCLAIMED-ONLY mode: those targets' distinct ids, so a caller that tracks lost writes
        /// per agent keeps theirs (their row was not written). If the store cannot read which
        /// ids they were, it names the whole chunk (a superset), so no note is cleared on a
        /// guess. Empty in the other two modes.
        std::vector<std::string> left_alone_ids;
    };

    /// Records that policy evaluation REFUSED to dispatch `phase`'s pair for `agent_ids`:
    /// sets their status to `blocked` with a `check_result` of
    /// `{"phase","result":"blocked","reason","plugin","action"}`. This is the only writer of
    /// `blocked` (`update_agent_status` rejects it), so a fix or check outcome can never be
    /// recorded as one by accident.
    ///
    /// Change and refresh: `changed` counts the rows that really changed (absent, not yet
    /// `blocked`, or a different `check_result`), so it is zero in a steady state and is what
    /// the caller audits. Every target row is also written with a fresh `last_check_at`, so a
    /// refusal that still applies never ages out of the 24 hour fleet figure, while a row that
    /// nothing marks again (policy disabled, agent out of scope, agent gone) decays to
    /// `unknown` like any other status. A fenced call refreshes only the rows that still match
    /// its fence. `fix_attempt_count` and `last_fix_at` are never touched.
    ///
    /// `plugin` and `action` are stored as two fields, never joined (the identifier charset
    /// includes '.'), and only when `dispatch_pair_well_formed`: an over-length or off-charset
    /// part is NEVER stored. In that case the row is written with reason
    /// `dispatch_identifier_invalid` and null plugin and action, whatever `reason` the caller
    /// passed, so no caller can store text authoring would refuse.
    ///
    /// FENCED when `expected_gen` is set (a fix or verify refusal while the claim is held): a
    /// plain UPDATE guarded on `remediation_claim_gen`, never an INSERT, exactly like
    /// `update_agent_status`, so a sibling's reclaim is never overwritten. Unfenced (a check
    /// refusal) it is the UPSERT, since the first refusal for an agent may be its first row.
    ///
    /// UNCLAIMED-ONLY when `unclaimed_stale_seconds` is set (a refusal recorded WITHOUT a claim,
    /// such as a four-eyes refusal of a fix): no row is added for a device that has none at call
    /// time, and an existing row is overwritten only when its status is `non_compliant` or
    /// `blocked` (so a
    /// compliant, unknown, error or unchecked device keeps its status: nothing was sent), its
    /// remediation claim is free or older than `unclaimed_stale_seconds`, and its
    /// `fix_attempt_count` is below the retry cap. The guard is in the statement's own `ON CONFLICT
    /// ... WHERE`, so a claim taken by another remediation between any earlier read and this write
    /// is never overwritten. A row it leaves alone is counted in `left_alone`. It cannot be
    /// combined with `expected_gen`.
    ///
    /// Ids are written in chunks of at most 500 and the counts summed. A later chunk failing
    /// returns an error; earlier chunks stay written, and a retry is idempotent. Invalidates
    /// the fleet compliance cache when a row changed (a refresh alone does not).
    ///
    /// PARTIAL PROGRESS (WP06 F4): when `progress` is given it is filled even when a later chunk
    /// fails, so the caller can tell how many of the distinct targets were NOT written (the
    /// unwritten-agents gauge counts them). `progress->written` is the number of distinct
    /// targets whose row this call wrote or matched before it stopped; on success it is the
    /// number of distinct targets less `fenced_out`. The return value is unchanged.
    struct MarkBlockedProgress {
        int64_t distinct{0}; ///< distinct targets after de-duplication
        int64_t written{0};  ///< distinct targets written before the call returned
        /// On a failed call: the distinct targets it did not reach (the failed chunk and every
        /// chunk after it). Empty on success, and when the call failed before it counted.
        std::vector<std::string> unwritten_ids;
        /// UNCLAIMED-ONLY mode, on success or failure: the targets of the chunks it did write
        /// that the guard left alone (see `MarkBlockedResult::left_alone_ids`).
        std::vector<std::string> left_alone_ids;
    };
    [[nodiscard]] std::expected<MarkBlockedResult, std::string>
    mark_blocked(const std::string& policy_id, const std::vector<std::string>& agent_ids,
                 std::string_view phase, std::string_view plugin, std::string_view action,
                 std::string_view reason, std::optional<int64_t> expected_gen = std::nullopt,
                 MarkBlockedProgress* progress = nullptr,
                 std::optional<int64_t> unclaimed_stale_seconds = std::nullopt);

    /// What `set_agents_error_status` did, in distinct agent ids.
    struct ErrorVerdictResult {
        std::size_t requested{0};  ///< distinct, non-empty ids
        std::size_t written{0};    ///< rows written
        std::size_t fenced_out{0}; ///< fenced mode: ids whose claim generation no longer owns the row
        std::size_t superseded{0}; ///< unfenced mode: ids whose row holds a verdict newer than the call (UP-5)
        std::size_t failed{0};     ///< ids in chunks that were never written (a store failure)
        std::size_t retries{0};    ///< connection-class retry attempts (a fresh lease after a failure)
        std::size_t lease_timeouts{0}; ///< chunks failed because no pool connection came in time (UP-3)
        std::vector<std::string> failed_ids; ///< the `failed` ids themselves
    };

    /// Sets the status of every id to `error` with `check_result`, in chunked batches. FENCED when
    /// `expected_gen` is set (a fix or verify error while the claim is held): a guarded UPDATE,
    /// never an INSERT, so a sibling's reclaim is never overwritten and a vanished row is not
    /// created; an id the fence no longer matches is `fenced_out`, not a failure. Unfenced (a check
    /// error) it is the UPSERT, as `update_agent_status(..., "error", ...)` is, except that a row
    /// whose verdict is newer than the start of the call is left alone and counted `superseded`
    /// (a sibling replica wrote it while this call retried). The retry count and
    /// `last_fix_at` of an existing row are kept either way. `unexpected` is returned only when
    /// nothing could be attempted (store closed, bad argument); a chunk that fails is counted in
    /// `failed`, and the next chunk is still attempted while the call's wall-clock budget lasts.
    [[nodiscard]] std::expected<ErrorVerdictResult, std::string>
    set_agents_error_status(const std::string& policy_id, const std::vector<std::string>& agent_ids,
                            const std::string& check_result,
                            std::optional<int64_t> expected_gen = std::nullopt,
                            const std::function<bool()>& should_stop = {});

    /// Test seams (null in production). The fault hook is called with a chunk index and the
    /// attempt number and, when it returns true, that attempt is a failed connection-class write
    /// (it applies to `set_agents_error_status` and to `mark_blocked`, which fails the chunk).
    void set_chunk_fault_hook_for_test(std::function<bool(std::size_t, std::size_t)> hook) {
        chunk_fault_hook_for_test_ = std::move(hook);
    }
    /// Called by `reapprove_fragment` after its read and checks, immediately before the
    /// compare-and-set UPDATE, so a test can change the row in between (qa-3).
    void set_reapprove_before_write_hook_for_test(std::function<void()> hook) {
        reapprove_before_write_hook_for_test_ = std::move(hook);
    }
    /// Replaces the whole-call wall-clock budget of `set_agents_error_status`.
    void set_error_verdict_budget_for_test(std::chrono::milliseconds b) { budget_for_test_ = b; }

    [[nodiscard]] std::expected<std::optional<PolicyAgentStatus>, PolicyReadError>
    get_agent_status(const std::string& policy_id, const std::string& agent_id) const;
    [[nodiscard]] std::expected<std::vector<PolicyAgentStatus>, PolicyReadError>
    get_policy_agent_statuses(const std::string& policy_id) const;
    [[nodiscard]] std::expected<ComplianceSummary, PolicyReadError>
    get_compliance_summary(const std::string& policy_id) const;
    [[nodiscard]] std::expected<FleetCompliance, PolicyReadError> get_fleet_compliance() const;
    /// Per-policy compliance for EVERY policy with at least one status row, in
    /// one `GROUP BY policy_id, status` read (replaces an N+1 of
    /// `get_compliance_summary`; the per-policy counts are the same raw
    /// `status` tally, so the two agree). Rows come back ordered by
    /// `policy_id`. Cached for the same 60 s as `get_fleet_compliance` and
    /// dropped by the same invalidation hook; a degraded read is
    /// `kDegraded` and never populates the cache.
    ///
    /// NOT CONFINED: fleet-wide counts with no management-group scope. Callers
    /// must gate (fleet read, `scope == nullopt`).
    ///
    /// Counts raw `status` rows (so each row equals `get_compliance_summary(id)`),
    /// NOT the `effective_status` staleness rule `get_fleet_compliance` applies —
    /// do not sum these rows into a fleet figure. Policies with no status row are
    /// absent; the caller joins against the policy list.
    [[nodiscard]] std::expected<std::vector<ComplianceSummary>, PolicyReadError>
    compliance_by_policy_checked() const;

    /// Test seam: the by-policy cache reads this clock instead of
    /// `steady_clock::now()` so TTL expiry is testable without sleeping.
    using CacheClock = std::function<std::chrono::steady_clock::time_point()>;
    void set_cache_clock_for_test(CacheClock clock) { cache_clock_ = std::move(clock); }

    // ── Cache invalidation ───────────────────────────────────────────────
    /// Reset all agent statuses to 'unknown' for a specific policy, forcing
    /// re-check. Returns the number of agent statuses invalidated.
    [[nodiscard]] std::expected<int64_t, std::string>
    invalidate_policy(const std::string& policy_id);

    /// Reset all agent statuses to 'unknown' across ALL policies. Returns the
    /// total number of agent statuses invalidated.
    [[nodiscard]] std::expected<int64_t, std::string> invalidate_all_policies();

    // ── Multi-replica dispatch claim (ADR-0056 "headline decision") ────────
    /// Single-sweeper CLAIM: under `pg_try_advisory_xact_lock('policy_store:
    /// dispatch')`, sweeps stranded `fixing` rows (`last_fix_at` older than
    /// `fixing_stale_seconds`) back to `unknown`, then claims every enabled
    /// policy whose interval has elapsed (durable in `policy_dispatch_state`,
    /// replacing the evaluator's old in-memory `last_eval_`) and returns the
    /// claimed policies fully loaded. Lock not acquired -> `{}` (empty, Ok —
    /// another replica is claiming this tick, the normal skip). A genuine DB
    /// error -> `unexpected` — the caller (`PolicyEvaluator::dispatch_due`)
    /// MUST skip the tick on this, never treat it as "nothing due".
    [[nodiscard]] std::expected<std::vector<Policy>, std::string>
    claim_due_policies(int64_t now, int64_t default_interval_seconds,
                       int64_t fixing_stale_seconds);

    /// Unconditionally stamps `policy_dispatch_state.last_dispatched_at` for
    /// a manual, operator-triggered dispatch (`PolicyEvaluator::evaluate_now`)
    /// — no advisory lock, no WHERE-guard, no interval check (evaluate_now
    /// deliberately bypasses the interval). Without this, a manual dispatch
    /// leaves no durable record, so the very next automatic tick's
    /// claim_due_policies sees an unclaimed policy (no row = the fresh-INSERT
    /// branch, which always succeeds regardless of the WHERE guard) and
    /// re-dispatches immediately — a duplicate check within seconds of the
    /// manual one, found in testing (the interval-throttle regression
    /// ADR-0056's removal of the in-memory last_eval_ would otherwise cause).
    [[nodiscard]] std::expected<void, std::string> record_dispatch(const std::string& policy_id,
                                                                    int64_t now);

    // ── Durable per-(policy,agent) remediation claim (HA WS-3 3.4) ──────────
    /// The ids a claim actually won, plus the per-CALL generation token minted
    /// for them (one value shared by every id in that claim). `generation` is
    /// meaningless when `ids` is empty.
    struct RemediationClaim {
        std::vector<std::string> ids;
        int64_t generation{0};
    };

    /// UPSERT CAS: claims the subset of `agent_ids` whose `policy_status` row
    /// is either absent (fresh-INSERT branch — `resolve_targets()`'s scope
    /// list can name an agent never checked before), unclaimed
    /// (`remediation_claim_at == 0`), or claimed stale (older than
    /// `NOW() - stale_seconds`, authored from POSTGRES NOW() — mirrors
    /// `claim_due_policies`'s own fixing_stale_seconds window; callers MUST
    /// pass the SAME value so the two never fight over the same row), AND
    /// whose `fix_attempt_count` has not already hit the cap. Returns exactly
    /// the ids actually claimed — NEVER the full `agent_ids` echoed back
    /// unconditionally, or two concurrent callers (same process or a sibling
    /// replica) would both believe they own the same agent. An UPDATE-only
    /// claim would silently never remediate an agent with no existing row —
    /// this is why the claim is an UPSERT, not a plain UPDATE. Deliberately
    /// does NOT check `open_`/acquire failure any differently from every other
    /// mutator here — `try_acquire_for` returning no lease or the UPSERT
    /// itself erroring both surface as `unexpected`, never collapsed into
    /// "claimed nothing" (PolicyEvaluator::remediate must not read a degraded
    /// claim read as "already in flight").
    ///
    /// The returned `generation` MUST be threaded back into
    /// `release_remediation_claim` and every remediation-owned
    /// `update_agent_status` (mark 'fixing', the verify verdict, the
    /// fix/verify 'error' writes) so a stale holder cannot release or overwrite
    /// a row a sibling has already reclaimed (review B3 / ABA). Staleness is
    /// authored AND adjudicated entirely from Postgres NOW() (review B2) — a
    /// replica clock can no longer steal a live claim, which is why this takes
    /// NO `now`.
    ///
    /// RESIDUAL (ADR-2002 effectively-once, review Q5 + UP-2): the generation
    /// fences every DB write, but a DISPATCH — the fix send AND the later
    /// post-fix VERIFY send (both gRPC, in `collect_ready`) — is not a fenced
    /// write. A holder paused longer than `stale_seconds` between winning here
    /// and sending can still emit that one fix (or verify) to a target a
    /// sibling has since reclaimed (its later fenced DB writes correctly
    /// no-op). Closing it would require routing operator remediation through
    /// the leader outbox, which the fenced-leader concern forbids for an
    /// operator-synchronous path.
    [[nodiscard]] std::expected<RemediationClaim, std::string>
    claim_remediation(const std::string& policy_id, const std::vector<std::string>& agent_ids,
                      int64_t stale_seconds);

    /// Releases a durable claim WITHOUT touching `fix_attempt_count` or
    /// `status` — the caller (PolicyEvaluator::remediate) uses this for a
    /// claimed-but-not-DELIVERED target (offline / quarantined / plugin
    /// absent / a systemic containment-gate failure), which must never burn
    /// a capped retry attempt (ADR-2002 §6 finding 6a(ii)). Also called by
    /// `collect_ready()` when a dispatched FixWait entry matures — the
    /// dispatching replica is the only holder of that in-memory entry, so
    /// this release is itself replica-local with nothing to coordinate,
    /// exactly like `update_agent_status`'s own per-replica FixWait writes.
    /// FENCED on `generation` (review B3): only zeroes `remediation_claim_at`
    /// for rows still carrying the caller's claim generation, so a stale
    /// holder resuming after a sibling reclaim (which bumped the gen) releases
    /// NOTHING instead of erasing the sibling's live claim. A no-op (row
    /// already released, never existed, or reclaimed by another gen) is benign,
    /// not an error.
    ///
    /// LOAD-BEARING (review UP-5): this clears ONLY `remediation_claim_at`,
    /// NEVER `remediation_claim_gen`. `collect_ready` releases the FixWait claim
    /// here and only THEN dispatches the post-fix verify, whose verdict write is
    /// fenced on the SAME generation — so zeroing the gen on release would
    /// silently no-op every post-fix verify verdict fleet-wide. Do not "tidy" it.
    [[nodiscard]] std::expected<void, std::string>
    release_remediation_claim(const std::string& policy_id,
                              const std::vector<std::string>& agent_ids, int64_t generation);

private:
    pg::PgPool& pool_;
    bool open_{false};
    std::function<void()> reapprove_before_write_hook_for_test_;
    std::function<bool(std::size_t, std::size_t)> chunk_fault_hook_for_test_;
    std::optional<std::chrono::milliseconds> budget_for_test_;

    // Fleet compliance cache (recomputed at most every 60s). A plain mutex
    // (not the SQLite-era shared_mutex) since the pool itself provides real
    // concurrency — this only protects the two cache fields.
    mutable std::mutex cache_mtx_;
    mutable FleetCompliance cached_fleet_compliance_;
    mutable std::chrono::steady_clock::time_point fleet_compliance_last_computed_{};
    static constexpr auto kFleetComplianceCacheTtl = std::chrono::seconds(60);
    // Same TTL and the same invalidation hook, guarded by cache_mtx_.
    mutable std::vector<ComplianceSummary> cached_by_policy_;
    mutable std::chrono::steady_clock::time_point by_policy_last_computed_{};
    CacheClock cache_clock_; // test seam: set before first use, single-threaded; NOT under cache_mtx_

    // ADR-0012 §4 rule 2: invalidate synchronously on the store's OWN writes,
    // after the write lands. Called by every mutator of policy_status
    // (update_agent_status, invalidate_policy, invalidate_all_policies) on
    // success. Cheap: this only resets the TTL clock, not the DB.
    void invalidate_fleet_compliance_cache() const;

    static std::string generate_id();

    // Compute fleet compliance fresh from the DB. Returns kDegraded on a
    // read failure — the cache is never populated from a degraded read.
    std::expected<FleetCompliance, PolicyReadError> compute_fleet_compliance() const;
};

} // namespace yuzu::server
