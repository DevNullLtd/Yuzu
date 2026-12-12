#pragma once

/// @file file_search_job_runner.hpp
/// The lifecycle driver of fleet file-search jobs. `create` is the ONE way a job
/// comes into being; `tick` collects stored answers, moves each job on and
/// dispatches the next slices. The server owns the thread that calls `tick`
/// (leader only) and joins it before the stores. The rules are in
/// file_search_job_rules.hpp and the state is in FileSearchJobStore. The surface that calls
/// `precheck`, `create`, `cancel` and `view` is the REST routes of file_search_job_routes.hpp
/// (`/api/v1/file-search/jobs`); the runner, not a route, owns every authority decision.
///
/// A tick gives each active job ONE TURN, oldest first: its authority, the collection of its
/// answers, its verdict, its window and its admission, in that order. An error in one job's turn
/// (a throw) is caught, reported through `Deps::on_job_error` and ends that job's turn only, and
/// the pass goes on to the next job. The job's window is applied outside that guarded work, and
/// also to a turn the budget or the failure bound cuts, so a job that throws on every tick, or
/// whose answers cannot be read or recorded, is still ended by its window and gives its slots
/// back. A tick stops, to try again at the next, at the first claim the store could not answer,
/// and after `kMaxStoreFailuresPerTick` other store calls that did not.
///
/// The tick is also bounded by time, COOPERATIVELY. `kTickBudgetMs` of monotonic time
/// (`Deps::mono_ms`), counted from after the first page of active jobs is read, is looked at
/// before each turn, before each stored-answer read, after a job's collection and before each
/// claim, and the tick yields when it is spent. It never interrupts work in progress, so a tick
/// ends within one page read (made before the budget starts), the budget, and the one stretch in
/// progress when it ran out. The stretches are: a turn's authority reads and its in-flight list;
/// one stored-answer read, up to ceil(kMaxAnswerChunks / kAnswerPageRows) = 21 page reads of the
/// response store, with the record that follows it; one job's verdict and admission calls, at most
/// six store calls (for a job on trial that passes: its trial rows, the window write, the
/// advance, the completion probe, the in-flight count and the ready read); and one claim with its
/// dispatch, its trial-window write and its revert and, for a slice the chokepoint refused, the
/// read that confirms the refusal (of the RBAC and auth stores, the auth store or the plugin
/// config store, by the reason) and, on a definite no, the job store write that ends the job with
/// the audit store write of its end row. Each store call is a pool wait (up to 2 s for a read, 3 s
/// for a write, 4 s for an audit row) and then statements the pool's `statement_timeout` bounds
/// (30 s by default, pg/pg_pool.hpp). A database that is slow and still answers can therefore hold
/// the schedule thread well past the budget: only failures, not slowness, trip the failure bound.
///
/// The active jobs are read a page at a time (`FileSearchJobStore::kActivePageRows`), oldest
/// first, from a resume point the runner keeps in memory. The point moves past a job when that
/// job's turn ends whole. A turn the budget or the failure bound cuts leaves it where it is, so
/// that job is first in the next tick with the whole budget; unless it was already first in this
/// one, when the point moves past it, so one job that cannot finish inside a budget never holds
/// the others. A short page walked to its end, or an empty one, sends the next tick back to the
/// oldest job, and so does a process that starts afresh. A page that cannot be read keeps the
/// point. Because admission is part of each turn, a tick that yields discards no admission.
///
/// An authority answer is reused only inside one tick. A job is ended by a revocation at its next
/// turn, which with more active jobs than one tick covers is a later tick; between its turns a job
/// reads nothing and dispatches nothing, and slices already sent keep running on their devices.
///
/// Authority, asked again on every tick (once per creator, however many of its jobs are active,
/// except the approval cover, which is asked of each job that holds one, and the read that
/// confirms a refused slice, which is asked for each refused job). Every answer is three-state:
///   - stored rows are read only while the job's creator holds global
///     Forensics:Read, and the job runs only while its creator is an
///     administrator or, for a job created under an approval, while that approval still covers it
///     (`Deps::approval_covers`, asked at every turn for the subject recomputed from the stored
///     row; it ends 24 hours after the ticket's first use, or with the approval's own lifetime,
///     whichever comes first). Such a creator need not be an administrator.
///   - a definite "no" to any of them ends the job (`approval_cover_ended` for the cover). An
///     answer that could not be determined holds it (nothing is read, recorded or dispatched),
///     and only the job window still applies.
///   - a slice is dispatched as the creator, through the same confined dispatch
///     chokepoint as any operator dispatch, and for a job under an approval as covered by that
///     ticket (`ApprovalProvenance::Ticket`, the fourth stamping site of dispatch_caller.hpp). A
///     refusal there sends nothing and the claim is reverted. The chokepoint fails closed, so its
///     refusal alone ends nothing: the runner then asks the three-state read behind the reason
///     (`file_search_job::refusal_ask`). A definite "no" ends the job `failed`:
///     `file_retrieval_read_denied` (the creator may not send the search),
///     `creator_account_not_found` (no such account, or a deactivated one) or `kill_switched`
///     (the search is off for every OS). Anything else (a reason that asks nothing, a read that
///     could not answer or is not wired, or one that answers permitted) holds the job.
///
/// The trial window (file_search_job_rules.hpp, kCanaryWindowMs) opens at the first trial
/// dispatch the chokepoint did not refuse, sent or not, and not at creation, so a job that was
/// held or refused has no window running (owner ruling 2026-12-06, #9235). It is set once. If the
/// write that opens it is lost, every later trial dispatch tries again, and `settle` opens it
/// itself once no trial device is left to dispatch: late, never early, never moved.
///
/// `create` may run on any thread; `tick` has one caller at a time. No store
/// lease is held across a dispatch or a response read.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "authz_model.hpp"           // authz::VisibleSet
#include "dispatch_caller.hpp"       // DispatchCaller
#include "dispatch_confined_arms.hpp" // ConfinedDispatchOutcome
#include "file_search_job_rules.hpp"
#include "file_search_job_store.hpp"
#include "forensics_visibility.hpp"  // ForensicsVisibility, ForensicsPluginSet

namespace yuzu::server {

class ApprovalManager; // approval_manager.hpp
class ResponseStore;
struct AuditEvent; // audit_store.hpp
enum class ForensicsSurface : std::uint8_t; // forensics_read_audit.hpp

/// One stored response row of a slice: the only three columns that are copied.
struct SliceChunk {
    std::int64_t id{0};
    int status{0};
    std::string output;
};

/// A slice's stored answer.
struct ChunkRead {
    std::vector<SliceChunk> chunks;
    /// Some row of the NEWEST page had status >= 1 when the read began.
    bool terminal{false};
    /// A read bound was reached: the chunks are not the whole answer.
    bool saturated{false};
};

class PluginConfigStore; // plugin_config_store.hpp

/// The production `Deps::kill_switch_allows`: `PluginConfigStore::kill_switch_decision_checked` as
/// a Boolean, false = off for every OS by a row that was read. A switch that could not be read is
/// unexpected, never false, and so is a null store (the chokepoint then has no kill switch and
/// never refuses a slice as kill-switched).
[[nodiscard]] std::expected<bool, std::string>
file_search_job_kill_switch_allows(const PluginConfigStore* store, std::string_view plugin,
                                   std::string_view action);

/// The production `Deps::approval_covers`: the already-spent ticket `approval_id` of kind
/// `ApprovalOrigin::kFileSearchJob` and definition `file_search_job::kApprovalDefinitionId` still
/// covers `creator` for `subject` (the approval store's own predicate: same principal, same
/// subject, 24 hours from first use, never past the approval's lifetime, an unbound ticket, a
/// reviewer who is not the submitter, on the database clock). A null manager or a store that could
/// not answer is unexpected, never false.
[[nodiscard]] std::expected<bool, std::string>
file_search_job_approval_covers(const ApprovalManager* approvals, const std::string& approval_id,
                                const std::string& creator, const std::string& subject);

/// What a results read asks: where it resumes and how many entries at most (the surface has
/// bounded `limit` to 1..`file_search_job::kResultsMaxRows`).
struct ResultsRequest {
    std::optional<FileSearchJobStore::ResultsCursor> after;
    int limit{file_search_job::kResultsDefaultRows};
    /// The page's byte budget: REST keeps this default, the MCP tool asks for less.
    std::size_t page_bytes{file_search_job::kResultsPageBytes};
};

/// How many leading entries of a results page one response body holds within `page_bytes`, the first
/// always kept (it may exceed a budget smaller than `file_search_job::kResultsPageBytes`) and no
/// entry cut. An entry weighs what it adds to the body: its row text as the route dumps it (compact, invalid UTF-8
/// replaced) and its comma, and for the first entry of a device on the page that device's agent id,
/// state, reason and coverage the same way plus `kResultsDeviceFixedBytes`. The budget is the page
/// less `kResultsEnvelopeBytes` and the job id's own text. Pure.
[[nodiscard]] std::size_t results_fit(std::span<const FileSearchJobStore::ResultsEntry> entries,
                                      std::string_view job_id,
                                      std::size_t page_bytes = file_search_job::kResultsPageBytes);

/// The production read of one slice's stored answer, newest page first, through
/// the Forensics tier: `visible` is what the visibility resolver answered for the
/// job's creator. An unwired plugin set reads no row. nullopt = a page could not
/// be read. The bounds are parameters for tests.
[[nodiscard]] std::optional<ChunkRead>
read_slice_chunks(const ResponseStore& store, const ForensicsPluginSet* plugins,
                  const std::string& execution_id, const std::string& agent_id,
                  const authz::VisibleSet& visible,
                  std::size_t max_chunks = file_search_job::kMaxAnswerChunks,
                  std::size_t max_bytes = file_search_job::kMaxAnswerBytes);

class FileSearchJobRunner {
public:
    /// The file_search request parameters of a job, passed to each agent as stored.
    struct JobSpec {
        std::string root;
        std::string pattern;
        std::string kinds;
    };

    /// One job's end, as one path of the runner decided it.
    struct JobEnd {
        std::string job_id;
        std::string created_by;
        std::string status; ///< complete | failed | cancelled
        std::string reason; ///< empty for `complete`
        /// The guarded transition took effect. False: another writer ended the job first, or the
        /// store did not answer; the next tick asks again.
        bool applied{false};
    };

    /// Who asked and from where, as the surface that called `create` or `cancel` knows it. The
    /// audit rows of that request copy it; a background row carries none of it.
    struct Origin {
        std::string principal_role;
        std::string source_ip;
        std::string user_agent;
        std::string session_id;
        std::string principal_class;
    };

    /// What `cancel` answers: the job's status and reason after the call, and whether this call
    /// changed it.
    struct CancelResult {
        std::string status;
        std::string reason;
        bool changed{false};
    };

    /// What one tick reports about itself, once, when it ends.
    struct TickReport {
        /// Active jobs after the pass. nullopt = the store could not count them.
        std::optional<int> active_jobs;
        /// Monotonic milliseconds from the start of the pass (the start of the tick budget) to its
        /// end. nullopt for a tick that had no job to work on.
        std::optional<std::int64_t> duration_ms;
    };

    struct Deps {
        FileSearchJobStore* store{nullptr};
        /// The creator's CURRENT dispatch identity, passed to `dispatch` unchanged.
        std::function<DispatchCaller(const std::string& username)> caller_for;
        std::function<ConfinedDispatchOutcome(
            const std::string& plugin, const std::string& action,
            const std::vector<std::string>& agent_ids,
            const std::unordered_map<std::string, std::string>& parameters,
            const std::string& execution_id, const DispatchCaller& caller)>
            dispatch;
        std::function<ForensicsVisibility(const std::string& username)> forensics_for;
        /// The creator's CURRENT administrator role, asked by `create` and by every tick. true = an
        /// administrator; false = definitely not (no such account, or another role); unexpected =
        /// the auth store could not answer (`create` answers `unavailable`, a tick holds the job).
        std::function<std::expected<bool, std::string>(const std::string& username)> admin_for;
        /// nullopt = the response store could not be read.
        std::function<std::optional<ChunkRead>(const std::string& execution_id,
                                               const std::string& agent_id,
                                               const authz::VisibleSet& visible)>
            read_chunks;
        /// Epoch milliseconds. Unset = the system clock.
        std::function<std::int64_t()> now_ms;
        /// True stops the tick before its next read or dispatch. Unset = never.
        std::function<bool()> should_stop;
        /// The leader epoch each claim is fenced on, read at claim time. Unset
        /// fences every claim out.
        std::function<FileSearchJobStore::Fence()> fence;
        /// One job's turn threw: its job id and the exception text. The turn ends there and the
        /// pass goes on. Unset = ignored.
        std::function<void(const std::string& job_id, const std::string& what)> on_job_error;
        /// Monotonic milliseconds, for the one in-process duration, the tick budget. Unset = the
        /// steady clock. Every durable time stays on `now_ms`.
        std::function<std::int64_t()> mono_ms;
        /// Active jobs read per page; 0 = `FileSearchJobStore::kActivePageRows`. A page size for
        /// tests, as `read_slice_chunks` takes its bounds.
        int active_page_rows{0};
        /// Called once for every end the runner decides, after the store answered, with whether it
        /// was applied. Unset = ignored.
        std::function<void(const JobEnd&)> on_job_end;
        /// Called when a tick ends. A tick with no active job reports 0 active jobs and no duration
        /// and reads neither clock. A tick whose page of active jobs could not be read reports
        /// nothing: it decided nothing. A tick that worked reports the count of active jobs it then
        /// read and how long the pass took. Unset = ignored.
        std::function<void(const TickReport&)> on_tick;
        /// The audit sink: true = the row persisted. Unset = no evidence can be kept, so `create`
        /// and `cancel` answer `unavailable` as their first statement and a tick does nothing. The
        /// rows are the runner's, so every surface that reaches it inherits them:
        /// `file_search_job.create` and `file_search_job.cancel` (requested, denied, failure),
        /// `file_search_job.end` (principal system), and the tick's `response.forensics.read` with
        /// surface `job`. A `requested` row is written before its effect and fails closed (no row,
        /// no effect); every other row is best effort or set-and-proceed, and a sink that cannot
        /// persist one counts it.
        std::function<bool(const AuditEvent&)> audit;
        /// Does the approval ticket `approval_id` still cover `creator` running the job whose
        /// `approval_subject` is `subject`? true = covered; false = not (an answer the approval
        /// store gave); unexpected = the approval store could not answer. Asked by `create` for the
        /// ticket the request names, and by every turn of a job that holds one. Unset = unanswerable.
        /// The production binding is `file_search_job_approval_covers`.
        std::function<std::expected<bool, std::string>(
            const std::string& approval_id, const std::string& creator, const std::string& subject)>
            approval_covers;
        /// May the stored creator send the slice's own pair (`file_search.search`, which the
        /// dispatch chokepoint gates on `FileRetrieval:Read`) with this job's `root`, `pattern` and
        /// `kinds`? The shape of `ScheduleRunner::ArmingCheckFn`, bound to the same
        /// `schedule_arming` the schedule runner and the command outbox ask. true = yes; false =
        /// the chokepoint would refuse it; unexpected = could not be determined. Asked by `create`
        /// and `precheck` so a creator whose every slice would be refused is told so before an
        /// approval is minted or spent. The chokepoint decides each send: the tick asks this only
        /// to confirm a slice the chokepoint refused for permission, with the parameters that were
        /// dispatched. Unset = unanswerable.
        std::function<std::expected<bool, std::string>(
            const std::string& principal, const std::string& plugin, const std::string& action,
            const std::unordered_map<std::string, std::string>& parameters)>
            arming_check;
        /// Does the account of the stored creator still exist? Asked only to confirm a slice the
        /// chokepoint refused as an anonymous operator. false = no such account, or a deactivated
        /// one; unexpected = the auth store could not answer. Unset = unanswerable.
        std::function<std::expected<bool, std::string>(const std::string& username)> creator_exists;
        /// Is `plugin.action` on for some OS? Asked only to confirm a slice the chokepoint refused
        /// as kill-switched. false = off for every OS; unexpected = the switch could not be read.
        /// Unset = unanswerable. The production binding is `file_search_job_kill_switch_allows`.
        std::function<std::expected<bool, std::string>(std::string_view plugin,
                                                       std::string_view action)>
            kill_switch_allows;
        /// A refused slice whose refusal the read behind it did not confirm: the job id, the denial
        /// token and why. The job is held. Unset = ignored.
        std::function<void(const std::string& job_id, std::string_view denial_token,
                           const std::string& what)>
            on_refusal_unconfirmed;
    };

    explicit FileSearchJobRunner(Deps deps);

    /// The job id, or a refusal token: `invalid_root`, `invalid_pattern`, `invalid_kinds`,
    /// `invalid_targets` (an id that cannot be written to an audit row), `empty_targets`,
    /// `forensics_read_required`, `file_retrieval_read_required`, `confirmation_required`,
    /// `creator_not_administrator`, `approval_refused`, `unavailable` or `audit_unavailable`. The
    /// last two are the retryable ones, faults of the server and not of the request: `unavailable`
    /// is Forensics, dispatch-permission, administrator or approval authority that could not be
    /// determined, an audit sink that is not wired, a store that is not open or no random id;
    /// `audit_unavailable` is a `requested` row that did not persist. A refusal stores nothing and
    /// dispatches nothing. The shape of the request is judged first and asks no authority. The
    /// checks run in this order: shape, targets, entitlement (Forensics), dispatch permission
    /// (`Deps::arming_check`: `FileRetrieval:Read`, else `file_retrieval_read_required`),
    /// confirmation, administrator, store; each refusal asks nothing after it.
    /// `confirm` is the caller's explicit choice and is never inferred. `create` asks the same
    /// `admin_for` as `tick`: a creator who is not an administrator is refused, and `tick` ends the
    /// job of a creator who stops being one.
    ///
    /// Audit. Every refusal that `create` decides for a reason that is the caller's (the shape,
    /// the targets, no Forensics grant, no dispatch permission, no confirmation, not an
    /// administrator) writes ONE
    /// `file_search_job.create` row with result `denied`, `reason=<token>` and no job id, best
    /// effort: a row that does not persist changes nothing and the caller gets the same token.
    /// `unavailable` and `audit_unavailable` are faults of the server and write no row. A request
    /// that passes every check writes its `requested` row BEFORE the job is stored and is refused
    /// `audit_unavailable`, with nothing stored, when that row did not persist; a store failure
    /// after it writes a `failure` row, best effort. Each row names the request by the number of
    /// target ids it carried, never the ids, and every caller-supplied text is cut to 256 bytes
    /// and neutralised, so a row is small whatever the request held.
    ///
    /// Approval. A non-empty `approval_id` replaces the administrator check: the ticket must be
    /// well formed (`is_valid_approval_id`, else `approval_refused`), `Deps::approval_covers` must
    /// say that this creator already SPENT it for exactly this job's subject (a ticket that is
    /// unspent, another principal's, or for another subject is `approval_refused`; an approval
    /// store that cannot answer is `unavailable`), and no other job may hold it
    /// (`approval_refused`, by the store's unique index). `create` neither mints nor spends a
    /// ticket: the surface spends it in the same request, before it calls here, so `create` proves
    /// the spend from the approval store and never trusts its caller. The job stores the id and the
    /// digest of its target ids, and its tick asks the same question at every turn.
    [[nodiscard]] std::expected<std::string, std::string>
    create(const JobSpec& spec, std::vector<std::string> targets, bool confirm,
           const std::string& creator, const std::string& approval_id = {},
           const Origin& origin = {});

    /// Everything `create` decides before it asks for an administrator or an approval, in the same
    /// order and with the same tokens: the shape of the request, the targets, the Forensics
    /// entitlement, the dispatch permission, the confirmation and the digest. The answer is the approval subject of the
    /// request (`file_search_job::approval_subject`), or the refusal token `create` would answer. It
    /// asks no administrator or approval authority, stores nothing and writes no audit row. A
    /// surface that mints or spends a ticket asks it first, so the subject it names is the one
    /// `create` spells and a request `create` would refuse for a reason of its own uses no ticket.
    [[nodiscard]] std::expected<std::string, std::string>
    precheck(const JobSpec& spec, std::vector<std::string> targets, bool confirm,
             const std::string& creator) const;

    /// Ends a job `cancelled`, or answers the status it already has. `actor` may cancel a job it
    /// created, and an administrator (the stored role, `Deps::admin_for`) any job. A token on
    /// refusal: `not_found` (no such job, or a job of another creator and an actor who is not an
    /// administrator: the same answer for both), `audit_unavailable` (the `requested` row did not
    /// persist, nothing changed) or `unavailable` (a store, the administrator check or the audit
    /// sink could not answer or is not wired). A job that has ended answers its stored status with
    /// `changed` false and writes no row. An actor who is not an administrator and does not own the
    /// job gets one `denied` row and `not_found`, for an unknown id too, since the actor cannot
    /// tell the two apart; an administrator's request for an unknown id writes no row, because
    /// nothing was refused and nothing changed. An active job gets a `file_search_job.cancel` row
    /// with result `requested` BEFORE it changes, and the end itself goes through `finish` (the
    /// one guarded transition), so its devices that are still `pending` or `in_flight` become
    /// `unknown` with reason `job_cancelled` and a `file_search_job.end` row follows.
    ///
    /// What cancel promises: it stops new CLAIMS. Once it has answered, no device of the job is
    /// claimed again, because the claim statement of `claim_for_dispatch` requires an active job in
    /// the same statement. A slice whose claim committed before the cancel may still be sent:
    /// `admit` claims and sends one device at a time, so that is at most one slice per ticking
    /// replica, and its device runs that one bounded read-only search. The answer of that slice,
    /// and of every slice sent earlier, is never recorded: `finish_job` sweeps the device out of
    /// `in_flight`, `record_answer` requires `in_flight`, and an ended job is not listed active.
    /// There is no lock across a claim and its send, so nothing here says that nothing is sent
    /// after `cancel` returns. Cancel is never fenced on the leader epoch: it is synchronous to
    /// its caller and writes only through the guarded transition.
    [[nodiscard]] std::expected<CancelResult, std::string>
    cancel(const std::string& job_id, const std::string& actor, const Origin& origin = {});

    /// A job's state and its device counts, as `actor` may read them. `find_for` (the lookup
    /// `cancel` runs) decides who may read, and nothing else of its row is used; the answer is then
    /// the one statement of `FileSearchJobStore::get_job_view`, returned as the store gave it, so
    /// the status and the counts are one snapshot. A token on refusal: `not_found` (no such job, a
    /// job of another creator and an actor who is not an administrator, or a job gone between the
    /// lookup and the read: the same answer for all three) or `unavailable` (the store, the
    /// administrator check or the view read could not answer, or is not wired). A read writes no
    /// audit row.
    ///
    /// The reading rule: `status` is the job's state and the counts are progress, so a client
    /// decides on `status`. A job reads `running` with no device `pending` or `in_flight` from the
    /// moment its last device settles until a tick turn ends it `complete`. That turn comes at the
    /// leader's next scheduler cycle, and a turn that is held (an authority or a store read could not
    /// answer) or cut by the tick budget leaves the job so for longer.
    [[nodiscard]] std::expected<FileSearchJobStore::JobView, std::string>
    view(const std::string& job_id, const std::string& actor) const;

    /// One page of a job's stored match rows, read as `reader`, the caller's Forensics visibility
    /// for THIS request (`ForensicsVisibilityFn`: the server's one resolver), and as `actor`, who
    /// may read a job it created, and an administrator any job. This is the ONE reader of
    /// `job_match`; the REST route and the MCP tool decide no authority and carry the resolver's
    /// tri-state here. The checks run in this order, and each refusal asks nothing after it: the
    /// audit sink (not wired:
    /// `unavailable`); the reader (Unknown: a `failure` row and `unavailable`; a present set, which
    /// is Denied: a `denied` row `reason=forensics_read_required` and `forensics_read_required`,
    /// before any store is read, so an unentitled caller learns nothing about a job id);
    /// `find_for` (`unavailable`: a `failure` row; `hidden`, a caller who is not an administrator
    /// and does not own the id, whether it is another creator's or does not exist: a `denied` row
    /// `reason=not_administrator` and `not_found`; `absent`, an administrator's unknown id:
    /// `not_found` and no row); the page read (a store that cannot answer: a `failure` row and
    /// `unavailable`, never an empty page). The page is then cut with `results_fit` so the whole
    /// response body stays within `ResultsRequest::page_bytes`; a cut page has `more` set. A page
    /// always holds its first entry, which fits a REST page and may exceed a smaller budget. One
    /// `response.forensics.read` row (target type `FileSearchJob`, target id the job id, detail
    /// `forensics_rows=<match rows served> plugins=file_search surface=<surface> devices=<n>`) is
    /// written for EVERY served page, a page with no row included, and a row that does not persist
    /// is `audit_unavailable` and the page is dropped. Refusal rows use the verb
    /// `file_search_job.results`; the served read keeps the one read-audit verb. Every
    /// caller-supplied text a row carries is cut to 256 bytes and neutralised.
    [[nodiscard]] std::expected<FileSearchJobStore::ResultsPage, std::string>
    results(const std::string& job_id, const std::string& actor, const ForensicsVisibility& reader,
            const ResultsRequest& request, ForensicsSurface surface, const Origin& origin);

    /// One scheduler cycle: a page of the active jobs from the resume point, one turn each,
    /// within the budget.
    void tick();

private:
    /// What the shared pre-authority checks of a create settle: the sorted distinct target ids,
    /// their digest and the approval subject.
    struct Judged {
        std::vector<std::string> ids;
        std::string digest;
        std::string subject;
    };
    /// The checks `create` and `precheck` share. The token is a refusal; `unavailable` is the only
    /// one that is a fault of the server and not of the request.
    [[nodiscard]] std::expected<Judged, std::string>
    judge(const JobSpec& spec, std::vector<std::string> targets, bool confirm,
          const std::string& creator) const;

    /// The answer of `find_for`. `job` is set only for `found`.
    struct Lookup {
        enum class Kind {
            found,       ///< the actor's own job, or any job to an administrator
            hidden,      ///< no such job to an actor who is not an administrator: unknown or foreign
            absent,      ///< no such job, to an administrator
            unavailable, ///< the store or the administrator check could not answer, or is not wired
        };
        Kind kind;
        FileSearchJobStore::JobRow job;
    };
    /// The creator-or-administrator lookup `cancel` and `view` share: `actor` is shown a job it
    /// created, and an administrator (the stored role, `Deps::admin_for`) any job.
    [[nodiscard]] Lookup find_for(const std::string& job_id, const std::string& actor) const;

    /// What one tick carries from job to job; defined in the .cpp.
    struct Pass;

    /// True when the pass starts nothing more: a store failure ended it, or shutdown began.
    [[nodiscard]] bool spent(const Pass& pass) const;
    /// One store call that did not answer. The `kMaxStoreFailuresPerTick`-th ends the pass.
    void store_failed(Pass& pass) const;
    /// Runs `body`. A throw ends only this job's work, and goes to `Deps::on_job_error`.
    void guarded(const std::string& job_id, const std::function<void()>& body);
    /// One job's turn. False when the turn was cut (the pass is spent) and the job's window did
    /// not end it, and the pass must stop.
    [[nodiscard]] bool turn(FileSearchJobStore::JobRow& job, Pass& pass);
    /// Reads and records the answers of the job's in-flight devices. False when the in-flight
    /// list could not be read (counted) or the pass ran out part-way; `spent` tells which.
    /// `rows_read` is added the stored response rows the reads returned.
    [[nodiscard]] bool collect(const FileSearchJobStore::JobRow& job,
                               const authz::VisibleSet& visible, Pass& pass,
                               std::size_t& rows_read);
    /// The tick's `response.forensics.read` row for the stored rows one job turn read.
    void audit_forensics_read(const FileSearchJobStore::JobRow& job, std::size_t rows,
                              std::int64_t now);
    /// The trial verdict, then completion. True when the job is to end; nullopt when a read
    /// failed (counted), and the job is held. `trial` holds the job's trial rows, read only while
    /// it is on trial; completion is one existence probe, made only once it runs.
    [[nodiscard]] std::optional<bool>
    settle(FileSearchJobStore::JobRow& job,
           const std::vector<FileSearchJobStore::DeviceRow>& trial, Pass& pass);
    /// The one way the runner ends a job: the guarded transition from the status the job was read
    /// at, then `Deps::on_job_end` with whether it applied. True when it applied.
    bool finish(const FileSearchJobStore::JobRow& job, std::string_view to, std::string_view reason,
                std::int64_t now);
    /// Claims and dispatches the job's next slices within the in-flight budget: a job still on
    /// trial takes its ready rows from the trial rows it was handed, a running job reads at most
    /// the free slots of its pending rows. False when it was cut.
    [[nodiscard]] bool admit(FileSearchJobStore::JobRow& job,
                             const std::vector<FileSearchJobStore::DeviceRow>& trial, Pass& pass);
    /// A slice of `job` that the chokepoint refused for `reason`: asks the read behind the reason
    /// and ends the job on a definite "no". Otherwise the job is held.
    void rule_on_refusal(const FileSearchJobStore::JobRow& job, detail::DispatchDenialReason reason,
                         const std::unordered_map<std::string, std::string>& parameters,
                         const Pass& pass);

    Deps d_;
    /// The last job whose turn ended whole; the next page starts after it. Tick-only state.
    std::optional<FileSearchJobStore::ActiveCursor> resume_after_;
};

} // namespace yuzu::server
