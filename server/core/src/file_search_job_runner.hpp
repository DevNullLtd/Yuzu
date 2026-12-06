#pragma once

/// @file file_search_job_runner.hpp
/// The lifecycle driver of fleet file-search jobs. `create` is the ONE way a job
/// comes into being; `tick` collects stored answers, moves each job on and
/// dispatches the next slices. The server owns the thread that calls `tick`
/// (leader only) and joins it before the stores. The rules are in
/// file_search_job_rules.hpp and the state is in FileSearchJobStore.
///
/// A tick gives each active job ONE TURN, oldest first: its authority, the collection of its
/// answers, its verdict, its window and its admission, in that order. An error in one job's turn
/// (a throw) is caught, reported through `Deps::on_job_error` and ends that job's turn only, and
/// the pass goes on to the next job. The job's window is applied outside that guarded work, so a
/// job that throws on every tick is still ended by its window and gives its slots back. A tick
/// stops, to try again at the next, at the first claim the store could not answer, and after
/// `kMaxStoreFailuresPerTick` other store calls that did not.
///
/// Authority, asked again on every tick. Both answers are three-state:
///   - stored rows are read only while the job's creator holds global
///     Forensics:Read, and the job runs only while its creator is an
///     administrator.
///   - a definite "no" to either ends the job. An answer that could not be
///     determined holds it (nothing is read, recorded or dispatched), and only
///     the job window still applies.
///   - a slice is dispatched as the creator, through the same confined dispatch
///     chokepoint as any operator dispatch. A refusal there sends nothing and the
///     claim is reverted. It never ends the job, because the chokepoint fails
///     closed and cannot tell a refusal from a store it could not read.
///
/// The trial window (file_search_job_rules.hpp, kCanaryWindowMs) opens at the first trial
/// dispatch the chokepoint did not refuse, sent or not, and not at creation, so a job that was
/// held or refused has no window running (owner ruling 2026-12-06, #9235). It is set once. If the
/// write that opens it is lost, every later trial dispatch tries again, and `settle` opens it
/// itself once no trial device is left to dispatch: late, never early, never moved.
///
/// `create` may run on any thread; `tick` has one caller at a time. No store
/// lease is held across a dispatch or a response read.
///
/// Clock: one wall clock, `Deps::now_ms`, stamps every durable time (a device's `updated_at_ms`
/// and `dispatched_at_ms`, a job's window and deadlines) and is what the answer wait is measured
/// against. They have to survive a process restart and a change of leader, which a monotonic
/// reading does not, and a skewed clock moves a device toward `unknown`, never toward `done`.
/// Deadlines are authored here from that clock and not in SQL from the database's.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "authz_model.hpp"           // authz::VisibleSet
#include "dispatch_caller.hpp"       // DispatchCaller
#include "dispatch_confined_arms.hpp" // ConfinedDispatchOutcome
#include "file_search_job_rules.hpp"
#include "file_search_job_store.hpp"
#include "forensics_visibility.hpp"  // ForensicsVisibility, ForensicsPluginSet

namespace yuzu::server {

class ResponseStore;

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
        /// The creator's CURRENT administrator role. true = an administrator; false = definitely
        /// not (no such account, or another role); unexpected = the auth store could not answer.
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
    };

    explicit FileSearchJobRunner(Deps deps);

    /// The job id, or a refusal token: `empty_targets`,
    /// `forensics_read_required`, `confirmation_required`, or `unavailable` (the
    /// only retryable one). A refusal stores nothing and dispatches nothing.
    /// `confirm` is the caller's explicit choice and is never inferred. `create` does not check
    /// that the creator is an administrator: `tick` ends the job of a creator who is not one.
    [[nodiscard]] std::expected<std::string, std::string>
    create(const JobSpec& spec, std::vector<std::string> targets, bool confirm,
           const std::string& creator);

    /// One scheduler cycle over every active job.
    void tick();

private:
    /// What one tick carries from job to job; defined in the .cpp.
    struct Pass;

    /// True when the pass starts nothing more: a store failure ended it, or shutdown began.
    [[nodiscard]] bool spent(const Pass& pass) const;
    /// One store call that did not answer. The `kMaxStoreFailuresPerTick`-th ends the pass.
    void store_failed(Pass& pass) const;
    /// Runs `body`. A throw ends only this job's work, and goes to `Deps::on_job_error`.
    void guarded(const std::string& job_id, const std::function<void()>& body);
    /// One job's turn. False when the turn was cut (the pass is spent) and the pass must stop.
    [[nodiscard]] bool turn(FileSearchJobStore::JobRow& job, Pass& pass);
    /// Reads and records the answers of the job's in-flight devices. False when it was cut.
    [[nodiscard]] bool collect(const FileSearchJobStore::JobRow& job,
                               const authz::VisibleSet& visible, Pass& pass);
    /// The trial verdict, then completion. True when the job is to end; nullopt when a read
    /// failed (counted), and the job is held. `trial` holds the job's trial rows, read only while
    /// it is on trial; completion is one existence probe, made only once it runs.
    [[nodiscard]] std::optional<bool>
    settle(FileSearchJobStore::JobRow& job,
           const std::vector<FileSearchJobStore::DeviceRow>& trial, Pass& pass);
    /// Claims and dispatches the job's next slices within the in-flight budget: a job still on
    /// trial takes its ready rows from the trial rows it was handed, a running job reads at most
    /// the free slots of its pending rows. False when it was cut.
    [[nodiscard]] bool admit(FileSearchJobStore::JobRow& job,
                             const std::vector<FileSearchJobStore::DeviceRow>& trial, Pass& pass);

    Deps d_;
};

} // namespace yuzu::server
