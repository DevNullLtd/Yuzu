#include "file_search_job_runner.hpp"

#include "capability_decls/plugin_action_catalogue_file_search.hpp"
#include "response_store.hpp"
#include "secure_random.hpp"

#include <algorithm>
#include <chrono>
#include <string_view>
#include <utility>

namespace yuzu::server {

namespace fsj = file_search_job;

namespace {

// The pair every slice dispatches, taken from the catalogue row that classifies
// it and puts its stored rows in the Forensics tier.
constexpr const CommandCapability& kSliceCapability =
    capdecls::detail::kPluginActionCatalogueFileSearch[0];
static_assert(kSliceCapability.action == "search", "a slice runs the search action");

fsj::DeviceView view_of(const FileSearchJobStore::DeviceRow& d) {
    return {.state = fsj::device_state_from_token(d.state).value_or(fsj::DeviceState::unknown),
            .cursor = d.cursor,
            .stalls = d.stalls,
            .restarts = d.restarts,
            .reason = d.reason,
            .busy = d.busy};
}

} // namespace

std::optional<ChunkRead>
read_slice_chunks(const ResponseStore& store, const ForensicsPluginSet* plugins,
                  const std::string& execution_id, const std::string& agent_id,
                  const authz::VisibleSet& visible, std::size_t max_chunks,
                  std::size_t max_bytes) {
    const ResponseTierFilter tier = plugins ? ResponseTierFilter::exclude(*plugins, visible)
                                            : ResponseTierFilter::refuse_unwired();
    ResponseQuery query;
    query.agent_id = agent_id;
    query.limit = fsj::kAnswerPageRows;
    ChunkRead read;
    std::size_t bytes = 0;
    for (bool first = true;; first = false) {
        std::optional<std::vector<StoredResponse>> page =
            store.query_by_execution(execution_id, tier, query);
        if (!page)
            return std::nullopt;
        // The live poll's rule, taken from the newest rows before paging back, so
        // a terminal row that lands during the read cannot complete this one.
        if (first)
            read.terminal = std::ranges::any_of(
                *page, [](const StoredResponse& r) { return r.status >= 1; });
        for (StoredResponse& row : *page) {
            if (read.chunks.size() >= max_chunks || row.output.size() > max_bytes - bytes) {
                read.saturated = true;
                return read;
            }
            bytes += row.output.size();
            read.chunks.push_back({row.id, row.status, std::move(row.output)});
        }
        if (page->size() < static_cast<std::size_t>(fsj::kAnswerPageRows))
            return read;
        query.continue_after.emplace(page->back().timestamp, page->back().id);
    }
}

FileSearchJobRunner::FileSearchJobRunner(Deps deps) : d_(std::move(deps)) {
    if (!d_.now_ms) {
        d_.now_ms = [] {
            return static_cast<std::int64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                    .count());
        };
    }
    if (!d_.should_stop)
        d_.should_stop = [] { return false; };
    if (!d_.fence)
        d_.fence = [] { return FileSearchJobStore::Fence{}; };
}

std::expected<std::string, std::string>
FileSearchJobRunner::create(const JobSpec& spec, std::vector<std::string> targets, bool confirm,
                            const std::string& creator) {
    const auto refuse = [](std::string_view token) { return std::unexpected(std::string(token)); };
    const std::vector<std::string> ids = fsj::normalize_targets(std::move(targets));
    const fsj::CreateDecision decision = fsj::decide_create(ids.size(), confirm);
    if (decision == fsj::CreateDecision::empty_targets)
        return refuse(fsj::to_token(decision));
    // Entitlement before confirmation: a creator who may not have the job is told
    // so, not asked to confirm it.
    if (!d_.forensics_for)
        return refuse("unavailable");
    const ForensicsVisibility visible = d_.forensics_for(creator);
    if (!visible)
        return refuse("unavailable");
    if (visible->has_value()) // a present set is Denied; only nullopt is a global grant
        return refuse("forensics_read_required");
    if (decision == fsj::CreateDecision::confirmation_required)
        return refuse(fsj::to_token(decision));

    const auto job_id = random_hex(8);
    if (!d_.store || !job_id)
        return refuse("unavailable");
    FileSearchJobStore::JobRow job;
    job.job_id = *job_id;
    job.created_by = creator;
    job.root = spec.root;
    job.pattern = spec.pattern;
    job.kinds = spec.kinds;
    job.confirmed = confirm;
    job.status = fsj::to_token(fsj::initial_job_status(ids.size()));
    job.created_at_ms = d_.now_ms();
    job.deadline_at_ms = job.created_at_ms + fsj::kJobWindowMs;
    switch (d_.store->create_job(job, ids, fsj::canary_cohort(ids))) {
    case FileSearchJobStore::CreateJobResult::created:
        return job.job_id;
    case FileSearchJobStore::CreateJobResult::confirmation_required:
        return refuse(fsj::to_token(fsj::CreateDecision::confirmation_required));
    case FileSearchJobStore::CreateJobResult::error:
        break;
    }
    return refuse("unavailable");
}

void FileSearchJobRunner::tick() {
    if (!d_.store || !d_.store->is_open() || !d_.caller_for || !d_.dispatch || !d_.forensics_for ||
        !d_.admin_for || !d_.read_chunks || d_.should_stop())
        return;
    // A store that could not answer is not an idle store: hold this tick (no collect,
    // settle, deadline-fail or dispatch). The store has counted and logged the degrade.
    auto active = d_.store->list_active();
    if (!active)
        return;
    std::vector<FileSearchJobStore::JobRow> jobs = std::move(*active);
    if (jobs.empty())
        return;
    const std::int64_t now = d_.now_ms();

    std::vector<Admissible> admissible;
    bool authority_unavailable = false;
    for (FileSearchJobStore::JobRow& job : jobs) {
        if (d_.should_stop())
            return;
        // Engaged only for a job that is not held and whose devices could be read.
        std::optional<std::vector<FileSearchJobStore::DeviceRow>> devices;
        if (!authority_unavailable) {
            const ForensicsVisibility visible = d_.forensics_for(job.created_by);
            if (!visible) {
                // This job and every later one is held: an authority that could
                // not answer is not asked again this tick.
                authority_unavailable = true;
            } else if (visible->has_value()) {
                d_.store->finish_job(job.job_id, job.status, "failed", "forensics_read_denied",
                                     now);
                continue;
            } else if (const auto admin = d_.admin_for(job.created_by); !admin) {
                authority_unavailable = true;
            } else if (!*admin) {
                d_.store->finish_job(job.job_id, job.status, "failed", "creator_not_administrator",
                                     now);
                continue;
            } else {
                collect(job, *visible, now);
                if (d_.should_stop())
                    return; // a part-collected job gets no verdict
                devices = d_.store->list_devices(job.job_id, "", job.total);
            }
        }
        if (devices && settle(job, *devices, now))
            continue;
        // The window ends a held job too. What this tick collected is stored.
        if (now >= job.deadline_at_ms) {
            d_.store->finish_job(job.job_id, job.status, "failed", "job_window", now);
            continue;
        }
        if (devices)
            admissible.push_back({std::move(job), std::move(*devices)});
    }
    // After every job's collection, so all the capacity freed this tick is usable.
    admit(admissible);
}

void FileSearchJobRunner::collect(const FileSearchJobStore::JobRow& job,
                                  const authz::VisibleSet& visible, std::int64_t now) {
    const auto in_flight = d_.store->list_devices(
        job.job_id, fsj::to_token(fsj::DeviceState::in_flight), job.total);
    if (!in_flight)
        return;
    for (const FileSearchJobStore::DeviceRow& device : *in_flight) {
        if (d_.should_stop())
            return;
        const std::optional<ChunkRead> read =
            d_.read_chunks(device.execution_id, device.agent_id, visible);
        if (!read)
            continue; // unreadable: no stall, asked again next tick
        std::vector<fsj::StoredChunk> chunks;
        chunks.reserve(read->chunks.size());
        for (const SliceChunk& c : read->chunks)
            chunks.push_back({.id = c.id, .status = c.status, .output = c.output});
        const fsj::SliceAnswer answer = fsj::read_slice_answer(
            fsj::assemble_answer(chunks, read->terminal, read->saturated),
            now - device.dispatched_at_ms);
        const std::optional<fsj::DeviceStep> step =
            fsj::next_device_step(view_of(device), answer);
        if (!step)
            continue; // still pending
        // Every match row goes to the store, which de-duplicates and caps them. A
        // record that is not applied changes nothing and is judged again.
        (void)d_.store->record_answer(job.job_id, device.agent_id, device.execution_id,
                                      {.next_state = std::string(fsj::to_token(step->next_state)),
                                       .cursor = step->cursor,
                                       .stalls = step->stalls,
                                       .restarts = step->restarts,
                                       .coverage = step->coverage,
                                       .reason = step->reason,
                                       .busy = step->busy},
                                      answer.matches, now);
    }
}

bool FileSearchJobRunner::settle(FileSearchJobStore::JobRow& job,
                                 const std::vector<FileSearchJobStore::DeviceRow>& devices,
                                 std::int64_t now) {
    std::vector<fsj::DeviceView> views;
    std::vector<fsj::DeviceView> trial;
    views.reserve(devices.size());
    for (const FileSearchJobStore::DeviceRow& d : devices) {
        views.push_back(view_of(d));
        if (d.canary)
            trial.push_back(views.back());
    }
    if (job.status == fsj::to_token(fsj::JobStatus::canary)) {
        // The window opens in `admit`, at the first trial dispatch. When every trial slice has been
        // sent or settled and no window is recorded, nothing later will open it: the write after a
        // dispatch failed, or the process stopped between the two. It opens now, late and never
        // early, and is never moved (`start_trial` sets it once).
        if (!job.canary_deadline_ms && !trial.empty() &&
            std::ranges::none_of(devices, [](const FileSearchJobStore::DeviceRow& d) {
                return d.canary && d.state == fsj::to_token(fsj::DeviceState::pending);
            })) {
            const std::int64_t deadline = now + fsj::kCanaryWindowMs;
            if (d_.store->start_trial(job.job_id, deadline))
                job.canary_deadline_ms = deadline;
        }
        const fsj::CanaryVerdict verdict = fsj::canary_verdict(
            trial, job.canary_deadline_ms && now >= *job.canary_deadline_ms);
        if (verdict.action == fsj::CanaryAction::fail) {
            d_.store->finish_job(job.job_id, job.status, "failed", verdict.reason, now);
            return true;
        }
        if (verdict.action == fsj::CanaryAction::running && d_.store->advance_job(job.job_id, now))
            job.status = fsj::to_token(fsj::JobStatus::running);
    }
    if (job.status != fsj::to_token(fsj::JobStatus::running) || !fsj::job_done(views))
        return false;
    d_.store->finish_job(job.job_id, job.status, "complete", "", now);
    return true;
}

void FileSearchJobRunner::admit(std::vector<Admissible>& jobs) {
    if (jobs.empty())
        return;
    const std::optional<int> counted = d_.store->count_in_flight();
    if (!counted)
        return; // the budget is unknown: admit nothing
    auto in_flight = static_cast<std::size_t>(*counted);
    for (auto& [job, devices] : jobs) {
        const bool trial_only = job.status == fsj::to_token(fsj::JobStatus::canary);
        std::vector<const FileSearchJobStore::DeviceRow*> ready;
        for (const FileSearchJobStore::DeviceRow& d : devices) {
            if (d.state == fsj::to_token(fsj::DeviceState::pending) && (d.canary || !trial_only))
                ready.push_back(&d);
        }
        // Least recently touched first. Reverting an unsent claim touches the
        // device, so unreachable devices move to the back and cannot starve the
        // rest of their job.
        std::ranges::stable_sort(ready, {}, [](const FileSearchJobStore::DeviceRow* d) {
            return d->updated_at_ms;
        });
        // ponytail: a job tries at most the free slots per tick, so unreachable
        // devices cost a claim and a dispatch each time their turn comes round;
        // filter on presence if that load ever shows.
        ready.resize(fsj::slices_to_admit(in_flight, ready.size(), fsj::kMaxInFlightSlices));
        for (const FileSearchJobStore::DeviceRow* device : ready) {
            if (d_.should_stop())
                return;
            // Claim first: nothing is sent that is not durably in flight.
            const std::int64_t claim_time = d_.now_ms();
            const auto claim = d_.store->claim_for_dispatch(
                job.job_id, device->agent_id, device->slices,
                fsj::slice_execution_id(job.job_id, device->agent_id, device->slices + 1),
                claim_time, d_.fence());
            if (!claim)
                continue; // fenced out, already taken or a store error
            const std::unordered_map<std::string, std::string> parameters{
                {"root", job.root},
                {"pattern", job.pattern},
                {"kinds", job.kinds},
                {"cursor", claim->cursor}};
            // One slice, one named device, as the creator.
            ConfinedDispatchOutcome outcome;
            try {
                outcome = d_.dispatch(std::string(kSliceCapability.plugin),
                                      std::string(kSliceCapability.action), {claim->agent_id},
                                      parameters, claim->execution_id,
                                      d_.caller_for(job.created_by));
            } catch (...) {
                // Free the claim before the error leaves, so the device is tried again next tick
                // and does not wait out its answer timeout. If the slice was in fact sent, its
                // late answer is dropped: the read and the record are keyed on the execution id,
                // and the next claim mints a new one.
                d_.store->revert_claim(job.job_id, claim->agent_id, claim->execution_id,
                                       d_.now_ms());
                throw;
            }
            // The trial window opens at the first dispatch the chokepoint did not refuse, sent or
            // not: a held or refused job has no window running. A write that did not land leaves it
            // unset, and the next dispatch that is not refused tries again (`settle` covers the
            // case where none will come). A lost write is not a counted store failure.
            if (!outcome.denied && job.status == fsj::to_token(fsj::JobStatus::canary) &&
                !job.canary_deadline_ms) {
                const std::int64_t deadline = claim_time + fsj::kCanaryWindowMs;
                if (d_.store->start_trial(job.job_id, deadline))
                    job.canary_deadline_ms = deadline;
            }
            if (!outcome.denied && outcome.sent > 0 &&
                std::ranges::find(outcome.not_sent, claim->agent_id) == outcome.not_sent.end()) {
                ++in_flight;
                continue;
            }
            d_.store->revert_claim(job.job_id, claim->agent_id, claim->execution_id, d_.now_ms());
            // A refusal sends nothing and never ends the job: the chokepoint fails
            // closed, so a store it could not read looks like a refusal. The job waits
            // for its next tick.
            if (outcome.denied)
                break;
        }
    }
}

} // namespace yuzu::server
