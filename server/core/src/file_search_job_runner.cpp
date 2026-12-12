#include "file_search_job_runner.hpp"

#include "approval_continuation.hpp"
#include "approval_manager.hpp"
#include "audit_store.hpp"
#include "capability_decls/plugin_action_catalogue_file_search.hpp"
#include "forensics_read_audit.hpp"
#include "plugin_config_store.hpp"
#include "reserved_definition_id.hpp"
#include "response_store.hpp"
#include "secure_random.hpp"
#include "sha256_hex.hpp"

#include <yuzu/log_token.hpp>
#include <yuzu/server/auth.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <exception>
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
// `judge` answers `file_retrieval_read_required` for a creator the dispatch chokepoint would refuse:
// the token names the permission the catalogue row declares, so it cannot drift from the row.
static_assert(kSliceCapability.securable == "FileRetrieval" &&
                  kSliceCapability.operation == authz::Operation::Read,
              "the slice's dispatch permission is FileRetrieval:Read, the one the refusal token names");
// A job's approval covers it for as long as one first use covers a continuation, and the job window is
// what the approval subject names: the two windows are one number.
static_assert(fsj::kJobWindowMs == approval_continuation::kCoverSeconds * 1000,
              "the approval cover window and the job window must be the same");
// The job's approval definition id sits in the reserved namespace, so no instruction definition can be
// authored under it.
static_assert(fsj::kApprovalDefinitionId.starts_with(kFileSearchJobDefinitionPrefix),
              "the file search job approval definition id must sit under its reserved prefix");

constexpr std::string_view kCreateVerb = "file_search_job.create";
constexpr std::string_view kCancelVerb = "file_search_job.cancel";
constexpr std::string_view kEndVerb = "file_search_job.end";
constexpr std::string_view kResultsVerb = "file_search_job.results";
/// The most bytes of any one caller-supplied text a row carries, before it is neutralised.
constexpr std::size_t kAuditValueCap = 256;

std::string bounded_token(std::string_view value) {
    return ::yuzu::log_token(value.substr(0, kAuditValueCap));
}

AuditEvent job_event(std::int64_t now_ms, const std::string& principal,
                     const FileSearchJobRunner::Origin& origin, std::string_view action,
                     std::string_view result, std::string_view job_id, std::string detail) {
    AuditEvent ev;
    ev.timestamp = now_ms / 1000;
    ev.principal = principal;
    ev.principal_role = origin.principal_role;
    ev.action = std::string(action);
    ev.target_type = "FileSearchJob";
    ev.target_id = std::string(job_id);
    ev.detail = std::move(detail);
    ev.source_ip = origin.source_ip;
    ev.user_agent = origin.user_agent;
    ev.session_id = origin.session_id;
    ev.result = std::string(result);
    ev.principal_class = origin.principal_class;
    return ev;
}

/// The detail of a create row: the refusal token (absent on `requested`), then the request by its
/// counts and its bounded texts. The target ids are counted, never written.
std::string create_detail(const FileSearchJobRunner::JobSpec& spec, std::size_t targets, bool confirm,
                          std::string_view reason, std::string_view approval_id) {
    std::string out;
    if (!reason.empty()) {
        out += "reason=";
        out += ::yuzu::log_token(reason);
        out += ' ';
    }
    out += "targets=" + std::to_string(targets) + " confirmed=" + (confirm ? "true" : "false") +
           " kinds=" + bounded_token(spec.kinds) + " root=" + bounded_token(spec.root) +
           " pattern=" + bounded_token(spec.pattern);
    // Only the head of an approval id is evidence: enough to find the ticket, never the whole.
    if (!approval_id.empty())
        out += " approval=" + ::yuzu::log_token(approval_id.substr(0, 8));
    return out;
}

fsj::DeviceView view_of(const FileSearchJobStore::DeviceRow& d) {
    return {.state = fsj::device_state_from_token(d.state).value_or(fsj::DeviceState::unknown),
            .cursor = d.cursor,
            .stalls = d.stalls,
            .restarts = d.restarts,
            .reason = d.reason,
            .busy = d.busy};
}

/// A creator's authority as a tick came to know it: definite answers only. An answer that could
/// not be determined is never stored here; `Pass::authority_unavailable` holds the pass instead.
struct Authority {
    bool granted{false}; ///< global Forensics:Read
    /// The creator's administrator role, asked at the first job of this creator that runs on it
    /// (a job under an approval never asks), and only after a grant.
    std::optional<bool> administrator;
    authz::VisibleSet visible; ///< what the stored-answer read goes through: nullopt for a grant
};

} // namespace

std::size_t results_fit(std::span<const FileSearchJobStore::ResultsEntry> entries,
                        std::string_view job_id, std::size_t page_bytes) {
    // The same dump the route makes of the body (compact, invalid UTF-8 replaced), so the measure
    // cannot drift from what is served.
    const auto wire = [](std::string_view text) {
        return nlohmann::json(std::string(text))
            .dump(-1, ' ', false, nlohmann::json::error_handler_t::replace)
            .size();
    };
    const std::size_t overhead = fsj::kResultsEnvelopeBytes + wire(job_id);
    const std::size_t budget = overhead < page_bytes ? page_bytes - overhead : 0;
    std::size_t used = 0;
    std::size_t kept = 0;
    for (const auto& e : entries) {
        std::size_t weight = 0;
        if (kept == 0 || entries[kept - 1].agent_id != e.agent_id)
            weight += fsj::kResultsDeviceFixedBytes + wire(e.agent_id) + wire(e.state) +
                      wire(e.reason) + wire(e.coverage);
        if (e.seq >= 0)
            weight += wire(e.row) + 1; // the row's text and the comma before it
        if (kept > 0 && used + weight > budget)
            break;
        used += weight;
        ++kept;
    }
    return kept;
}

/// What one tick carries from job to job.
struct FileSearchJobRunner::Pass {
    std::int64_t now{0};
    /// The monotonic reading the budget counts from.
    std::int64_t started_mono{0};
    int store_failures{0};
    /// Set by the store-failure bound, and by a claim the store could not answer.
    bool halted{false};
    /// An authority that could not answer holds this job and every later one this tick.
    bool authority_unavailable{false};
    /// Each creator's authority, asked once per tick however many of its jobs are active. It
    /// lives for one tick, so a revocation is seen at the next.
    std::unordered_map<std::string, Authority> authority;
};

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

std::expected<bool, std::string> file_search_job_kill_switch_allows(const PluginConfigStore* store,
                                                                    std::string_view plugin,
                                                                    std::string_view action) {
    if (store == nullptr)
        return std::unexpected(std::string("plugin config store not wired"));
    const auto decision = store->kill_switch_decision_checked(plugin, action);
    if (!decision)
        return std::unexpected(std::string(PluginConfigStore::to_string(decision.error())));
    return decision->has_value();
}

std::expected<bool, std::string>
file_search_job_approval_covers(const ApprovalManager* approvals, const std::string& approval_id,
                                const std::string& creator, const std::string& subject) {
    if (approvals == nullptr)
        return std::unexpected(std::string("approval store not wired"));
    const auto covered =
        approvals->covers_continuation(approval_id, creator, ApprovalOrigin::kFileSearchJob,
                                       std::string(fsj::kApprovalDefinitionId), subject);
    if (!covered)
        return std::unexpected(covered.error().message);
    return *covered;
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
    if (!d_.on_job_error)
        d_.on_job_error = [](const std::string&, const std::string&) {};
    if (!d_.on_job_end)
        d_.on_job_end = [](const JobEnd&) {};
    if (!d_.on_tick)
        d_.on_tick = [](const TickReport&) {};
    if (!d_.on_refusal_unconfirmed)
        d_.on_refusal_unconfirmed = [](const std::string&, std::string_view, const std::string&) {
        };
    if (!d_.mono_ms) {
        d_.mono_ms = [] {
            return static_cast<std::int64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now().time_since_epoch())
                    .count());
        };
    }
}

std::expected<FileSearchJobRunner::Judged, std::string>
FileSearchJobRunner::judge(const JobSpec& spec, std::vector<std::string> targets, bool confirm,
                           const std::string& creator) const {
    const auto refuse = [](std::string_view token) { return std::unexpected(std::string(token)); };
    // The shape of the request first: a refusal asks no authority.
    if (const fsj::SpecDecision shape = fsj::validate_spec(spec.root, spec.pattern, spec.kinds);
        shape != fsj::SpecDecision::ok)
        return refuse(fsj::to_token(shape));
    std::vector<std::string> ids = fsj::normalize_targets(std::move(targets));
    // Every target id reaches an audit row and a log line: one that cannot be written safely is
    // refused here, whole, and none of the others is used.
    if (!std::ranges::all_of(ids, [](const std::string& id) { return auth::agent_id_is_audit_safe(id); }))
        return refuse("invalid_targets");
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
    // The creator must also be one the dispatch chokepoint will send the slice for: a job whose
    // every slice would be refused is never minted an approval or spent one. The tick asks
    // `arming_check` again only when the chokepoint refuses a slice for permission.
    if (!d_.arming_check)
        return refuse("unavailable");
    const auto armed = d_.arming_check(
        creator, std::string(kSliceCapability.plugin), std::string(kSliceCapability.action),
        {{"root", spec.root}, {"pattern", spec.pattern}, {"kinds", spec.kinds}});
    if (!armed)
        return refuse("unavailable");
    if (!*armed)
        return refuse("file_retrieval_read_required");
    if (decision == fsj::CreateDecision::confirmation_required)
        return refuse(fsj::to_token(decision));
    // The digest of the target ids is stored with every job and bound into an approved job's
    // subject. The provider failing is a fault of the server.
    std::optional<std::string> digest = sha256_hex(fsj::targets_digest_input(ids));
    if (!digest)
        return refuse("unavailable");
    std::string subject =
        fsj::approval_subject(spec.root, spec.pattern, spec.kinds, ids.size(), *digest);
    return Judged{std::move(ids), std::move(*digest), std::move(subject)};
}

std::expected<std::string, std::string>
FileSearchJobRunner::precheck(const JobSpec& spec, std::vector<std::string> targets, bool confirm,
                              const std::string& creator) const {
    auto judged = judge(spec, std::move(targets), confirm, creator);
    if (!judged)
        return std::unexpected(std::move(judged.error()));
    return std::move(judged->subject);
}

std::expected<std::string, std::string>
FileSearchJobRunner::create(const JobSpec& spec, std::vector<std::string> targets, bool confirm,
                            const std::string& creator, const std::string& approval_id,
                            const Origin& origin) {
    const auto refuse = [](std::string_view token) { return std::unexpected(std::string(token)); };
    // No audit sink, no evidence, so no job: a fault of the server, which writes no row.
    if (!d_.audit)
        return refuse("unavailable");
    const std::size_t named = targets.size();
    const auto row = [&](std::string_view result, std::string_view job_id,
                         std::string_view reason) {
        return job_event(d_.now_ms(), creator, origin, kCreateVerb, result, job_id,
                         create_detail(spec, named, confirm, reason, approval_id));
    };
    // A refusal for a reason that is the caller's is evidenced by one row, best effort: a row
    // that does not persist changes nothing, and the caller gets the same token.
    const auto deny = [&](std::string_view token) {
        static_cast<void>(d_.audit(row("denied", "", token)));
        return refuse(token);
    };
    // Everything that precedes the administrator or the approval, in the order `judge` runs it. A
    // token that is a fault of the server (`unavailable`) writes no row; every other one is the
    // caller's and is evidenced by one `denied` row.
    auto judged = judge(spec, std::move(targets), confirm, creator);
    if (!judged)
        return judged.error() == "unavailable" ? refuse(judged.error()) : deny(judged.error());
    const std::vector<std::string>& ids = judged->ids;
    const std::string& digest = judged->digest;
    if (approval_id.empty()) {
        // The creator must be an administrator now, as the tick requires it at every turn: a job a
        // creator could not keep running is never stored. The same binding and the same
        // three-state answer as the tick: an answer that could not be determined is retryable,
        // never a denial.
        if (!d_.admin_for)
            return refuse("unavailable");
        const auto administrator = d_.admin_for(creator);
        if (!administrator)
            return refuse("unavailable");
        if (!*administrator)
            return deny("creator_not_administrator");
    } else {
        // An approval replaces the role: the ticket must already be spent by this creator for
        // exactly this job. Nothing is trusted from the caller; the approval store says.
        if (!fsj::is_valid_approval_id(approval_id))
            return deny("approval_refused");
        if (!d_.approval_covers)
            return refuse("unavailable");
        const auto covered = d_.approval_covers(approval_id, creator, judged->subject);
        if (!covered)
            return refuse("unavailable");
        if (!*covered)
            return deny("approval_refused");
    }

    if (!d_.store || !d_.store->is_open())
        return refuse("unavailable");
    const auto job_id = random_hex(8);
    if (!job_id)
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
    job.approval_id = approval_id;
    job.targets_sha256 = digest;
    // Evidence first: no row, no write. A fault of the server, so no denied row.
    if (!d_.audit(row("requested", job.job_id, "")))
        return refuse("audit_unavailable");
    switch (d_.store->create_job(job, ids, fsj::canary_cohort(ids))) {
    case FileSearchJobStore::CreateJobResult::created:
        return job.job_id;
    case FileSearchJobStore::CreateJobResult::confirmation_required:
        return deny(fsj::to_token(fsj::CreateDecision::confirmation_required));
    case FileSearchJobStore::CreateJobResult::approval_used:
        return deny("approval_refused");
    case FileSearchJobStore::CreateJobResult::error:
        break;
    }
    static_cast<void>(d_.audit(row("failure", job.job_id, "unavailable")));
    return refuse("unavailable");
}

bool FileSearchJobRunner::finish(const FileSearchJobStore::JobRow& job, std::string_view to,
                                 std::string_view reason, std::int64_t now) {
    const bool applied =
        d_.store->finish_job(job.job_id, job.status, std::string(to), std::string(reason), now);
    d_.on_job_end({.job_id = job.job_id,
                   .created_by = job.created_by,
                   .status = std::string(to),
                   .reason = std::string(reason),
                   .applied = applied});
    // The end row only when the transition applied: a finish that lost to another writer, or that
    // the store did not answer, changed nothing and is asked again by the next tick. Set and
    // proceed: there is no caller to refuse, and a sink that cannot persist it counts the loss.
    if (applied)
        static_cast<void>(d_.audit(job_event(
            now, "system", {}, kEndVerb, "success", job.job_id,
            "status=" + ::yuzu::log_token(to) + " reason=" +
                (reason.empty() ? std::string("none") : ::yuzu::log_token(reason)) +
                " created_by=" + bounded_token(job.created_by))));
    return applied;
}

void FileSearchJobRunner::audit_forensics_read(const FileSearchJobStore::JobRow& job,
                                               std::size_t rows, std::int64_t now) {
    ForensicsServed served;
    served.rows = rows;
    served.plugins.emplace(kSliceCapability.plugin);
    static_cast<void>(d_.audit(job_event(now, job.created_by, {}, kForensicsReadVerb, "success",
                                         job.job_id, served.detail(ForensicsSurface::kJob))));
}

FileSearchJobRunner::Lookup FileSearchJobRunner::find_for(const std::string& job_id,
                                                          const std::string& actor) const {
    if (!d_.store || !d_.admin_for)
        return {Lookup::Kind::unavailable, {}};
    // The owner's own job first. A job that is not the actor's reads as absent here, whether it is
    // another creator's or does not exist; only an administrator may look further.
    auto owned = d_.store->get_job_checked(job_id, actor);
    if (!owned)
        return {Lookup::Kind::unavailable, {}};
    if (*owned)
        return {Lookup::Kind::found, std::move(**owned)};
    const auto administrator = d_.admin_for(actor);
    if (!administrator)
        return {Lookup::Kind::unavailable, {}};
    if (!*administrator)
        return {Lookup::Kind::hidden, {}};
    auto any = d_.store->get_job(job_id);
    if (!any)
        return {Lookup::Kind::unavailable, {}};
    if (!*any)
        return {Lookup::Kind::absent, {}};
    return {Lookup::Kind::found, std::move(**any)};
}

std::expected<FileSearchJobRunner::CancelResult, std::string>
FileSearchJobRunner::cancel(const std::string& job_id, const std::string& actor,
                            const Origin& origin) {
    const auto refuse = [](std::string_view token) { return std::unexpected(std::string(token)); };
    if (!d_.audit)
        return refuse("unavailable");
    const auto row = [&](std::string_view result, std::string_view reason) {
        return job_event(d_.now_ms(), actor, origin, kCancelVerb, result, bounded_token(job_id),
                         reason.empty() ? std::string() : "reason=" + ::yuzu::log_token(reason));
    };
    const auto is_active = [](const FileSearchJobStore::JobRow& job) {
        return job.status == fsj::to_token(fsj::JobStatus::canary) ||
               job.status == fsj::to_token(fsj::JobStatus::running);
    };

    auto found = find_for(job_id, actor);
    switch (found.kind) {
    case Lookup::Kind::unavailable:
        return refuse("unavailable");
    case Lookup::Kind::hidden:
        // The same answer as an unknown id, with the refusal evidenced.
        static_cast<void>(d_.audit(row("denied", "not_administrator")));
        return refuse("not_found");
    case Lookup::Kind::absent:
        return refuse("not_found"); // nothing was refused and nothing changes: no row
    case Lookup::Kind::found:
        break;
    }
    const FileSearchJobStore::JobRow& job = found.job;
    if (!is_active(job))
        return CancelResult{job.status, job.reason, false};

    // Evidence first: no row, no change.
    if (!d_.audit(row("requested", "")))
        return refuse("audit_unavailable");
    const std::int64_t now = d_.now_ms();
    if (finish(job, "cancelled", "cancelled", now))
        return CancelResult{"cancelled", "cancelled", true};
    // The guarded transition missed: another writer moved the job between the read and the write.
    // Read it once more. An ended job answers as it stands; a job that advanced from `canary` to
    // `running` in that moment is ended from its new status, once.
    const auto again = d_.store->get_job(job_id);
    if (again && *again) {
        const FileSearchJobStore::JobRow& current = **again;
        if (!is_active(current))
            return CancelResult{current.status, current.reason, false};
        if (finish(current, "cancelled", "cancelled", now))
            return CancelResult{"cancelled", "cancelled", true};
    }
    static_cast<void>(d_.audit(row("failure", "unavailable")));
    return refuse("unavailable");
}

std::expected<FileSearchJobStore::ResultsPage, std::string>
FileSearchJobRunner::results(const std::string& job_id, const std::string& actor,
                             const ForensicsVisibility& reader, const ResultsRequest& request,
                             ForensicsSurface surface, const Origin& origin) {
    const auto refuse = [](std::string_view token) { return std::unexpected(std::string(token)); };
    if (!d_.audit)
        return refuse("unavailable");
    const auto row = [&](std::string_view action, std::string_view result, std::string detail) {
        return job_event(d_.now_ms(), actor, origin, action, result, bounded_token(job_id),
                         std::move(detail));
    };
    const auto refusal_row = [&](std::string_view result, std::string_view reason) {
        return row(kResultsVerb, result, "reason=" + ::yuzu::log_token(reason));
    };
    // Authority first, and before any store is read: an unentitled caller learns nothing about
    // whether a job id exists.
    if (!reader) {
        static_cast<void>(d_.audit(refusal_row("failure", "forensics_unavailable")));
        return refuse("unavailable");
    }
    if (reader->has_value()) { // a present set is Denied; only nullopt is a global grant
        static_cast<void>(d_.audit(refusal_row("denied", "forensics_read_required")));
        return refuse("forensics_read_required");
    }
    const Lookup found = find_for(job_id, actor);
    switch (found.kind) {
    case Lookup::Kind::unavailable:
        static_cast<void>(d_.audit(refusal_row("failure", "lookup_unavailable")));
        return refuse("unavailable");
    case Lookup::Kind::hidden:
        // The same answer as an unknown id, with the refusal evidenced.
        static_cast<void>(d_.audit(refusal_row("denied", "not_administrator")));
        return refuse("not_found");
    case Lookup::Kind::absent:
        return refuse("not_found"); // nothing was refused: no row
    case Lookup::Kind::found:
        break;
    }
    auto read = d_.store->read_results_page(job_id, request.after, request.limit,
                                            request.page_bytes);
    if (!read) {
        static_cast<void>(d_.audit(refusal_row("failure", "store_unavailable")));
        return refuse("unavailable");
    }
    FileSearchJobStore::ResultsPage page = std::move(*read);
    if (const std::size_t kept = results_fit(page.entries, job_id, request.page_bytes);
        kept < page.entries.size()) {
        page.entries.resize(kept);
        page.more = true;
    }
    // Evidence of what was served, one row a page, and no page without it.
    std::size_t devices = 0;
    ForensicsServed served;
    served.plugins.emplace(kSliceCapability.plugin);
    for (std::size_t i = 0; i < page.entries.size(); ++i) {
        if (i == 0 || page.entries[i - 1].agent_id != page.entries[i].agent_id)
            ++devices;
        if (page.entries[i].seq >= 0)
            ++served.rows;
    }
    if (!d_.audit(row(kForensicsReadVerb, "success",
                      served.detail(surface) + " devices=" + std::to_string(devices))))
        return refuse("audit_unavailable");
    return page;
}

std::expected<FileSearchJobStore::JobView, std::string>
FileSearchJobRunner::view(const std::string& job_id, const std::string& actor) const {
    const auto refuse = [](std::string_view token) { return std::unexpected(std::string(token)); };
    const Lookup found = find_for(job_id, actor);
    switch (found.kind) {
    case Lookup::Kind::unavailable:
        return refuse("unavailable");
    case Lookup::Kind::hidden:
    case Lookup::Kind::absent:
        return refuse("not_found"); // a read refuses nothing and changes nothing: no row
    case Lookup::Kind::found:
        break;
    }
    // The lookup said who may read. The row and the counts are read together, once.
    auto read = d_.store->get_job_view(job_id);
    if (!read)
        return refuse("unavailable");
    if (!*read)
        return refuse("not_found"); // the job was removed between the lookup and the read
    return std::move(**read);
}

bool FileSearchJobRunner::spent(const Pass& pass) const {
    return pass.halted || d_.should_stop() ||
           fsj::tick_budget_spent(pass.started_mono, d_.mono_ms());
}

void FileSearchJobRunner::store_failed(Pass& pass) const {
    if (++pass.store_failures >= fsj::kMaxStoreFailuresPerTick)
        pass.halted = true;
}

void FileSearchJobRunner::guarded(const std::string& job_id, const std::function<void()>& body) {
    try {
        body();
    } catch (const std::exception& e) {
        d_.on_job_error(job_id, e.what());
    } catch (...) {
        d_.on_job_error(job_id, "unknown exception");
    }
}

void FileSearchJobRunner::tick() {
    if (!d_.store || !d_.store->is_open() || !d_.caller_for || !d_.dispatch || !d_.forensics_for ||
        !d_.admin_for || !d_.read_chunks || !d_.audit || d_.should_stop())
        return;
    const int page_rows =
        d_.active_page_rows > 0 ? d_.active_page_rows : FileSearchJobStore::kActivePageRows;
    // A store that could not answer is not an idle store: hold this tick (no collect,
    // settle, deadline-fail or dispatch) and keep the resume point. The store has counted and
    // logged the degrade.
    auto page = d_.store->list_active(resume_after_, page_rows);
    if (!page)
        return;
    if (page->empty() && resume_after_) {
        // Past the last active job: begin again at the oldest, in this same tick.
        resume_after_.reset();
        page = d_.store->list_active(std::nullopt, page_rows);
        if (!page)
            return;
    }
    if (page->empty()) {
        d_.on_tick({.active_jobs = 0, .duration_ms = std::nullopt});
        return;
    }
    Pass pass;
    pass.now = d_.now_ms();
    // The budget counts from here, after the page read, so the first turn always has all of it.
    pass.started_mono = d_.mono_ms();
    const auto walk = [&] {
        for (std::size_t i = 0; i < page->size(); ++i) {
            FileSearchJobStore::JobRow& job = (*page)[i];
            if (spent(pass))
                return;
            const bool whole = turn(job, pass);
            // The point moves past a job whose turn ended whole. A turn that was cut leaves it, so
            // that job is first at the next tick with the whole budget; unless it was already first
            // in this one, when it is passed, so one job that cannot finish in a budget does not
            // hold the others.
            if (whole || i == 0)
                resume_after_ = FileSearchJobStore::ActiveCursor{job.created_at_ms, job.job_id};
            if (!whole)
                return;
        }
        if (page->size() < static_cast<std::size_t>(page_rows))
            resume_after_.reset(); // a short page walked to its end: begin again at the oldest
    };
    walk();
    d_.on_tick({.active_jobs = d_.store->count_active(),
                .duration_ms = d_.mono_ms() - pass.started_mono});
}

bool FileSearchJobRunner::turn(FileSearchJobStore::JobRow& job, Pass& pass) {
    bool ended = false;
    bool cut = false;
    // Engaged only for a job that is not held and whose devices could be read.
    std::optional<std::vector<FileSearchJobStore::DeviceRow>> rows;
    guarded(job.job_id, [&] {
        if (pass.authority_unavailable)
            return; // held: an authority that could not answer is not asked again this tick
        auto known = pass.authority.find(job.created_by);
        if (known == pass.authority.end()) {
            const ForensicsVisibility visible = d_.forensics_for(job.created_by);
            if (!visible) {
                pass.authority_unavailable = true;
                return;
            }
            known = pass.authority
                        .emplace(job.created_by,
                                 Authority{.granted = !visible->has_value(), .visible = *visible})
                        .first;
        }
        Authority& authority = known->second;
        if (!authority.granted) {
            finish(job, "failed", "forensics_read_denied", pass.now);
            ended = true;
            return;
        }
        if (job.approval_id.empty()) {
            // A job that runs on its creator's role: the administrator check follows a Forensics
            // grant, and is asked once per creator per tick.
            if (!authority.administrator) {
                const auto admin = d_.admin_for(job.created_by);
                if (!admin) {
                    pass.authority_unavailable = true;
                    return;
                }
                authority.administrator = *admin;
            }
            if (!*authority.administrator) {
                finish(job, "failed", "creator_not_administrator", pass.now);
                ended = true;
                return;
            }
        } else {
            // A job under an approval runs only while the approval still covers it: asked again
            // at every turn, for the subject recomputed from the stored row. An answer that could
            // not be determined holds this job and every later one, as the role check does; the
            // job's own window still ends it.
            const auto covered =
                d_.approval_covers
                    ? d_.approval_covers(job.approval_id, job.created_by,
                                         fsj::approval_subject(job.root, job.pattern, job.kinds,
                                                               static_cast<std::size_t>(job.total),
                                                               job.targets_sha256))
                    : std::expected<bool, std::string>(
                          std::unexpected(std::string("approval cover not wired")));
            if (!covered) {
                pass.authority_unavailable = true;
                return;
            }
            if (!*covered) {
                finish(job, "failed", "approval_cover_ended", pass.now);
                ended = true;
                return;
            }
        }
        std::size_t rows_read = 0;
        const bool collected = collect(job, authority.visible, pass, rows_read);
        // The tick read stored Forensics rows for this job's creator: one row says so, in its own
        // guarded call so that a sink that throws cannot end the turn.
        if (rows_read > 0)
            guarded(job.job_id, [&] { audit_forensics_read(job, rows_read, pass.now); });
        if (spent(pass)) {
            cut = true; // a part-collected job gets no verdict
            return;
        }
        if (!collected)
            return; // held: its in-flight devices could not be listed, and that was counted
        // The rows the verdict and the admission need: a job on trial reads its few trial rows,
        // a running job none. The count of devices a job has never decides how much is read.
        std::vector<FileSearchJobStore::DeviceRow> trial;
        if (job.status == fsj::to_token(fsj::JobStatus::canary)) {
            auto read = d_.store->list_trial_devices(job.job_id);
            if (!read) {
                store_failed(pass); // held: the job is not judged on rows it could not read
                return;
            }
            trial = std::move(*read);
        }
        const std::optional<bool> done = settle(job, trial, pass);
        if (!done)
            return; // held: a read failed, and was counted
        if (*done) {
            ended = true;
            return;
        }
        rows = std::move(trial);
    });
    if (ended)
        return true;
    // The window ends a held job, a job whose work throws on every tick and a job whose turn was
    // cut by the failure bound or the budget: it applies outside the guarded work above, and
    // before a cut turn returns. What this tick collected is stored.
    if (pass.now >= job.deadline_at_ms) {
        guarded(job.job_id, [&] { finish(job, "failed", "job_window", pass.now); });
        return true;
    }
    if (cut)
        return false;
    if (!rows)
        return true;
    bool whole = true; // a throw in admission ends this job's turn, which then counts as whole
    guarded(job.job_id, [&] { whole = admit(job, *rows, pass); });
    return whole;
}

bool FileSearchJobRunner::collect(const FileSearchJobStore::JobRow& job,
                                  const authz::VisibleSet& visible, Pass& pass,
                                  std::size_t& rows_read) {
    const auto in_flight =
        d_.store->list_devices(job.job_id, fsj::to_token(fsj::DeviceState::in_flight),
                               static_cast<int>(fsj::kMaxInFlightSlices));
    if (!in_flight) {
        store_failed(pass);
        return false; // nothing was read: the caller holds the job, or stops at the third failure
    }
    for (const FileSearchJobStore::DeviceRow& device : *in_flight) {
        if (spent(pass))
            return false;
        const std::optional<ChunkRead> read =
            d_.read_chunks(device.execution_id, device.agent_id, visible);
        if (!read) {
            store_failed(pass); // unreadable: no stall, asked again next tick
            continue;
        }
        rows_read += read->chunks.size();
        std::vector<fsj::StoredChunk> chunks;
        chunks.reserve(read->chunks.size());
        for (const SliceChunk& c : read->chunks)
            chunks.push_back({.id = c.id, .status = c.status, .output = c.output});
        const fsj::SliceAnswer answer = fsj::read_slice_answer(
            fsj::assemble_answer(chunks, read->terminal, read->saturated),
            pass.now - device.dispatched_at_ms);
        const std::optional<fsj::DeviceStep> step =
            fsj::next_device_step(view_of(device), answer);
        if (!step)
            continue; // still pending
        // Every match row goes to the store, which de-duplicates and caps them. A record that
        // is not applied changes nothing and is judged again. A guarded miss (another writer
        // settled the device first) is not a store failure and is not counted.
        const FileSearchJobStore::RecordResult recorded = d_.store->record_answer(
            job.job_id, device.agent_id, device.execution_id,
            {.next_state = std::string(fsj::to_token(step->next_state)),
             .cursor = step->cursor,
             .stalls = step->stalls,
             .restarts = step->restarts,
             .coverage = step->coverage,
             .reason = step->reason,
             .busy = step->busy},
            answer.matches, pass.now);
        if (recorded.failed)
            store_failed(pass);
    }
    return true;
}

std::optional<bool>
FileSearchJobRunner::settle(FileSearchJobStore::JobRow& job,
                            const std::vector<FileSearchJobStore::DeviceRow>& trial_rows,
                            Pass& pass) {
    const std::int64_t now = pass.now;
    if (job.status == fsj::to_token(fsj::JobStatus::canary)) {
        std::vector<fsj::DeviceView> trial;
        trial.reserve(trial_rows.size());
        for (const FileSearchJobStore::DeviceRow& d : trial_rows)
            trial.push_back(view_of(d));
        // The window opens in `admit`, at the first trial dispatch. When every trial slice has been
        // sent or settled and no window is recorded, nothing later will open it: the write after a
        // dispatch failed, or the process stopped between the two. It opens now, late and never
        // early, and is never moved (`start_trial` sets it once).
        if (!job.canary_deadline_ms && !trial_rows.empty() &&
            std::ranges::none_of(trial_rows, [](const FileSearchJobStore::DeviceRow& d) {
                return d.state == fsj::to_token(fsj::DeviceState::pending);
            })) {
            const std::int64_t deadline = now + fsj::kCanaryWindowMs;
            if (d_.store->start_trial(job.job_id, deadline))
                job.canary_deadline_ms = deadline;
        }
        const fsj::CanaryVerdict verdict = fsj::canary_verdict(
            trial, job.canary_deadline_ms && now >= *job.canary_deadline_ms);
        if (verdict.action == fsj::CanaryAction::fail) {
            finish(job, "failed", verdict.reason, now);
            return true;
        }
        if (verdict.action == fsj::CanaryAction::running && d_.store->advance_job(job.job_id, now))
            job.status = fsj::to_token(fsj::JobStatus::running);
    }
    if (job.status != fsj::to_token(fsj::JobStatus::running))
        return false;
    const std::optional<bool> terminal = d_.store->all_devices_terminal(job.job_id);
    if (!terminal) {
        store_failed(pass);
        return std::nullopt;
    }
    if (!*terminal)
        return false;
    finish(job, "complete", "", now);
    return true;
}

bool FileSearchJobRunner::admit(FileSearchJobStore::JobRow& job,
                                const std::vector<FileSearchJobStore::DeviceRow>& trial,
                                Pass& pass) {
    // ponytail: one count per admitting job per tick, so the slots the jobs before it used are
    // seen; keep it in the pass if the count ever shows in a tick.
    const std::optional<int> counted = d_.store->count_in_flight();
    if (!counted) {
        store_failed(pass);
        return true; // the budget is unknown: admit nothing
    }
    // The free slots: the most the budget could admit. Nothing more is read when none is free.
    const std::size_t free_slots = fsj::slices_to_admit(
        static_cast<std::size_t>(*counted), fsj::kMaxInFlightSlices, fsj::kMaxInFlightSlices);
    if (free_slots == 0)
        return true;
    std::vector<FileSearchJobStore::DeviceRow> ready;
    if (job.status == fsj::to_token(fsj::JobStatus::canary)) {
        for (const FileSearchJobStore::DeviceRow& d : trial) {
            if (d.state == fsj::to_token(fsj::DeviceState::pending))
                ready.push_back(d);
        }
        // Least recently touched first. Reverting an unsent claim touches the device, so
        // unreachable devices move to the back and cannot starve the rest of their job. A running
        // job's rows come from the store in this order already.
        std::ranges::stable_sort(ready, {}, &FileSearchJobStore::DeviceRow::updated_at_ms);
        if (ready.size() > free_slots)
            ready.erase(ready.begin() + static_cast<std::ptrdiff_t>(free_slots), ready.end());
    } else {
        auto rows = d_.store->list_ready(job.job_id, static_cast<int>(free_slots));
        if (!rows) {
            store_failed(pass);
            return true;
        }
        ready = std::move(*rows);
    }
    // ponytail: a job tries at most the free slots per tick, so unreachable
    // devices cost a claim and a dispatch each time their turn comes round;
    // filter on presence if that load ever shows.
    for (const FileSearchJobStore::DeviceRow& device : ready) {
        if (spent(pass))
            return false;
        // Claim first: nothing is sent that is not durably in flight.
        const std::int64_t claim_time = d_.now_ms();
        const auto claim = d_.store->claim_for_dispatch(
            job.job_id, device.agent_id, device.slices,
            fsj::slice_execution_id(job.job_id, device.agent_id, device.slices + 1), claim_time,
            d_.fence());
        if (!claim) {
            // The store could not say whether the claim was made. Nothing is sent, and nothing is
            // reverted: the execution id is the same for every attempt at a slice
            // (slice_execution_id) and `revert_claim` is guarded only on it, so a revert after a
            // claim this runner cannot prove it made could free one that another leader made and
            // dispatched. A claim that did apply and lost its reply waits out the answer timeout
            // and costs the device one stall (ledger UP-8, not fixed here). The store is not
            // answering, so the tick ends.
            pass.halted = true;
            return false;
        }
        const std::optional<FileSearchJobStore::DeviceRow>& claimed = *claim;
        if (!claimed)
            continue; // fenced out or already taken
        const std::unordered_map<std::string, std::string> parameters{{"root", job.root},
                                                                      {"pattern", job.pattern},
                                                                      {"kinds", job.kinds},
                                                                      {"cursor", claimed->cursor}};
        // One slice, one named device, as the creator.
        ConfinedDispatchOutcome outcome;
        try {
            DispatchCaller caller = d_.caller_for(job.created_by);
            // The one stamping site of the tick (dispatch_caller.hpp): a job that holds an approval
            // was covered at this turn (`turn` does not reach `admit` otherwise), so its slice is
            // dispatched as covered by that ticket.
            if (!job.approval_id.empty())
                caller.approval_provenance = ApprovalProvenance::Ticket;
            outcome = d_.dispatch(std::string(kSliceCapability.plugin),
                                  std::string(kSliceCapability.action), {claimed->agent_id},
                                  parameters, claimed->execution_id, caller);
        } catch (...) {
            // Free the claim before the error leaves, so the device is tried again next tick
            // and does not wait out its answer timeout. If the slice was in fact sent, its
            // late answer is dropped: the read and the record are keyed on the execution id,
            // and the next claim mints a new one.
            d_.store->revert_claim(job.job_id, claimed->agent_id, claimed->execution_id,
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
            std::ranges::find(outcome.not_sent, claimed->agent_id) == outcome.not_sent.end())
            continue;
        d_.store->revert_claim(job.job_id, claimed->agent_id, claimed->execution_id, d_.now_ms());
        // A refusal sends nothing. The chokepoint fails closed, so a store it could not read looks
        // like a refusal: the job ends only when the read behind the reason answers "no".
        if (outcome.denied) {
            rule_on_refusal(job, outcome.denied->reason, parameters, pass);
            return true;
        }
    }
    return true;
}

void FileSearchJobRunner::rule_on_refusal(
    const FileSearchJobStore::JobRow& job, detail::DispatchDenialReason reason,
    const std::unordered_map<std::string, std::string>& parameters, const Pass& pass) {
    const fsj::RefusalAsk ask = fsj::refusal_ask(reason);
    std::expected<bool, std::string> permitted = std::unexpected(std::string("no read is wired"));
    switch (ask) {
    case fsj::RefusalAsk::None:
        return; // no question to ask: the job is held
    case fsj::RefusalAsk::SendPermission:
        if (d_.arming_check)
            permitted = d_.arming_check(job.created_by, std::string(kSliceCapability.plugin),
                                        std::string(kSliceCapability.action), parameters);
        break;
    case fsj::RefusalAsk::CreatorAccount:
        if (d_.creator_exists)
            permitted = d_.creator_exists(job.created_by);
        break;
    case fsj::RefusalAsk::KillSwitch:
        if (d_.kill_switch_allows)
            permitted = d_.kill_switch_allows(kSliceCapability.plugin, kSliceCapability.action);
        break;
    }
    if (const std::string_view end = fsj::refusal_verdict(ask, permitted); !end.empty())
        finish(job, "failed", end, pass.now);
    else
        d_.on_refusal_unconfirmed(job.job_id, detail::to_string(reason),
                                  permitted ? "the read answers permitted" : permitted.error());
}

} // namespace yuzu::server
