#pragma once

/// @file file_search_job_routes.hpp
/// The REST surface of the file search job runner (file_search_job_runner.hpp), on /api/v1:
///
///   POST /api/v1/file-search/jobs               create: an administrator's own job, or the
///                                               approval mint and spend of a creator who is not
///                                               an administrator
///   GET  /api/v1/file-search/jobs/{id}          status: the job's state and its device counts
///   POST /api/v1/file-search/jobs/{id}/cancel   cancel: stop new claims
///   GET  /api/v1/file-search/jobs/{id}/results  results: one page of the job's stored match rows,
///                                               the ONE route that returns them
///
/// WHERE THE AUTHORITY IS. The routes decide none of it. `FileSearchJobRunner` owns the
/// administrator-or-ticket rule, the confirmation rule, the audit
/// rows of create and cancel, and who may read or cancel a job; a route asks the runner and maps
/// its token to a status (`file_search_job_api.hpp`, the refusal table). A route never asks a role,
/// never builds a `DispatchCaller` and never intersects visibility: WHO IS REACHED is decided at
/// dispatch (`dispatch_confined_arms.hpp`), on the creator's stored identity, by the tick.
///
/// THE GATE, on all four routes, in this order: authenticate; a service-scoped token is refused;
/// an engine principal is refused; `Execution:Execute` (a GLOBAL grant); the same principal on a
/// second resolution; and, on a POST, the same-site write gate. The results route then asks the
/// server's one fleet read gate (`Deps::fleet_read_fn`) for `Response:Read` once and hands its
/// device scope to the runner: a route never reads a stored row itself.
///
/// SEAMS. Every call the handlers make that reaches a store goes through `Ports`, a set of
/// `std::function`s, so a unit test drives the whole sequence over fakes. `make_ports` is the ONE
/// production binding, and the only place that mints (`submit_typed`) or spends (`consume_ticket`)
/// an approval. A port left empty makes its route answer 503: a wiring slip fails closed.
///
/// THE APPROVAL FLOW. The first request of a creator who is not an administrator names no
/// `approval_id`. The route asks the runner; when the runner answers `creator_not_administrator`
/// the route mints an approval for the request's subject (the string `precheck` returns, the one
/// `create` spells) and answers 202 `pending_approval`; a different person approves it. The second
/// request names the `approval_id`: the route checks the request in full, spends the ticket in
/// the same request that creates the job, and `create` proves the spend from the approval store
/// and answers one uniform `approval_refused` for every ticket it will not use. Nothing is spent
/// for a request the runner would refuse for a reason of its own. The route writes an `attempted`
/// row before the mint and before the spend, and a row that does not persist mints and spends
/// nothing and answers `audit_unavailable` (ADR-0033 section 9).
///
/// TARGETS. A `scope` / `scope_expression` request is turned into device ids before anything is
/// judged, minted or spent, by the rules of the Software page's sync (`software_sync`): the ids are
/// confined to the caller's `Execution:Execute` visibility, naming all devices needs unrestricted
/// visibility and the global `ManagementGroup:Write`, and an answer the server cannot give is
/// `unavailable`, never all devices and never none. The job stores the ids. Membership is read at
/// create, and again at the spend of an approval (which covers only the same set), never at
/// dispatch.

#include "approval_manager.hpp"
#include "audit_store.hpp"
#include "audited_write.hpp"
#include "authz_gates.hpp" // FleetReadGate
#include "file_search_job_api.hpp"
#include "file_search_job_runner.hpp"
#include "file_search_job_store.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth_types.hpp>

#include <httplib.h>

#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server {
class HttpRouteSink;
}

namespace yuzu::server::file_search_job_routes {

/// The calls the handlers make. `std::function`s, so a test supplies fakes; `make_ports` binds each
/// to exactly one production call.
struct Ports {
    /// `FileSearchJobRunner::precheck`: the approval subject of a request, or the token `create`
    /// would refuse with. Stores nothing, writes no row.
    std::function<std::expected<std::string, std::string>(
        const FileSearchJobRunner::JobSpec& spec, const std::vector<std::string>& agent_ids,
        bool confirm, const std::string& creator)>
        precheck;
    /// `FileSearchJobRunner::create`: the job id, or a refusal token.
    std::function<std::expected<std::string, std::string>(
        const FileSearchJobRunner::JobSpec& spec, const std::vector<std::string>& agent_ids,
        bool confirm, const std::string& creator, const std::string& approval_id,
        const FileSearchJobRunner::Origin& origin)>
        create;
    /// `FileSearchJobRunner::cancel`.
    std::function<std::expected<FileSearchJobRunner::CancelResult, std::string>(
        const std::string& job_id, const std::string& actor, const FileSearchJobRunner::Origin& origin)>
        cancel;
    /// `FileSearchJobRunner::view`.
    std::function<std::expected<FileSearchJobStore::JobView, std::string>(const std::string& job_id,
                                                                        const std::string& actor)>
        view;
    /// `FileSearchJobRunner::results`: one page of the job's stored match rows, or a refusal token.
    std::function<std::expected<FileSearchJobStore::ResultsPage, std::string>(
        const std::string& job_id, const std::string& actor, const authz::VisibleSet& devices,
        const ResultsRequest& request, std::string_view surface,
        const FileSearchJobRunner::Origin& origin)>
        results;
    /// `FileSearchJobStore::get_job_by_approval`: the job `creator` already made from the ticket.
    std::function<std::expected<std::optional<FileSearchJobStore::JobRow>, std::string>(
        const std::string& approval_id, const std::string& creator)>
        find_started;
    /// The one-time spend of a ticket of this surface, by `consumed_by`, with the request-match
    /// precondition. The origin is part of the binding.
    std::function<std::expected<void, ConsumeError>(const std::string& approval_id,
                                                    const std::string& consumed_by,
                                                    const ConsumePrecondition& precondition)>
        spend;
    /// The unexpired pending approvals `submitted_by` holds: a fault is not a zero.
    std::function<std::expected<int, StoreReadError>(const std::string& submitted_by)>
        pending_count_for;
    /// Mints an approval for `subject` on behalf of `submitted_by`, unbound, of this surface.
    std::function<std::expected<std::string, SubmitError>(const std::string& submitted_by,
                                                          const std::string& subject)>
        mint;
    // A `scope` / `scope_expression` request. `make_ports` leaves these three empty: the server
    // binds them over its session and fleet reads. nullopt = the server cannot say.
    /// Whether the session's `Execution:Execute` visibility is unrestricted.
    std::function<std::optional<bool>(const auth::Session& session)> caller_unfiltered;
    /// The global `ManagementGroup:Write` answer, the other half of naming all devices.
    std::function<std::optional<bool>(const auth::Session& session)> fleet_admin;
    /// The devices a selector names, confined to the session's visibility
    /// (`software_sync::resolve_targets`).
    std::function<software_sync::Resolved(const auth::Session& session,
                                          const software_sync::Selector& selector)>
        resolve;
};

/// The ONE production binding of `Ports`. A null pointer leaves the ports that need it empty.
[[nodiscard]] Ports make_ports(FileSearchJobRunner* runner, FileSearchJobStore* store,
                               ApprovalManager* approvals);

struct Deps {
    using AuthFn =
        std::function<std::optional<auth::Session>(const httplib::Request&, httplib::Response&)>;
    using PermFn = std::function<bool(const httplib::Request&, httplib::Response&,
                                      const std::string& securable, const std::string& operation)>;
    using AuditFn = std::function<bool(const httplib::Request&, const std::string& action,
                                       const std::string& result, const std::string& target_type,
                                       const std::string& target_id, const std::string& detail)>;
    /// `AuthRoutes::audit_as_session_fn()`: the row names the `session` it is given and never
    /// resolves the request again, which can name a different actor. A handler binds it to the
    /// session it gated and writes every row of the route through that binding.
    using AuditAsSessionFn = std::function<bool(
        const httplib::Request&, const auth::Session& session, const std::string& principal_role,
        const std::string& action, const std::string& result, const std::string& target_type,
        const std::string& target_id, const std::string& detail)>;
    /// `AuthRoutes::audit_event_for_session_fn()`: the audit event a session-bound row would carry
    /// (role, class, source address, user agent, session correlator), which is where a job's
    /// `Origin` is copied from, so the runner's rows and the route's rows name one actor one way.
    using EventForSessionFn = std::function<AuditEvent(
        const httplib::Request&, const auth::Session&, const std::string& principal_role,
        const std::string& action, const std::string& result, const std::string& target_type,
        const std::string& target_id)>;

    using FleetReadFn =
        std::function<authz::FleetReadGate(const httplib::Request&, httplib::Response&,
                                           const std::string& type, const std::string& operation)>;

    AuthFn auth_fn;
    PermFn perm_fn;
    AuditAsSessionFn audit_as_session; ///< the route's own rows; unset = unwired, the routes answer 503
    EventForSessionFn event_for_session;
    WriteGate write_gate;
    /// Told the securable a service-scoped refusal is counted under (path_class `rest`).
    std::function<void(const std::string&)> service_scope_denied_fn;
    yuzu::MetricsRegistry* metrics = nullptr;
    /// The server's one fleet read gate (`require_fleet_read`), asked once per results request
    /// for `Response:Read`; unset = unwired, the results route answers 503.
    FleetReadFn fleet_read_fn;
    Ports ports;
};

// ---- what the REST routes and the MCP tools share ----

/// The audit verbs and target type of the rows both surfaces write.
inline constexpr const char* kCreateVerb = "file_search_job.create";
inline constexpr const char* kCancelVerb = "file_search_job.cancel";
inline constexpr const char* kViewVerb = "file_search_job.view";
inline constexpr const char* kResultsVerb = "file_search_job.results";
inline constexpr const char* kTargetType = "FileSearchJob";

/// What `start` answered.
struct StartOutcome {
    using Kind = file_search_job_api::StartKind;
    Kind kind;
    std::string id;    ///< the job id (started, joined) or the approval id (pending_approval)
    std::string token; ///< the refusal token (refused)
};

/// Writes one `file_search_job.create` row of the approval mint or spend: `result`, then its
/// detail. Answers whether the row persisted.
using CreateAudit = std::function<bool(std::string_view result, const std::string& detail)>;

/// Who needs an approval for a create that names none. Both rules treat a create that names one the
/// same way.
enum class ApprovalRule {
    /// `create` decides: only a creator it answers `creator_not_administrator` is asked for one.
    role_or_approval,
    /// Every creator is asked for one, and `create` is never called without an id. The one approval
    /// is this job's own.
    approval_always,
};

/// The ONE create sequence: the devices the request names (TARGETS above), then a job, or the
/// approval mint and spend of a creator who needs one (THE APPROVAL FLOW above, and
/// `ApprovalRule`). `session` is the gated one, and the creator is its user. A null `metrics`
/// counts nothing.
[[nodiscard]] StartOutcome start(const Ports& ports, yuzu::MetricsRegistry* metrics,
                                 ApprovalRule rule, const file_search_job_api::CreateRequest& rq,
                                 const auth::Session& session,
                                 const FileSearchJobRunner::Origin& origin, const CreateAudit& audit);

/// Who asked and from where, copied from the one audit-event builder a session-bound row uses.
[[nodiscard]] FileSearchJobRunner::Origin
make_origin(const Deps::EventForSessionFn& event_for_session, const httplib::Request& req,
            const auth::Session& session);

/// Counts one answer of the results read, whichever surface served it. A null registry counts
/// nothing.
void count_results(yuzu::MetricsRegistry* metrics, std::string_view result);

/// Registers the four routes.
void register_file_search_job_routes(HttpRouteSink& sink, Deps deps);

} // namespace yuzu::server::file_search_job_routes
