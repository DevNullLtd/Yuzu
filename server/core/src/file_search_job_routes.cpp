#include "file_search_job_routes.hpp"

#include "body_cap_policy.hpp" // resolve_body_cap (the pre-routing twin of the request's bounds)
#include "file_search_job_api.hpp"
#include "file_search_job_rules.hpp"
#include "forensics_read_audit.hpp" // ForensicsSurface
#include "http_route_sink.hpp"
#include "instruction_execute.hpp"   // kSubmitterPendingCap and the approval-refused tokens
#include "model_param_helpers.hpp"    // to_params
#include "request_credential_pin.hpp" // request_pin::refused_principal
#include "rest_a4_envelope_http.hpp" // detail::a4_denial / ensure_correlation_id
#include "rest_admin_session_denials.hpp"
#include "rest_audit.hpp" // detail::emit_behavioral_audit
#include "web_utils.hpp"  // audit_token

#include <yuzu/log_token.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <memory>
#include <string_view>
#include <utility>

namespace yuzu::server::file_search_job_routes {

namespace {

namespace api = file_search_job_api;
namespace fsj = file_search_job;
namespace ie = instruction_execute;

constexpr const char* kCreateVerb = "file_search_job.create";
constexpr const char* kCancelVerb = "file_search_job.cancel";
constexpr const char* kViewVerb = "file_search_job.view";
constexpr const char* kResultsVerb = "file_search_job.results";
/// One increment per answer of the results route, at its three exits (see `handle_results`).
constexpr const char* kResultsMetric = "yuzu_file_search_job_results_total";
constexpr const char* kTargetType = "FileSearchJob";
/// The most bytes of a request's User-Agent a job's rows carry.
constexpr std::size_t kMaxUserAgentBytes = 256;

// The request's own bounds and the pre-routing cap row must agree (the epoch bump and crypto layout
// precedent): these asserts ARE the enforcement of the pair, and a change to either fails the build.
static_assert(api::kBodyCapBytes ==
                  resolve_body_cap("POST", "/api/v1/file-search/jobs").max_body_bytes,
              "body_cap_policy.hpp's /api/v1/file-search/jobs row must mirror kBodyCapBytes");
static_assert(api::kMaxJobTargets + 64 <=
                  resolve_body_cap("POST", "/api/v1/file-search/jobs").max_json_values,
              "the file_search_jobs value budget must hold kMaxJobTargets ids and the other values");

// The four approval-mint refusals are the shared tokens of the other approval surfaces, and every
// one has a row in the refusal table.
static_assert(std::ranges::all_of(ie::kApprovalRefusedReasons, [](std::string_view reason) {
    return api::refusal_for(reason).token == reason;
}));

// ---- answers ----

[[nodiscard]] std::string retry_after_seconds() {
    return std::to_string((api::kRetryAfterMs + 999) / 1000);
}

/// One refusal, as the table says. `hint` false drops the retry hint of a retryable row: a server
/// that is not wired can say nothing about when it will be.
void send_refusal(httplib::Response& res, const api::Refusal& r, bool hint) {
    detail::A4ErrorOpts opts;
    opts.permission = r.permission;
    opts.reason = r.token;
    if (hint) {
        opts.retry_after_ms = api::kRetryAfterMs;
        res.set_header("Retry-After", retry_after_seconds());
    }
    if (r.audit_failed)
        res.set_header("Sec-Audit-Failed", "true");
    res.status = r.http;
    res.set_content(detail::a4_denial(res, r.http, r.message, opts), "application/json");
}

void send_token(httplib::Response& res, std::string_view token) {
    const api::Refusal& r = api::refusal_for(token);
    send_refusal(res, r, r.retryable);
}

void send_data(httplib::Response& res, int status, nlohmann::json data) {
    res.status = status;
    res.set_content(nlohmann::json{{"data", std::move(data)}, {"meta", {{"api_version", "v1"}}}}.dump(),
                    "application/json");
}

/// A route whose dependency or port is not wired answers 503 with no retry hint: a wiring defect.
void send_unconfigured(httplib::Response& res) {
    send_refusal(res, api::refusal_for("unavailable"), /*hint=*/false);
}

/// The dependencies every route needs; each handler adds the ports it calls.
[[nodiscard]] bool wired(const Deps& d) {
    return d.auth_fn && d.perm_fn && d.audit_as_session && d.event_for_session;
}

// ---- the gate ----

/// The route's row writer, bound to the session the handler gated: the row names that session and
/// the request is never resolved again for it. The effective role is read once per binding.
[[nodiscard]] Deps::AuditFn bind_audit(const Deps& d, const auth::Session& session) {
    std::string role = auth::role_to_string(auth::effective_role(session));
    return [writer = d.audit_as_session, session, role = std::move(role)](
               const httplib::Request& req, const std::string& action, const std::string& result,
               const std::string& target_type, const std::string& target_id,
               const std::string& detail) {
        return writer(req, session, role, action, result, target_type, target_id, detail);
    };
}

/// The session a handler runs for, or nullopt once a refusal has been written. The order is the
/// contract: authenticate; a service-scoped token; an engine principal; `Execution:Execute`; the
/// same principal on a second resolution; and, for a POST, the same-site write gate.
[[nodiscard]] std::optional<auth::Session> admit(const Deps& d, const httplib::Request& req,
                                                 httplib::Response& res, const char* verb,
                                                 bool is_post, const std::string& target_id) {
    const auto first = d.auth_fn(req, res);
    if (!first)
        return std::nullopt;
    const Deps::AuditFn audit_first = bind_audit(d, *first);
    if (detail::deny_service_scoped_token(
            *first, req, res, audit_first, d.service_scope_denied_fn, verb, kTargetType,
            "service-scoped token blocked from file search jobs",
            "service-scoped tokens cannot use file search jobs", target_id, ""))
        return std::nullopt;
    // This refusal is the ONE control that keeps an engine principal from raising a file search job
    // approval: the unbound mint (`submit_typed`) checks for an `engine:` submitter only for a bound
    // request, and this surface never makes one. It is not a second line of defence behind anything.
    if (detail::deny_engine_session(*first, req, res, audit_first, verb, kTargetType,
                                    target_id.c_str()))
        return std::nullopt;
    const auto refuse_changed = [&](const std::string& other) {
        (void)detail::emit_behavioral_audit(audit_first, req, res, verb, "denied", kTargetType,
                                            target_id,
                                            "reason=principal_changed now=" + audit_token(other));
        res.status = 401;
        res.set_content(
            detail::a4_denial(res, 401, "the authenticated principal changed during the request",
                              {.remediation = "retry the request", .reason = "principal_changed"}),
            "application/json");
    };
    // The request pin answers 401 to another account's credential before the comparison below can
    // see it (`request_credential_pin.hpp`), so both exits give the answer it would have given.
    const auto refuse_pinned_out = [&]() {
        const std::string& other = request_pin::refused_principal();
        if (res.status == 401 && !other.empty())
            refuse_changed(other);
    };
    if (!d.perm_fn(req, res, "Execution", "Execute")) {
        refuse_pinned_out();
        return std::nullopt;
    }
    // The second resolution must name the SAME principal as the first: a request whose credentials
    // resolve to two principals was gated as one and would be attributed to the other. The row
    // names the first, the principal the request was gated as.
    const auto second = d.auth_fn(req, res);
    if (!second) {
        refuse_pinned_out();
        return std::nullopt;
    }
    if (second->username != first->username) {
        refuse_changed(second->username);
        return std::nullopt;
    }
    // The same-site refusal is labelled by the route's own verb.
    if (is_post && d.write_gate.refuse_cross_site(bind_audit(d, *second), req, res, verb))
        return std::nullopt;
    return *second;
}

/// Who asked and from where, copied from the one audit-event builder a session-bound row uses.
[[nodiscard]] FileSearchJobRunner::Origin make_origin(const Deps& d, const httplib::Request& req,
                                                      const auth::Session& session) {
    const std::string role = auth::role_to_string(auth::effective_role(session));
    AuditEvent ev = d.event_for_session(req, session, role, "", "", "", "");
    if (ev.user_agent.size() > kMaxUserAgentBytes)
        ev.user_agent.resize(kMaxUserAgentBytes);
    return {.principal_role = role,
            .source_ip = std::move(ev.source_ip),
            .user_agent = std::move(ev.user_agent),
            .session_id = std::move(ev.session_id),
            .principal_class = std::move(ev.principal_class)};
}

// ---- the create sequence ----

struct StartOutcome {
    enum class Kind { started, joined, pending_approval, refused };
    Kind kind;
    std::string id;    ///< the job id (started, joined) or the approval id (pending_approval)
    std::string token; ///< the refusal token (refused)
};

/// Writes one `file_search_job.create` row of the approval mint or spend: `result`, then its
/// detail. Answers whether the row persisted.
using CreateAudit = std::function<bool(std::string_view result, const std::string& detail)>;

[[nodiscard]] StartOutcome refused(std::string_view token) {
    return {StartOutcome::Kind::refused, {}, std::string(token)};
}

[[nodiscard]] StartOutcome from_create(std::expected<std::string, std::string> made) {
    if (!made)
        return refused(made.error());
    return {StartOutcome::Kind::started, std::move(*made), {}};
}

/// The subject of an approval, as the stored job spells it: the same function the runner's tick
/// asks the cover with.
[[nodiscard]] std::string subject_of(const FileSearchJobStore::JobRow& job) {
    return fsj::approval_subject(job.root, job.pattern, job.kinds,
                                 static_cast<std::size_t>(job.total), job.targets_sha256);
}

/// The request-match check of the spend: the ticket was minted for THIS surface and THIS subject.
/// Its refusal message echoes no field of the row it reads.
[[nodiscard]] ConsumePrecondition request_match(std::string subject) {
    return [subject = std::move(subject)](const Approval& row) -> std::expected<void, std::string> {
        if (row.definition_id != fsj::kApprovalDefinitionId || row.scope_expression != subject)
            return std::unexpected("the approval does not match this job request");
        return {};
    };
}

/// Only the head of an approval id is evidence: enough to find the ticket, never the whole.
[[nodiscard]] std::string head_of(std::string_view approval_id) {
    return ::yuzu::log_token(approval_id.substr(0, 8));
}

/// The creator is not an administrator and named no approval: ask for one. The per-account bound
/// is the same SOFT bound the other approval surfaces keep: the count is read, then the approval is
/// minted, and this adds no lock and no reservation between the two.
[[nodiscard]] StartOutcome mint_approval(const Deps& d, const api::CreateRequest& rq,
                                         const std::string& username, const CreateAudit& audit) {
    const Ports& p = d.ports;
    // A refusal of the mint: counted by its reason, and one row (`denied` for a bound, `failure`
    // for a fault).
    const auto refuse_mint = [&](const char* reason, std::string_view result,
                                 std::string_view cause = {}) {
        if (d.metrics != nullptr)
            d.metrics->counter(ie::kApprovalRefusedMetric, {{"reason", reason}}).increment();
        (void)audit(result, std::string("reason=") + reason + std::string(cause));
        return refused(reason);
    };
    const auto subject = p.precheck(rq.spec, rq.agent_ids, rq.confirm, username);
    if (!subject)
        return refused(subject.error()); // judged moments ago and passed: a fault that moved since
    const auto pending = p.pending_count_for(username);
    if (!pending)
        return refuse_mint(ie::kReasonApprovalUnavailable, "failure", " cause=pending_count_unreadable");
    if (*pending >= ie::kSubmitterPendingCap)
        return refuse_mint(ie::kReasonApprovalCapReached, "denied");
    // ADR-0033 section 9: no audit row, no mutation. The attempt is written before the mint, and a
    // row that does not persist mints nothing.
    if (!audit("attempted", "step=approval_mint targets=" + std::to_string(rq.agent_ids.size())))
        return refused("audit_unavailable");
    auto minted = p.mint(username, *subject);
    if (!minted) {
        if (minted.error().kind == SubmitFailure::kQueueFull)
            return refuse_mint(ie::kReasonApprovalQueueFull, "denied");
        return refuse_mint(ie::kReasonApprovalSubmitFailed, "failure");
    }
    // The outcome row reports what the mint did: set-and-proceed, its loss is flagged on the
    // response (`Sec-Audit-Failed`).
    (void)audit("pending", "approval=" + head_of(*minted) +
                               " targets=" + std::to_string(rq.agent_ids.size()));
    return {StartOutcome::Kind::pending_approval, std::move(*minted), {}};
}

/// The request names an approval. Nothing is spent for a request `create` would refuse for a reason
/// of its own, and a repeat of a request whose ticket already started a job answers that job. The
/// spend and the job insert are two stores and not one transaction: a request that spent the ticket
/// and then did not store a job is retried with the same ticket, which `create` proves from the
/// approval store's own cover and which one unique index keeps to one job.
[[nodiscard]] StartOutcome ticket_arm(const Deps& d, const api::CreateRequest& rq,
                                      const std::string& username,
                                      const FileSearchJobRunner::Origin& origin,
                                      const CreateAudit& audit) {
    const Ports& p = d.ports;
    const auto subject = p.precheck(rq.spec, rq.agent_ids, rq.confirm, username);
    if (subject) {
        const auto started = p.find_started(rq.approval_id, username);
        if (!started)
            return refused("unavailable"); // nothing is spent while the store cannot say
        if (*started && subject_of(**started) == *subject)
            return {StartOutcome::Kind::joined, (*started)->job_id, {}};
        // ADR-0033 section 9: the attempt is written before the spend, and a row that does not
        // persist spends nothing and creates nothing. A joined answer wrote no row.
        if (!audit("attempted", "step=approval_spend approval=" + head_of(rq.approval_id)))
            return refused("audit_unavailable");
        const auto spent = p.spend(rq.approval_id, username, request_match(*subject));
        // A store that cannot answer spends nothing and creates nothing. Every other refusal of the
        // spend (not approved, spent, foreign, expired, a request that does not match) falls
        // through: `create` asks the approval store itself and answers one uniform refusal.
        if (!spent && spent.error().kind == ConsumeFailure::kStoreError)
            return refused(ie::kReasonApprovalUnavailable);
    } else if (subject.error() == "unavailable") {
        return refused("unavailable");
    }
    // A request `create` refuses for its own reason (the precheck said so) skips the spend and is
    // answered by `create` with its token and its own row.
    return from_create(
        p.create(rq.spec, rq.agent_ids, rq.confirm, username, rq.approval_id, origin));
}

[[nodiscard]] StartOutcome start(const Deps& d, const api::CreateRequest& rq,
                                 const std::string& username,
                                 const FileSearchJobRunner::Origin& origin, const CreateAudit& audit) {
    if (!rq.approval_id.empty())
        return ticket_arm(d, rq, username, origin, audit);
    auto made = d.ports.create(rq.spec, rq.agent_ids, rq.confirm, username, "", origin);
    if (made || made.error() != "creator_not_administrator")
        return from_create(std::move(made));
    return mint_approval(d, rq, username, audit);
}

// ---- the handlers ----

void handle_create(const Deps& d, const httplib::Request& req, httplib::Response& res) {
    detail::ensure_correlation_id(res);
    const Ports& p = d.ports;
    if (!wired(d) || !p.precheck || !p.create || !p.find_started || !p.spend || !p.pending_count_for ||
        !p.mint)
        return send_unconfigured(res);
    const auto session = admit(d, req, res, kCreateVerb, true, "");
    if (!session)
        return;
    // allow_exceptions=false: a body that is not JSON is the one fixed refusal below, never the
    // parser's own text. A refused body writes no audit row: nothing was attempted.
    const auto body = nlohmann::json::parse(req.body, nullptr, /*allow_exceptions=*/false);
    const auto parsed = api::parse_create_request(body);
    if (!parsed) {
        res.status = 400;
        res.set_content(detail::a4_denial(res, 400, parsed.error(), {.reason = "invalid_request"}),
                        "application/json");
        return;
    }
    const FileSearchJobRunner::Origin origin = make_origin(d, req, *session);
    const Deps::AuditFn row_writer = bind_audit(d, *session);
    const CreateAudit audit = [&](std::string_view result, const std::string& detail_text) {
        return detail::emit_behavioral_audit(row_writer, req, res, kCreateVerb, std::string(result),
                                             kTargetType, "", detail_text);
    };
    const StartOutcome out = start(d, *parsed, session->username, origin, audit);
    switch (out.kind) {
    case StartOutcome::Kind::started:
        return send_data(res, 202, {{"status", "started"}, {"job_id", out.id}});
    case StartOutcome::Kind::joined:
        return send_data(res, 202, {{"status", "joined"}, {"job_id", out.id}});
    case StartOutcome::Kind::pending_approval:
        return send_data(res, 202, {{"status", "pending_approval"}, {"approval_id", out.id}});
    case StartOutcome::Kind::refused:
        return send_token(res, out.token);
    }
}

void handle_status(const Deps& d, const httplib::Request& req, httplib::Response& res) {
    detail::ensure_correlation_id(res);
    if (!wired(d) || !d.ports.view)
        return send_unconfigured(res);
    const std::string id = req.matches[1].str();
    const auto session = admit(d, req, res, kViewVerb, false, id);
    if (!session)
        return;
    // A read writes no row. The reader's own lookup decides who may see the job.
    const auto view = d.ports.view(id, session->username);
    if (!view)
        return send_token(res, view.error());
    send_data(res, 200, api::status_json(*view));
}

/// Counts one answer of the results route. A null registry (a harness) counts nothing.
void count_results(const Deps& d, std::string_view result) {
    if (d.metrics != nullptr)
        d.metrics->counter(kResultsMetric, {{"result", std::string(result)}}).increment();
}

void handle_results(const Deps& d, const httplib::Request& req, httplib::Response& res) {
    detail::ensure_correlation_id(res);
    if (!wired(d) || !d.forensics_visibility_fn || !d.ports.results) {
        count_results(d, "unavailable");
        return send_unconfigured(res);
    }
    const std::string id = req.matches[1].str();
    // A refusal of the gate (authentication, a service-scoped token, an engine principal,
    // Execution:Execute, a changed principal) is shared with the other routes and counts nothing here.
    const auto session = admit(d, req, res, kResultsVerb, false, id);
    if (!session)
        return;
    const auto query = api::parse_results_query(model_detail::to_params(req.params));
    if (!query) {
        count_results(d, "invalid_request");
        res.status = 400;
        res.set_content(detail::a4_denial(res, 400, query.error(), {.reason = "invalid_request"}),
                        "application/json");
        return;
    }
    // The route decides no authority: the resolver's answer, whichever of its three, reaches the
    // runner, which reads no row without a grant.
    const ForensicsVisibility visible = d.forensics_visibility_fn(req);
    const auto page = d.ports.results(id, session->username, visible, *query, ForensicsSurface::kRest,
                                      make_origin(d, req, *session));
    if (!page) {
        count_results(d, page.error());
        return send_token(res, page.error());
    }
    count_results(d, "served");
    // The same dump the size measure (`results_fit`) makes: stored text is data, and text that is
    // not valid UTF-8 is served with the replacement character, not as a 500.
    res.status = 200;
    res.set_content(nlohmann::json{{"data", api::results_json(id, page->entries, page->more)},
                                   {"meta", {{"api_version", "v1"}}}}
                        .dump(-1, ' ', false, nlohmann::json::error_handler_t::replace),
                    "application/json");
}

void handle_cancel(const Deps& d, const httplib::Request& req, httplib::Response& res) {
    detail::ensure_correlation_id(res);
    if (!wired(d) || !d.ports.cancel)
        return send_unconfigured(res);
    const std::string id = req.matches[1].str();
    const auto session = admit(d, req, res, kCancelVerb, true, id);
    if (!session)
        return;
    const auto cancelled = d.ports.cancel(id, session->username, make_origin(d, req, *session));
    if (!cancelled)
        return send_token(res, cancelled.error());
    send_data(res, 200,
              {{"job_id", id},
               {"status", cancelled->status},
               {"reason", cancelled->reason},
               {"changed", cancelled->changed}});
}

} // namespace

Ports make_ports(FileSearchJobRunner* runner, FileSearchJobStore* store, ApprovalManager* approvals) {
    Ports p;
    if (runner != nullptr) {
        p.precheck = [runner](const FileSearchJobRunner::JobSpec& spec,
                              const std::vector<std::string>& agent_ids, bool confirm,
                              const std::string& creator) {
            return runner->precheck(spec, agent_ids, confirm, creator);
        };
        p.create = [runner](const FileSearchJobRunner::JobSpec& spec,
                            const std::vector<std::string>& agent_ids, bool confirm,
                            const std::string& creator, const std::string& approval_id,
                            const FileSearchJobRunner::Origin& origin) {
            return runner->create(spec, agent_ids, confirm, creator, approval_id, origin);
        };
        p.cancel = [runner](const std::string& job_id, const std::string& actor,
                            const FileSearchJobRunner::Origin& origin) {
            return runner->cancel(job_id, actor, origin);
        };
        p.results = [runner](const std::string& job_id, const std::string& actor,
                             const ForensicsVisibility& reader, const ResultsRequest& request,
                             ForensicsSurface surface, const FileSearchJobRunner::Origin& origin) {
            return runner->results(job_id, actor, reader, request, surface, origin);
        };
        p.view = [runner](const std::string& job_id, const std::string& actor) {
            return runner->view(job_id, actor);
        };
    }
    if (store != nullptr) {
        p.find_started = [store](const std::string& approval_id, const std::string& creator) {
            return store->get_job_by_approval(approval_id, creator);
        };
    }
    if (approvals != nullptr) {
        p.spend = [approvals](const std::string& approval_id, const std::string& consumed_by,
                              const ConsumePrecondition& precondition) {
            return approvals->consume_ticket(approval_id, consumed_by,
                                             ApprovalOrigin::kFileSearchJob, precondition);
        };
        p.pending_count_for = [approvals](const std::string& submitted_by) {
            return approvals->pending_count_for_checked(submitted_by);
        };
        p.mint = [approvals](const std::string& submitted_by, const std::string& subject) {
            return approvals->submit_typed(std::string(fsj::kApprovalDefinitionId), submitted_by,
                                           subject, "", ApprovalOrigin::kFileSearchJob);
        };
    }
    return p;
}

void register_file_search_job_routes(HttpRouteSink& sink, Deps deps) {
    const auto shared = std::make_shared<const Deps>(std::move(deps));
    sink.Post("/api/v1/file-search/jobs",
              [shared](const httplib::Request& req, httplib::Response& res) {
                  handle_create(*shared, req, res);
              });
    sink.Get(R"(/api/v1/file-search/jobs/([A-Za-z0-9_-]{1,128}))",
             [shared](const httplib::Request& req, httplib::Response& res) {
                 handle_status(*shared, req, res);
             });
    sink.Get(R"(/api/v1/file-search/jobs/([A-Za-z0-9_-]{1,128})/results)",
             [shared](const httplib::Request& req, httplib::Response& res) {
                 handle_results(*shared, req, res);
             });
    sink.Post(R"(/api/v1/file-search/jobs/([A-Za-z0-9_-]{1,128})/cancel)",
              [shared](const httplib::Request& req, httplib::Response& res) {
                  handle_cancel(*shared, req, res);
              });
}

} // namespace yuzu::server::file_search_job_routes
