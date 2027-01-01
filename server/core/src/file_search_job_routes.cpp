#include "file_search_job_routes.hpp"

#include "body_cap_policy.hpp" // resolve_body_cap (the pre-routing twin of the request's bounds)
#include "file_search_job_api.hpp"
#include "file_search_job_rules.hpp"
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

/// One increment per answer of the results read, at its three exits (see `handle_results`).
constexpr const char* kResultsMetric = "yuzu_file_search_job_results_total";
/// The job runner's counter of audit rows that did not persist; the create rows written here count
/// on it too.
constexpr const char* kAuditFailedMetric = "yuzu_file_search_job_audit_failed_total";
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

/// A later resolution of this request named `other`, not the principal it was gated as: one denied
/// row on the gated principal and 401 `principal_changed`.
void refuse_changed(const Deps::AuditFn& audit, const httplib::Request& req, httplib::Response& res,
                    const char* verb, const std::string& target_id, const std::string& other) {
    (void)detail::emit_behavioral_audit(audit, req, res, verb, "denied", kTargetType, target_id,
                                        "reason=principal_changed now=" + audit_token(other));
    res.status = 401;
    res.set_content(
        detail::a4_denial(res, 401, "the authenticated principal changed during the request",
                          {.remediation = "retry the request", .reason = "principal_changed"}),
        "application/json");
}

/// The request pin answers 401 to another account's credential before a comparison can see it
/// (`request_credential_pin.hpp`): this gives that exit the answer and row `refuse_changed` gives.
void refuse_pinned_out(const Deps::AuditFn& audit, const httplib::Request& req,
                       httplib::Response& res, const char* verb, const std::string& target_id) {
    const std::string& other = request_pin::refused_principal();
    if (res.status == 401 && !other.empty())
        refuse_changed(audit, req, res, verb, target_id, other);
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
    if (!d.perm_fn(req, res, "Execution", "Execute")) {
        refuse_pinned_out(audit_first, req, res, verb, target_id);
        return std::nullopt;
    }
    // The second resolution must name the SAME principal as the first: a request whose credentials
    // resolve to two principals was gated as one and would be attributed to the other. The row
    // names the first, the principal the request was gated as.
    const auto second = d.auth_fn(req, res);
    if (!second) {
        refuse_pinned_out(audit_first, req, res, verb, target_id);
        return std::nullopt;
    }
    if (second->username != first->username) {
        refuse_changed(audit_first, req, res, verb, target_id, second->username);
        return std::nullopt;
    }
    // The same-site refusal is labelled by the route's own verb.
    if (is_post && d.write_gate.refuse_cross_site(bind_audit(d, *second), req, res, verb))
        return std::nullopt;
    return *second;
}

// ---- the create sequence ----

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

/// How an audit row names a selector: the expression, bounded and neutralised, and its arm.
[[nodiscard]] std::string selector_text(const software_sync::Selector& sel) {
    return "scope=" + software_sync::audit_token(sel.expr) +
           " arm=" + std::string(dispatch_arm_label(sel.arm));
}

/// The end of a create row of a selector request; empty for one that names its devices by id.
[[nodiscard]] std::string selector_tail(const api::CreateRequest& rq) {
    return rq.selector ? " " + selector_text(*rq.selector) : std::string{};
}

/// The creator needs an approval and named none: ask for one. The per-account bound
/// is the same SOFT bound the other approval surfaces keep: the count is read, then the approval is
/// minted, and this adds no lock and no reservation between the two.
[[nodiscard]] StartOutcome mint_approval(const Ports& p, yuzu::MetricsRegistry* metrics,
                                         ApprovalRule rule, const api::CreateRequest& rq,
                                         const std::string& username, const CreateAudit& audit) {
    // A refusal of the mint: counted by its reason, and one row (`denied` for a bound, `failure`
    // for a fault).
    const auto refuse_mint = [&](const char* reason, std::string_view result,
                                 std::string_view cause = {}) {
        if (metrics != nullptr)
            metrics->counter(ie::kApprovalRefusedMetric, {{"reason", reason}}).increment();
        (void)audit(result, std::string("reason=") + reason + std::string(cause) + selector_tail(rq));
        return refused(reason);
    };
    const auto subject = p.precheck(rq.spec, rq.agent_ids, rq.confirm, username);
    if (!subject) {
        // Under `approval_always` this is the first judgment of the request, so a refusal for a
        // reason of the caller's own is evidenced here as `create` evidences it, by one `denied`
        // row. Under `role_or_approval`, `create` judged it moments ago and passed: a fault since.
        if (rule == ApprovalRule::approval_always && subject.error() != "unavailable")
            (void)audit("denied", "reason=" + subject.error() +
                                      " targets=" + std::to_string(rq.agent_ids.size()) +
                                      selector_tail(rq));
        return refused(subject.error());
    }
    const auto pending = p.pending_count_for(username);
    if (!pending)
        return refuse_mint(ie::kReasonApprovalUnavailable, "failure", " cause=pending_count_unreadable");
    if (*pending >= ie::kSubmitterPendingCap)
        return refuse_mint(ie::kReasonApprovalCapReached, "denied");
    // ADR-0033 section 9: no audit row, no mutation. The attempt is written before the mint, and a
    // row that does not persist mints nothing.
    if (!audit("attempted", "step=approval_mint targets=" + std::to_string(rq.agent_ids.size()) +
                                selector_tail(rq)))
        return refused("audit_unavailable");
    auto minted = p.mint(username, *subject);
    if (!minted) {
        if (minted.error().kind == SubmitFailure::kQueueFull)
            return refuse_mint(ie::kReasonApprovalQueueFull, "denied");
        return refuse_mint(ie::kReasonApprovalSubmitFailed, "failure");
    }
    // The outcome row reports what the mint did: set-and-proceed, its loss is flagged on the
    // response (`Sec-Audit-Failed`).
    (void)audit("pending", "approval=" + head_of(*minted) + " targets=" +
                               std::to_string(rq.agent_ids.size()) + selector_tail(rq));
    return {StartOutcome::Kind::pending_approval, std::move(*minted), {}};
}

/// The request names an approval. Nothing is spent for a request `create` would refuse for a reason
/// of its own, and a repeat of a request whose ticket already started a job answers that job. The
/// spend and the job insert are two stores and not one transaction: a request that spent the ticket
/// and then did not store a job is retried with the same ticket, which `create` proves from the
/// approval store's own cover and which one unique index keeps to one job.
[[nodiscard]] StartOutcome ticket_arm(const Ports& p, const api::CreateRequest& rq,
                                      const std::string& username,
                                      const FileSearchJobRunner::Origin& origin,
                                      const CreateAudit& audit) {
    const auto subject = p.precheck(rq.spec, rq.agent_ids, rq.confirm, username);
    if (subject) {
        const auto started = p.find_started(rq.approval_id, username);
        if (!started)
            return refused("unavailable"); // nothing is spent while the store cannot say
        if (*started && subject_of(**started) == *subject)
            return {StartOutcome::Kind::joined, (*started)->job_id, {}};
        // ADR-0033 section 9: the attempt is written before the spend, and a row that does not
        // persist spends nothing and creates nothing. A joined answer wrote no row.
        if (!audit("attempted",
                   "step=approval_spend approval=" + head_of(rq.approval_id) + selector_tail(rq)))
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

/// The create sequence for a request that names its devices by id.
[[nodiscard]] StartOutcome create_or_approve(const Ports& ports, yuzu::MetricsRegistry* metrics,
                                             ApprovalRule rule, const api::CreateRequest& rq,
                                             const std::string& username,
                                             const FileSearchJobRunner::Origin& origin,
                                             const CreateAudit& audit) {
    if (!rq.approval_id.empty())
        return ticket_arm(ports, rq, username, origin, audit);
    if (rule == ApprovalRule::role_or_approval) {
        auto made = ports.create(rq.spec, rq.agent_ids, rq.confirm, username, "", origin);
        if (made || made.error() != "creator_not_administrator")
            return from_create(std::move(made));
    }
    return mint_approval(ports, metrics, rule, rq, username, audit);
}

/// The devices a `scope` / `scope_expression` request names, or the refusal token. Runs before
/// anything is judged, minted or spent. An answer the server cannot give is `unavailable`, never
/// the fleet and never nobody.
[[nodiscard]] std::expected<std::vector<std::string>, std::string>
resolve_selector(const Ports& p, const auth::Session& session, const software_sync::Selector& sel) {
    const std::optional<bool> unfiltered = p.caller_unfiltered(session);
    const std::optional<bool> fleet_admin = p.fleet_admin(session);
    if (!unfiltered || !fleet_admin)
        return std::unexpected("unavailable");
    // A failed visibility read is never "sees no device": `caller_unfiltered` then has no answer
    // and the resolver aborts. The second ask guards an answer that changed between two reads, so
    // a refusal of all devices, or an empty set, is believed only while it stays the same.
    const auto visibility_held = [&] { return p.caller_unfiltered(session) == unfiltered; };
    // Who may name all devices is software sync's rule, decided before the fleet is read.
    if (software_sync::fleet_wide_denied(sel.arm, *unfiltered, *fleet_admin))
        return std::unexpected(visibility_held() ? "fleet_wide_required" : "unavailable");
    software_sync::Resolved out = p.resolve(session, sel);
    using Status = software_sync::Resolved::Status;
    if (sel.arm == DispatchArm::Scope && out.status == Status::InvalidScope)
        return std::unexpected("invalid_scope"); // the parser's own text is not echoed
    // One answer for a result set that is absent, another account's, failed or incomplete, so it
    // does not say whether the set exists.
    if (sel.arm == DispatchArm::Scope && out.status == Status::Aborted && out.abort_permanent)
        return std::unexpected("result_set_unusable");
    // A list that may be missing devices, or a resolver that disagrees about the caller's
    // visibility, is not a target set.
    if (out.status != Status::Ok || out.partial_list || out.caller_unfiltered != *unfiltered)
        return std::unexpected("unavailable");
    if (out.ids.empty() && !visibility_held())
        return std::unexpected("unavailable");
    return std::move(out.ids);
}

} // namespace

StartOutcome start(const Ports& ports, yuzu::MetricsRegistry* metrics, ApprovalRule rule,
                   const api::CreateRequest& rq, const auth::Session& session,
                   const FileSearchJobRunner::Origin& origin, const CreateAudit& audit) {
    // Every create row written from here is counted when it does not persist, on both surfaces.
    const CreateAudit counted = [&](std::string_view result, const std::string& detail_text) {
        const bool persisted = audit(result, detail_text);
        if (!persisted && metrics != nullptr)
            metrics->counter(kAuditFailedMetric).increment();
        return persisted;
    };
    if (!rq.selector)
        return create_or_approve(ports, metrics, rule, rq, session.username, origin, counted);
    auto ids = resolve_selector(ports, session, *rq.selector);
    if (!ids) {
        // A refusal of the selector is the caller's and leaves one `denied` row; a fault of the
        // server leaves none. An expression the scope ladder could not evaluate also has the
        // ladder's own rows (`resolve`).
        if (ids.error() != "unavailable")
            (void)counted("denied", "reason=" + ids.error() + " " + selector_text(*rq.selector));
        return refused(ids.error());
    }
    // From here a selector request is the id request of the devices it names: the same judgment,
    // approval subject and audit counts. Every create row of it also names the selector.
    api::CreateRequest named = rq;
    named.agent_ids = std::move(*ids);
    FileSearchJobRunner::Origin named_origin = origin;
    named_origin.target_selector = selector_text(*rq.selector);
    return create_or_approve(ports, metrics, rule, named, session.username, named_origin, counted);
}

FileSearchJobRunner::Origin make_origin(const Deps::EventForSessionFn& event_for_session,
                                        const httplib::Request& req, const auth::Session& session) {
    const std::string role = auth::role_to_string(auth::effective_role(session));
    AuditEvent ev = event_for_session(req, session, role, "", "", "", "");
    if (ev.user_agent.size() > kMaxUserAgentBytes)
        ev.user_agent.resize(kMaxUserAgentBytes);
    return {.principal_role = role,
            .source_ip = std::move(ev.source_ip),
            .user_agent = std::move(ev.user_agent),
            .session_id = std::move(ev.session_id),
            .principal_class = std::move(ev.principal_class),
            .target_selector = {}}; // `start` fills it for a selector request
}

void count_results(yuzu::MetricsRegistry* metrics, std::string_view result) {
    if (metrics != nullptr)
        metrics->counter(kResultsMetric, {{"result", std::string(result)}}).increment();
}

// ---- the handlers ----

namespace {

void handle_create(const Deps& d, const httplib::Request& req, httplib::Response& res) {
    detail::ensure_correlation_id(res);
    const Ports& p = d.ports;
    if (!wired(d) || !p.precheck || !p.create || !p.find_started || !p.spend || !p.pending_count_for ||
        !p.mint || !p.caller_unfiltered || !p.fleet_admin || !p.resolve)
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
    const FileSearchJobRunner::Origin origin = make_origin(d.event_for_session, req, *session);
    const Deps::AuditFn row_writer = bind_audit(d, *session);
    const CreateAudit audit = [&](std::string_view result, const std::string& detail_text) {
        return detail::emit_behavioral_audit(row_writer, req, res, kCreateVerb, std::string(result),
                                             kTargetType, "", detail_text);
    };
    const StartOutcome out = start(d.ports, d.metrics, ApprovalRule::role_or_approval, *parsed,
                                   *session, origin, audit);
    if (out.kind == StartOutcome::Kind::refused)
        return send_token(res, out.token);
    send_data(res, 202, api::start_json(out.kind, out.id));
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

void handle_results(const Deps& d, const httplib::Request& req, httplib::Response& res) {
    detail::ensure_correlation_id(res);
    if (!wired(d) || !d.fleet_read_fn || !d.ports.results) {
        count_results(d.metrics, "unavailable");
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
        count_results(d.metrics, "invalid_request");
        res.status = 400;
        res.set_content(detail::a4_denial(res, 400, query.error(), {.reason = "invalid_request"}),
                        "application/json");
        return;
    }
    // Response:Read, asked once: the gate writes its own refusal, and its device scope bounds the
    // rows the runner reads.
    const authz::FleetReadGate gate = d.fleet_read_fn(req, res, "Response", "Read");
    if (!gate.admitted) {
        refuse_pinned_out(bind_audit(d, *session), req, res, kResultsVerb, id);
        return;
    }
    const auto page = d.ports.results(id, session->username, gate.scope, *query, "rest",
                                      make_origin(d.event_for_session, req, *session));
    if (!page) {
        count_results(d.metrics, page.error());
        return send_token(res, page.error());
    }
    count_results(d.metrics, "served");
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
    const auto cancelled =
        d.ports.cancel(id, session->username, make_origin(d.event_for_session, req, *session));
    if (!cancelled)
        return send_token(res, cancelled.error());
    send_data(res, 200, api::cancel_json(id, *cancelled));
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
                             const authz::VisibleSet& devices, const ResultsRequest& request,
                             std::string_view surface, const FileSearchJobRunner::Origin& origin) {
            return runner->results(job_id, actor, devices, request, surface, origin);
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
