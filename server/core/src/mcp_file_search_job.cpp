#include "mcp_file_search_job.hpp"

#include "file_search_job_api.hpp"
#include "file_search_job_rules.hpp"
#include "mcp_jsonrpc.hpp"          // kInvalidParams / kInternalError / kPermissionDenied / kTierDenied
#include "mcp_policy.hpp"           // tier_allows, requires_approval
#include "model_param_helpers.hpp"  // Params
#include "rest_audit.hpp"           // detail::try_persist_audit
#include "web_utils.hpp"            // audit_token

#include <yuzu/log_token.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <exception>
#include <expected>
#include <initializer_list>
#include <utility>

namespace yuzu::server::mcp::file_search_job_tools {

int rpc_code_for(int http) noexcept {
    switch (http) {
    case 400:
    case 404:
        return kInvalidParams;
    case 401:
    case 403:
        return kPermissionDenied;
    case 429: // approval_cap_reached: -32004 on every tool that mints an approval
        return kTierDenied;
    default:
        return kInternalError;
    }
}

namespace {

namespace api = file_search_job_api;
namespace fsj = file_search_job;
namespace routes = file_search_job_routes;

// The largest create arguments, in the JSON-RPC envelope, fit the /mcp/ body cap: the bound
// file_search_job_api.hpp holds for the REST body, with room for the envelope.
static_assert(api::kMaxJobTargets * (auth::kMaxAgentIdLength + 3) + fsj::kMaxRootBytes +
                      fsj::kMaxPatternBytes + fsj::kMaxApprovalIdBytes + 2048 <
                  kMcpMaxRequestBodyBytes,
              "a create of the most ids must fit the MCP body cap");

// ---- answers ----

[[nodiscard]] Answer served(nlohmann::json data) {
    return {.ok = true, .data = std::move(data)};
}

/// One refusal, as the table says.
[[nodiscard]] Answer refusal(std::string_view token) {
    const api::Refusal& r = api::refusal_for(token);
    return {.code = rpc_code_for(r.http),
            .message = std::string(r.message),
            .reason = std::string(r.token),
            .retry_after_ms = r.retryable ? api::kRetryAfterMs : -1,
            .audit_ok = !r.audit_failed};
}

[[nodiscard]] Answer invalid(std::string message) {
    return {.code = kInvalidParams, .message = std::move(message), .reason = "invalid_request"};
}

/// A missing dependency is a wiring defect: no retry hint, as on the routes.
[[nodiscard]] Answer unwired() {
    Answer a = refusal("unavailable");
    a.retry_after_ms = -1;
    return a;
}

// ---- the rows ----

/// The `file_search_job.*` rows of one call, bound to the gated session. `ok` falls to false once a
/// row does not persist.
class Rows {
public:
    Rows(const Deps& d, const Caller& c) : d_(d), c_(c) {}

    bool write(const char* verb, std::string_view result, const std::string& target_id,
               const std::string& detail_text) {
        const routes::Deps::AuditFn bound =
            [this](const httplib::Request& req, const std::string& action,
                   const std::string& outcome, const std::string& type, const std::string& id,
                   const std::string& text) {
                return d_.audit_as_session(req, c_.session,
                                           auth::role_to_string(auth::effective_role(c_.session)),
                                           action, outcome, type, id, text);
            };
        const bool persisted = yuzu::server::detail::try_persist_audit(
            bound, c_.request, verb, std::string(result), routes::kTargetType, target_id,
            detail_text);
        ok = ok && persisted;
        return persisted;
    }

    bool ok{true};

private:
    const Deps& d_;
    const Caller& c_;
};

// ---- the gate ----

/// The dependencies every call needs; each sequence adds the ports it calls.
[[nodiscard]] bool wired(const Deps& d, const Caller& c) {
    return d.audit_as_session && d.event_for_session && c.perm && c.resolve_again;
}

/// The gate after `wired`. false: `out` holds the refusal, or is empty because a callback has
/// written the response. `target_id` is a job id or empty, never other caller text.
[[nodiscard]] bool admit(const Caller& c, Rows& rows, const char* verb,
                         const std::string& target_id, std::optional<Answer>& out) {
    if (c.session.is_engine()) {
        rows.write(verb, "denied", target_id, "engine_session_denied");
        out = Answer{.code = kPermissionDenied,
                     .message = "engine principals cannot access this tool",
                     .reason = "engine_session_denied"};
        return false;
    }
    if (!tier_allows(c.tier, "Execution", "Execute")) {
        out = Answer{.code = kTierDenied, .message = "MCP tier does not allow this operation"};
        return false;
    }
    if (!c.perm("Execution", "Execute"))
        return false;
    // The second resolution must name the SAME principal: credentials that resolve to two
    // principals were gated as one and would be attributed to the other.
    const auto second = c.resolve_again();
    if (!second)
        return false;
    if (second->username != c.session.username) {
        rows.write(verb, "denied", target_id,
                   "reason=principal_changed now=" + audit_token(second->username));
        out = Answer{.code = kPermissionDenied,
                     .message = "the authenticated principal changed during the request",
                     .reason = "principal_changed"};
        return false;
    }
    return true;
}

// ---- arguments ----

/// Text that cannot be written back as JSON is refused before anything reads it.
[[nodiscard]] bool is_utf8(const nlohmann::json& args) {
    try {
        static_cast<void>(args.dump());
        return true;
    } catch (const nlohmann::json::type_error&) {
        return false;
    }
}

/// The `job_id` argument when it is a job id, else empty: what a row of this call may name.
[[nodiscard]] std::string job_id_of(const nlohmann::json& args) {
    const auto it = args.find("job_id");
    if (it == args.end() || !it->is_string() ||
        !fsj::is_valid_job_id(it->get_ref<const std::string&>()))
        return {};
    return it->get<std::string>();
}

/// The job id of a call whose arguments are `job_id` and the names in `more`, or the refusal
/// message.
[[nodiscard]] std::expected<std::string, std::string>
job_arguments(const nlohmann::json& args, std::initializer_list<std::string_view> more) {
    if (!args.is_object() || !is_utf8(args))
        return std::unexpected("arguments must be a JSON object of valid UTF-8");
    for (const auto& item : args.items()) {
        const std::string_view key = item.key();
        if (key != "job_id" && std::ranges::find(more, key) == more.end())
            return std::unexpected("unknown argument " +
                                   ::yuzu::log_token(key.substr(0, api::kMaxEchoedKeyBytes)));
    }
    std::string id = job_id_of(args);
    if (id.empty())
        return std::unexpected("job_id must be 1 to 128 characters of A-Z a-z 0-9 _ -");
    return id;
}

/// Runs one sequence. A port or callback that throws leaves a `failure` row and an internal error,
/// and the answer carries whether every row of the call persisted.
template <class Body>
[[nodiscard]] std::optional<Answer> guarded(const Deps& d, const Caller& c, const char* verb,
                                            const std::string& target_id, Body&& body) {
    Rows rows{d, c};
    std::optional<Answer> out;
    const auto failed = [&](const char* what) {
        spdlog::warn("mcp file search job verb={} threw: {}", verb, what);
        rows.write(verb, "failure", target_id, "reason=exception");
        out = refusal("internal_error");
    };
    try {
        out = body(rows);
    } catch (const std::exception& e) {
        failed(e.what());
    } catch (...) {
        failed("non-std exception");
    }
    if (out)
        out->audit_ok = out->audit_ok && rows.ok;
    return out;
}

} // namespace

// ---- the sequences ----

std::optional<Answer> create(const Deps& d, const Caller& c, const nlohmann::json& args) {
    return guarded(d, c, routes::kCreateVerb, "", [&](Rows& rows) -> std::optional<Answer> {
        const routes::Ports& p = d.ports;
        if (!wired(d, c) || !p.precheck || !p.create || !p.find_started || !p.spend ||
            !p.pending_count_for || !p.mint || !p.caller_unfiltered || !p.fleet_admin || !p.resolve)
            return unwired();
        std::optional<Answer> out;
        if (!admit(c, rows, routes::kCreateVerb, "", out))
            return out;
        if (!is_utf8(args))
            return invalid("arguments must be a JSON object of valid UTF-8");
        const auto parsed = api::parse_create_request(args);
        if (!parsed)
            return invalid(parsed.error());
        const routes::CreateAudit audit = [&](std::string_view result,
                                              const std::string& detail_text) {
            return rows.write(routes::kCreateVerb, result, "", detail_text);
        };
        const auto rule = requires_approval(c.tier, "Execution", "Execute")
                              ? routes::ApprovalRule::approval_always
                              : routes::ApprovalRule::role_or_approval;
        const routes::StartOutcome started = routes::start(
            p, d.metrics, rule, *parsed, c.session,
            routes::make_origin(d.event_for_session, c.request, c.session), audit);
        if (started.kind == routes::StartOutcome::Kind::refused)
            return refusal(started.token);
        return served(api::start_json(started.kind, started.id));
    });
}

std::optional<Answer> status(const Deps& d, const Caller& c, const nlohmann::json& args) {
    const std::string target = job_id_of(args);
    return guarded(d, c, routes::kViewVerb, target, [&](Rows& rows) -> std::optional<Answer> {
        if (!wired(d, c) || !d.ports.view)
            return unwired();
        std::optional<Answer> out;
        if (!admit(c, rows, routes::kViewVerb, target, out))
            return out;
        const auto id = job_arguments(args, {});
        if (!id)
            return invalid(id.error());
        // A read writes no file_search_job.* row (mcp_server.cpp writes its mcp.<tool> row). The
        // reader's own lookup decides who may see the job.
        const auto view = d.ports.view(*id, c.session.username);
        if (!view)
            return refusal(view.error());
        return served(api::status_json(*view));
    });
}

std::optional<Answer> results(const Deps& d, const Caller& c, const nlohmann::json& args) {
    const std::string target = job_id_of(args);
    return guarded(d, c, routes::kResultsVerb, target, [&](Rows& rows) -> std::optional<Answer> {
        if (!wired(d, c) || !c.response_scope || !d.ports.results) {
            routes::count_results(d.metrics, "unavailable");
            return unwired();
        }
        // A refusal of the gate is shared with the other tools and counts nothing here.
        std::optional<Answer> out;
        if (!admit(c, rows, routes::kResultsVerb, target, out))
            return out;
        const auto refuse_request = [&](std::string message) {
            routes::count_results(d.metrics, "invalid_request");
            return invalid(std::move(message));
        };
        const auto id = job_arguments(args, {api::kResultsLimitParam, api::kResultsCursorParam});
        if (!id)
            return refuse_request(id.error());
        model_detail::Params params;
        if (const auto it = args.find("limit"); it != args.end())
            params.emplace(std::string(api::kResultsLimitParam), it->dump());
        if (const auto it = args.find("cursor"); it != args.end())
            params.emplace(std::string(api::kResultsCursorParam),
                           it->is_string() ? it->get<std::string>() : it->dump());
        auto query = api::parse_results_query(params);
        if (!query)
            return refuse_request(query.error());
        query->page_bytes = fsj::kMcpResultsPageBytes;
        // Response:Read, asked once: a gate refusal has written the response, and its device
        // scope bounds the rows the runner reads.
        const authz::FleetReadGate gate = c.response_scope();
        if (!gate.admitted)
            return std::nullopt;
        const auto page =
            d.ports.results(*id, c.session.username, gate.scope, *query, "mcp",
                            routes::make_origin(d.event_for_session, c.request, c.session));
        if (!page) {
            routes::count_results(d.metrics, page.error());
            return refusal(page.error());
        }
        routes::count_results(d.metrics, "served");
        return served(api::results_json(*id, page->entries, page->more));
    });
}

std::optional<Answer> cancel(const Deps& d, const Caller& c, const nlohmann::json& args) {
    const std::string target = job_id_of(args);
    return guarded(d, c, routes::kCancelVerb, target, [&](Rows& rows) -> std::optional<Answer> {
        if (!wired(d, c) || !d.ports.cancel)
            return unwired();
        std::optional<Answer> out;
        if (!admit(c, rows, routes::kCancelVerb, target, out))
            return out;
        const auto id = job_arguments(args, {});
        if (!id)
            return invalid(id.error());
        const auto cancelled = d.ports.cancel(
            *id, c.session.username, routes::make_origin(d.event_for_session, c.request, c.session));
        if (!cancelled)
            return refusal(cancelled.error());
        return served(api::cancel_json(*id, *cancelled));
    });
}

} // namespace yuzu::server::mcp::file_search_job_tools
