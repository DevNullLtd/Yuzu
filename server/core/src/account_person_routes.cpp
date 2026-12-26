/// @file account_person_routes.cpp
/// `/api/v1/account-persons` route registration - see account_person_routes.hpp for the gate and
/// audit contract. The store validates the principal and the person id and writes the audit row
/// of a change inside its transaction; this file is the REST transport only.

#include "account_person_routes.hpp"

#include "account_person_store.hpp"
#include "account_person_types.hpp"
#include "body_cap_policy.hpp"
#include "rbac_assignable_principal.hpp" // rbac_audit_target
#include "rest_a4_envelope_http.hpp"
#include "rest_admin_session_denials.hpp"
#include "rest_audit.hpp"

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include <charconv>
#include <mutex>
#include <string>
#include <utility>

namespace yuzu::server {

namespace {

static_assert(resolve_body_cap("PUT", "/api/v1/account-persons").max_body_bytes ==
                  kAccountPersonBodyMaxBytes,
              "body_cap_policy.hpp's /api/v1/account-persons row must mirror "
              "kAccountPersonBodyMaxBytes");
static_assert(resolve_body_cap("POST", "/api/v1/account-persons/clear").max_body_bytes ==
                  kAccountPersonBodyMaxBytes,
              "the clear POST must resolve to the same row");

constexpr std::int64_t kRetryAfterMs = 5000;
const std::string kTargetType = AccountPersonStore::kAuditTargetType;

std::string ok_json(nlohmann::json data) {
    nlohmann::json out;
    out["data"] = std::move(data);
    out["meta"] = nlohmann::json{{"api_version", "v1"}};
    return out.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

void set_private_no_store(httplib::Response& res) {
    res.set_header("Cache-Control", "no-store, private");
    res.set_header("Vary", "Authorization, Cookie, X-Yuzu-Token");
}

void rest_error(httplib::Response& res, int status, const std::string& message,
                bool retryable = false, const std::string& remediation = {}) {
    res.status = status;
    detail::A4ErrorOpts opts;
    if (retryable)
        opts.retry_after_ms = kRetryAfterMs;
    opts.remediation = remediation;
    res.set_content(detail::a4_error(res, message, opts), "application/json");
}

std::once_flag g_unwired_logged;

void unwired(httplib::Response& res) {
    std::call_once(g_unwired_logged, [] {
        spdlog::error("account person routes: a dependency or the store is unwired - every "
                      "route answers 503");
    });
    rest_error(res, 503, "service unavailable");
}

/// The store's refusal as the A4 envelope, and the audit result it is recorded under.
void write_error(httplib::Response& res, MappingWriteError e) {
    switch (e) {
    case MappingWriteError::kInvalidPrincipal:
        rest_error(res, 400,
                   "principal is not a mappable account: a local username, or an oidc: or saml: "
                   "principal id",
                   false, "fix the parameter principal");
        return;
    case MappingWriteError::kInvalidPerson:
        rest_error(res, 400,
                   "person_id must be 1 to 128 bytes of letters, digits and . _ @ + : -", false,
                   "fix the parameter person_id");
        return;
    case MappingWriteError::kStoreUnavailable:
        // The store cannot tell a failure before the COMMIT from a COMMIT whose answer was lost
        // after it took effect, so the outcome is unknown, never "nothing was changed".
        rest_error(res, 503,
                   "the person mapping store was unavailable; the change may or may not have "
                   "been applied",
                   true,
                   "read GET /api/v1/account-persons to confirm, then repeat the request if the "
                   "change is not there; repeating a call that already landed changes nothing");
        return;
    case MappingWriteError::kStoreUnavailableNoChange:
        // Certain: no COMMIT was asked for (no connection, or a statement failed), so the
        // transaction was rolled back and nothing was changed.
        rest_error(res, 503, "the person mapping store was unavailable; nothing was changed",
                   true, "retry the request once the store is available");
        return;
    case MappingWriteError::kAuditFailed:
        // Certain: the audit row is written inside the transaction, and a failed row rolls the
        // change back before any COMMIT is sent.
        rest_error(res, 503, "audit log unavailable; nothing was changed", true,
                   "retry once the audit log is available");
        return;
    }
}

[[nodiscard]] const char* write_error_result(MappingWriteError e) {
    return (e == MappingWriteError::kInvalidPrincipal || e == MappingWriteError::kInvalidPerson)
               ? "denied"
               : "failure";
}

/// A strict body: an object whose keys are exactly `required` (each a string). Returns the
/// refusal text, or "" when the body is acceptable.
[[nodiscard]] std::string check_body(const nlohmann::json& body,
                                     std::initializer_list<const char*> required) {
    if (!body.is_object())
        return "the body must be a JSON object";
    for (const auto* key : required) {
        const auto it = body.find(key);
        if (it == body.end())
            return std::string("missing field ") + key;
        if (!it->is_string())
            return std::string("field ") + key + " must be a string";
    }
    for (const auto& [key, _] : body.items()) {
        bool known = false;
        for (const auto* r : required)
            known = known || key == r;
        if (!known)
            return "unknown field in the body";
    }
    return {};
}

} // namespace

void AccountPersonRoutes::register_routes(httplib::Server& svr, Deps deps) {
    HttplibRouteSink sink(svr);
    register_routes(sink, std::move(deps));
}

void AccountPersonRoutes::register_routes(HttpRouteSink& sink, Deps deps) {
    deps_ = std::move(deps);

    // The shared prelude: authentication, the credential-class refusals, the durable
    // administrator, then (writes) step-up and the same-site rule. Returns the session when the
    // request may proceed; otherwise the answer is already written.
    // A write's handler then runs MFA step-up and the same-site rule itself (the step-up label is
    // a literal at the call, as test_step_up_route_inventory.cpp's scan requires).
    const auto gate = [this](const httplib::Request& req, httplib::Response& res, bool is_write,
                             const std::string& verb) -> std::optional<auth::Session> {
        (void)detail::ensure_correlation_id(res);
        set_private_no_store(res);
        if (!deps_.auth_fn || !deps_.admin_fn || !deps_.audit_event_fn ||
            (is_write && !deps_.step_up_fn) || deps_.store == nullptr ||
            !deps_.store->is_open()) {
            unwired(res);
            return std::nullopt;
        }
        auto session = deps_.auth_fn(req, res);
        if (!session)
            return std::nullopt;
        const std::string target_id = is_write ? "account" : "all";
        if (detail::deny_service_scoped_token(
                *session, req, res, deps_.audit_fn, deps_.service_scope_denied_fn, verb,
                kTargetType, "service-scoped token blocked from the person mapping",
                "service-scoped tokens cannot read or change the person mapping", target_id, ""))
            return std::nullopt;
        if (detail::deny_engine_session(*session, req, res, deps_.audit_fn, verb.c_str(),
                                        kTargetType.c_str(), target_id.c_str()))
            return std::nullopt;
        if (detail::deny_mcp_token_session(
                *session, req, res, deps_.audit_fn, verb.c_str(), kTargetType.c_str(),
                "list_account_persons/set_account_person/clear_account_person",
                target_id.c_str()))
            return std::nullopt;
        const auto decision = deps_.admin_fn(*session, is_write);
        if (decision.outcome != revocation_source::AdminDecision::Outcome::kAdmin) {
            const bool unavailable =
                decision.outcome == revocation_source::AdminDecision::Outcome::kUnavailable;
            if (unavailable)
                spdlog::warn("{}: {} (user={})", verb, decision.audit_reason, session->username);
            (void)detail::emit_behavioral_audit(deps_.audit_fn, req, res, verb, "denied",
                                                kTargetType, target_id, decision.audit_reason);
            if (unavailable)
                rest_error(res, 503, decision.message, true);
            else
                rest_error(res, 403, decision.message);
            return std::nullopt;
        }
        return session;
    };

    const auto parse_body = [this](const httplib::Request& req, httplib::Response& res,
                                   const std::string& verb,
                                   std::initializer_list<const char*> required,
                                   nlohmann::json& out) -> bool {
        if (req.body.size() > kAccountPersonBodyMaxBytes) {
            rest_error(res, 413, "request body too large");
            return false;
        }
        out = nlohmann::json::parse(req.body, nullptr, /*allow_exceptions=*/false);
        std::string why = out.is_discarded() ? std::string("body is not valid JSON")
                                             : check_body(out, required);
        if (why.empty())
            return true;
        (void)detail::emit_behavioral_audit(deps_.audit_fn, req, res, verb, "denied", kTargetType,
                                            "account", "invalid request: " + why);
        rest_error(res, 400, why);
        return false;
    };

    // Run one write and answer it. The store writes the success row in its transaction.
    const auto answer_write =
        [this](const httplib::Request& req, httplib::Response& res, const auth::Session& session,
               const std::string& verb, const std::string& principal,
               const std::optional<std::string>& person) {
            const auto tmpl = deps_.audit_event_fn(
                req, session, auth::role_to_string(auth::effective_role(session)), verb, "success",
                kTargetType, rbac_audit_target(principal));
            auto done = person ? deps_.store->set_person(principal, *person, tmpl)
                               : deps_.store->clear_person(principal, tmpl);
            if (!done) {
                (void)detail::emit_behavioral_audit(
                    deps_.audit_fn, req, res, verb, write_error_result(done.error()), kTargetType,
                    rbac_audit_target(principal), mapping_write_refusal_detail(done.error()));
                write_error(res, done.error());
                return;
            }
            res.set_content(ok_json(account_person_write_json(*done)), "application/json");
        };

    // -- GET /api/v1/account-persons?limit=N
    sink.Get("/api/v1/account-persons", [this, gate](const httplib::Request& req,
                                                      httplib::Response& res) {
        const auto cid = detail::ensure_correlation_id(res);
        const std::string verb(kListAction);
        auto session = gate(req, res, false, verb);
        if (!session)
            return;
        std::size_t limit = kAccountPersonListDefaultLimit;
        if (req.has_param("limit")) {
            const auto raw = req.get_param_value("limit");
            std::size_t v = 0;
            const auto [p, ec] = std::from_chars(raw.data(), raw.data() + raw.size(), v);
            if (raw.empty() || ec != std::errc{} || p != raw.data() + raw.size() || v == 0 ||
                v > kAccountPersonListMaxLimit) {
                (void)detail::emit_behavioral_audit(deps_.audit_fn, req, res, verb, "denied",
                                                    kTargetType, "all",
                                                    "invalid request: bad limit");
                rest_error(res, 400, "limit must be an integer from 1 to 1000", false,
                           "fix the parameter limit");
                return;
            }
            limit = v;
        }
        auto list = deps_.store->list(limit);
        if (!list) {
            (void)detail::emit_behavioral_audit(deps_.audit_fn, req, res, verb, "failure",
                                                kTargetType, "all",
                                                "cid=" + cid + "; the mapping could not be read");
            rest_error(res, 503, "the person mapping could not be read", true);
            return;
        }
        if (!detail::emit_behavioral_audit(
                deps_.audit_fn, req, res, verb, "success", kTargetType, "all",
                "cid=" + cid + "; count=" + std::to_string(list->entries.size()) +
                    (list->truncated ? "; truncated" : ""))) {
            rest_error(res, 503, "audit log unavailable; the mapping was not returned", true,
                       "retry once the audit log is available");
            return;
        }
        res.set_content(ok_json(account_person_list_json(*list)), "application/json");
    });

    // -- PUT /api/v1/account-persons {principal, person_id}
    sink.Put("/api/v1/account-persons", [this, gate, parse_body, answer_write](
                                             const httplib::Request& req,
                                             httplib::Response& res) {
        const std::string verb(AccountPersonStore::kSetAction);
        auto session = gate(req, res, true, verb);
        if (!session)
            return;
        // The label is the kStepUpPolicy row's, byte for byte.
        if (!deps_.step_up_fn(req, res, *session, "PUT /api/v1/account-persons"))
            return;
        if (deps_.write_gate.refuse_cross_site(deps_.audit_fn, req, res, verb))
            return;
        nlohmann::json body;
        if (!parse_body(req, res, verb, {"principal", "person_id"}, body))
            return;
        answer_write(req, res, *session, verb, body["principal"].get<std::string>(),
                     body["person_id"].get<std::string>());
    });

    // -- POST /api/v1/account-persons/clear {principal}
    sink.Post("/api/v1/account-persons/clear", [this, gate, parse_body, answer_write](
                                                   const httplib::Request& req,
                                                   httplib::Response& res) {
        const std::string verb(AccountPersonStore::kClearAction);
        auto session = gate(req, res, true, verb);
        if (!session)
            return;
        if (!deps_.step_up_fn(req, res, *session, "POST /api/v1/account-persons/clear"))
            return;
        if (deps_.write_gate.refuse_cross_site(deps_.audit_fn, req, res, verb))
            return;
        nlohmann::json body;
        if (!parse_body(req, res, verb, {"principal"}, body))
            return;
        answer_write(req, res, *session, verb, body["principal"].get<std::string>(),
                     std::nullopt);
    });
}

} // namespace yuzu::server
