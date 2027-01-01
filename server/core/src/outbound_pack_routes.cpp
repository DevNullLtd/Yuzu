/// @file outbound_pack_routes.cpp
/// `/api/v1/outbound/packs` route registration - see outbound_pack_routes.hpp for the gate order.

#include "outbound_pack_routes.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <exception>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>
#include <yuzu/log_token.hpp>

#include "body_cap_policy.hpp" // the pre-routing twin of the two import limits
#include "rest_a4_envelope_http.hpp"
#include "rest_admin_session_denials.hpp"
#include "rest_audit.hpp"

namespace yuzu::server {

namespace {

namespace ob = outbound;

static_assert(resolve_body_cap("POST", "/api/v1/outbound/packs").max_body_bytes ==
                  ob::kMaxImportBytes,
              "body_cap_policy.hpp's /api/v1/outbound/packs row must mirror "
              "outbound::kMaxImportBytes");
static_assert(resolve_body_cap("POST", "/api/v1/outbound/packs").max_json_values ==
                  ob::kMaxImportJsonValues,
              "body_cap_policy.hpp's /api/v1/outbound/packs row must mirror "
              "outbound::kMaxImportJsonValues");

constexpr std::int64_t kRetryAfterMs = 5000;
const std::string kTargetType{ob::kPackTargetType};

// Per-caller, never cached by a shared cache, keyed by any private one on every credential.
void prepare(httplib::Response& res) {
    res.set_header("Cache-Control", "no-store, private");
    res.set_header("Vary", "Authorization, Cookie, X-Yuzu-Token");
    (void)detail::ensure_correlation_id(res);
}

std::string ok_json(nlohmann::json data) {
    nlohmann::json out;
    out["data"] = std::move(data);
    out["meta"] = nlohmann::json{{"api_version", "v1"}};
    return out.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

/// The A4 error of a read: its status, its message and its closed reason; a retryable one carries
/// the fixed retry time in the body.
void read_error(httplib::Response& res, ob::PackReadError error) {
    const auto refusal = ob::pack_read_refusal_of(error);
    res.status = refusal.status;
    detail::A4ErrorOpts opts;
    if (refusal.retryable)
        opts.retry_after_ms = kRetryAfterMs;
    opts.reason = ob::pack_read_error_name(error);
    res.set_content(detail::a4_error(res, refusal.message, opts), "application/json");
}

/// The id a path names, or nullopt for 0 and for digits that do not fit.
std::optional<std::int64_t> parse_id(std::string_view digits) {
    std::int64_t id = 0;
    const auto [end, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), id);
    if (ec != std::errc{} || end != digits.data() + digits.size() || id < 1)
        return std::nullopt;
    return id;
}

/// An import's A4 error with its closed reason.
void import_error(httplib::Response& res, int status, std::string_view message, bool retryable,
                  std::string_view remediation, std::string_view reason) {
    res.status = status;
    detail::A4ErrorOpts opts;
    if (retryable)
        opts.retry_after_ms = kRetryAfterMs;
    opts.remediation = remediation;
    opts.reason = reason;
    res.set_content(detail::a4_error(res, message, opts), "application/json");
}

/// A 503 that stored nothing. Every such answer that this handler writes says the same: this
/// request stored nothing, and an earlier one with the same file may have.
void nothing_stored(httplib::Response& res, std::string_view what, bool retryable,
                    std::string_view reason) {
    import_error(res, 503, std::string{what} + "; " + std::string{ob::kStoredNothingNote},
                 retryable, ob::kSendSameFileAgain, reason);
}

/// The refusal's text. A digest mismatch and a clash carry their digests here, as the envelope has
/// no field for them; the parser's refusal carries its code, and its place when it has one. Nothing
/// of the file's content.
std::string import_message(const ob::PackImportFault& fault) {
    std::string out{ob::pack_import_refusal_of(fault.code).message};
    if (fault.code == ob::PackImportError::DigestMismatch)
        out += " (sha256 given " + fault.stated_digest + ", sha256 of the body " +
               fault.actual_digest + ")";
    else if (fault.code == ob::PackImportError::VersionExists)
        out += " (stored sha256 " + fault.stored_digest + ")";
    else if (fault.code == ob::PackImportError::InvalidPack) {
        out += " (" + fault.pack_fault;
        if (!fault.where.empty())
            out += " at " + fault.where;
        out += ")";
    }
    return out;
}

/// Is the Content-Type one of the two the import takes? Parameters after ';' are ignored.
bool is_pack_media_type(std::string_view header) {
    std::string type{header.substr(0, header.find(';'))};
    std::erase_if(type, [](char c) { return c == ' ' || c == '\t'; });
    std::ranges::transform(type, type.begin(), [](char c) {
        return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    });
    return type == "application/octet-stream" || type == "application/json";
}

/// Every value the query gave for `key`.
std::vector<std::string> query_values(const httplib::Request& req, const std::string& key) {
    std::vector<std::string> out;
    const auto [first, last] = req.params.equal_range(key);
    for (auto it = first; it != last; ++it)
        out.push_back(it->second);
    return out;
}

} // namespace

void OutboundPackRoutes::register_routes(httplib::Server& svr, Deps deps) {
    HttplibRouteSink sink(svr);
    register_routes(sink, std::move(deps));
}

void OutboundPackRoutes::register_routes(HttpRouteSink& sink, Deps deps) {
    deps_ = std::move(deps);

    // The gates, in the order of the header. False = the call is answered.
    const auto gate = [this](const httplib::Request& req, httplib::Response& res) {
        prepare(res);
        if (!deps_.auth_fn || !deps_.perm_fn || !deps_.reads.list || !deps_.reads.get) {
            res.status = 503; // a wiring fault lasts until a restart
            res.set_content(detail::a4_error(res, "service unavailable"), "application/json");
            return false;
        }
        return deps_.auth_fn(req, res).has_value() && deps_.perm_fn(req, res, kTargetType, "Read");
    };

    // One version: its view, or its exact bytes. The bytes are never served for a damaged version:
    // the read has checked the digest, and the view then checks the stored columns and the
    // definition rows against the pack.
    const auto one = [this, gate](const httplib::Request& req, httplib::Response& res,
                                  bool content) {
        if (!gate(req, res))
            return;
        const auto id = parse_id(req.matches[1].str());
        if (!id) {
            read_error(res, ob::PackReadError::NotFound);
            return;
        }
        const auto found = deps_.reads.get(*id);
        if (!found) {
            read_error(res, found.error());
            return;
        }
        const auto view = ob::pack_view(*found, ob::PackAudience::Rest);
        if (!view) {
            read_error(res, view.error());
            return;
        }
        if (!content) {
            res.set_content(ok_json(*view), "application/json");
            return;
        }
        res.set_header("Content-Disposition",
                       "attachment; filename=\"outbound-pack-" + std::to_string(*id) + ".json\"");
        res.set_header("X-Content-Type-Options", "nosniff");
        res.set_content(found->content, "application/octet-stream");
    };

    // The import: the gates of the header, the checks, the attempted row, the store, the result.
    sink.Post("/api/v1/outbound/packs", [this](const httplib::Request& req,
                                               httplib::Response& res) {
        prepare(res);
        const auto cid = detail::ensure_correlation_id(res);
        const std::string action{ob::kPackImportAction};
        const std::string target = "new";
        if (!deps_.auth_fn || !deps_.perm_fn || !deps_.audit_fn || !deps_.admin_fn ||
            !deps_.import_fn) {
            // A wiring fault lasts until a restart: no retry time.
            nothing_stored(res, "service unavailable", false, {});
            return;
        }
        const auto session = deps_.auth_fn(req, res);
        if (!session)
            return;
        if (detail::deny_service_scoped_token(
                *session, req, res, deps_.audit_fn, deps_.service_scope_denied_fn, action,
                kTargetType, "service-scoped token blocked from importing a request pack",
                "service-scoped tokens cannot import request packs", target, ""))
            return;
        if (detail::deny_engine_session(*session, req, res, deps_.audit_fn, action.c_str(),
                                        kTargetType.c_str(), target.c_str()))
            return;
        if (detail::deny_mcp_token_session(
                *session, req, res, deps_.audit_fn, action.c_str(), kTargetType.c_str(), "",
                target.c_str(),
                "MCP tokens cannot import request packs, and no MCP tool does; an "
                "administrator's REST session or plain API token can"))
            return;
        if (!deps_.perm_fn(req, res, kTargetType, "Write"))
            return; // the gate wrote 401/403/503 and its own denial row
        // The administrator decision, asked twice: here, and again after the checks, so a
        // demotion applied meanwhile (on this or another replica) stores nothing. True = refused.
        const auto admin_refused = [this, &req, &res, &session, &action, &target]() {
            const auto decision = deps_.admin_fn(*session, /*is_write=*/true);
            if (decision.outcome == revocation_source::AdminDecision::Outcome::kAdmin)
                return false;
            const bool unavailable =
                decision.outcome == revocation_source::AdminDecision::Outcome::kUnavailable;
            if (unavailable)
                spdlog::warn("{}: {} (user={})", action, decision.audit_reason,
                             ::yuzu::log_token(session->username));
            (void)detail::emit_behavioral_audit(deps_.audit_fn, req, res, action, "denied",
                                                kTargetType, target, decision.audit_reason);
            if (unavailable)
                nothing_stored(res, decision.message, true, "administrator_unavailable");
            else
                import_error(res, 403, decision.message, false,
                             "the account needs the Administrator role granted to it directly, "
                             "not through a group or an elevation; a SAML account cannot "
                             "import, and an OIDC account can only while RBAC is on",
                             "not_administrator");
            return true;
        };
        if (admin_refused())
            return;
        if (deps_.write_gate.refuse_cross_site(deps_.audit_fn, req, res, action))
            return;
        if (deps_.step_up_fn &&
            !deps_.step_up_fn(req, res, *session, "POST /api/v1/outbound/packs"))
            return;
        // A refusal: one row, then the A4 error. The result is `denied` for a caller's fault.
        const auto refuse = [this, &req, &res, &action, &target,
                             &cid](const ob::PackImportFault& fault) {
            const auto r = ob::pack_import_refusal_of(fault.code);
            (void)detail::emit_behavioral_audit(
                deps_.audit_fn, req, res, action, r.caller_fault ? "denied" : "failure",
                kTargetType, target, "cid=" + cid + " " + ob::pack_import_refusal_detail(fault));
            import_error(res, r.status, import_message(fault), r.retryable, r.remediation,
                         ob::pack_import_error_name(fault.code));
        };
        if (!is_pack_media_type(req.get_header_value("Content-Type"))) {
            refuse(ob::PackImportFault{ob::PackImportError::UnsupportedMediaType});
            return;
        }
        const auto sha256 = query_values(req, "sha256");
        const auto origin = query_values(req, "origin");
        const auto checked = ob::check_pack_import(req.body, sha256, origin);
        if (!checked) {
            refuse(checked.error());
            return;
        }
        if (admin_refused())
            return;
        if (!detail::audit_attempted(deps_.audit_fn, req, res, action, kTargetType, target,
                                     "cid=" + cid + " " +
                                         ob::pack_import_attempt_detail(*checked))) {
            // The helper answered 503 and set Sec-Audit-Failed; the answer says what the others
            // say.
            nothing_stored(res, "audit log unavailable", true, {});
            return;
        }
        try {
            const auto stored = deps_.import_fn(*checked, session->username);
            if (!stored) {
                refuse(stored.error());
                return;
            }
            auto data = ob::pack_import_view(*stored);
            if (!detail::emit_behavioral_audit(deps_.audit_fn, req, res, action, "success",
                                               kTargetType, std::to_string(stored->summary.id),
                                               "cid=" + cid + " " +
                                                   ob::pack_import_success_detail(*stored)))
                data["audit_persisted"] = false;
            auto body = ok_json(std::move(data));
            res.status = stored->already_stored ? 200 : 201;
            if (!stored->already_stored)
                res.set_header("Location",
                               "/api/v1/outbound/packs/" + std::to_string(stored->summary.id));
            res.set_content(std::move(body), "application/json");
        } catch (const std::exception&) {
            // Whatever it said is not logged: the file's bytes must never reach a log. A pack may
            // be stored, so the answer is an unknown outcome.
            spdlog::error("{}: the store or the answer raised an exception", action);
            res.headers.erase("Location");
            refuse(ob::PackImportFault{ob::PackImportError::OutcomeUnknown});
        }
    });

    sink.Get("/api/v1/outbound/packs",
             [this, gate](const httplib::Request& req, httplib::Response& res) {
                 if (!gate(req, res))
                     return;
                 const auto list = deps_.reads.list();
                 if (!list) {
                     read_error(res, list.error());
                     return;
                 }
                 res.set_content(ok_json(ob::pack_list_view(*list, ob::PackAudience::Rest)),
                                 "application/json");
             });
    sink.Get(R"(/api/v1/outbound/packs/([0-9]+))",
             [one](const httplib::Request& req, httplib::Response& res) { one(req, res, false); });
    sink.Get(R"(/api/v1/outbound/packs/([0-9]+)/content)",
             [one](const httplib::Request& req, httplib::Response& res) { one(req, res, true); });
}

} // namespace yuzu::server
