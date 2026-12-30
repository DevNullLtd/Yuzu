/// @file outbound_resolution_routes.cpp
/// `/api/v1/outbound/requests/{id}/cancel`, `/resolve`, `/replay` and `/preview` - see
/// outbound_resolution_routes.hpp for the gate, body, answer and audit contract.

#include "outbound_resolution_routes.hpp"

#include <limits>
#include <string>
#include <string_view>
#include <utility>

#include "body_cap_policy.hpp" // the pre-routing row these routes fall under
#include "outbound_strict_json.hpp"
#include "outbound_submit_common.hpp" // kRequestTargetType
#include "rest_a4_envelope_http.hpp"
#include "rest_admin_session_denials.hpp"
#include "rest_audit.hpp"

namespace yuzu::server {

namespace ob = outbound;

namespace {

using json = nlohmann::json;

// The pre-routing cap of /api/v1/outbound/requests is the outer bound of these three POSTs; the
// handler's own, tighter cap is kResolutionBodyMaxBytes.
static_assert(resolve_body_cap("POST", "/api/v1/outbound/requests/abc/resolve").max_body_bytes >=
                  ob::kResolutionBodyMaxBytes,
              "the pre-routing body cap must not be tighter than the resolve handler's");
static_assert(resolve_body_cap("POST", "/api/v1/outbound/requests/abc/replay").max_body_bytes >=
                  ob::kResolutionBodyMaxBytes,
              "the pre-routing body cap must not be tighter than the replay handler's");

const std::string kTargetType{ob::kRequestTargetType};

std::string ok_json(json data) {
    json out;
    out["data"] = std::move(data);
    out["meta"] = json{{"api_version", "v1"}};
    return out.dump(-1, ' ', false, json::error_handler_t::replace);
}

// Per-caller, never cached by a shared cache, keyed by any private one on every credential.
void prepare(httplib::Response& res) {
    res.set_header("Cache-Control", "no-store, private");
    res.set_header("Vary", "Authorization, Cookie, X-Yuzu-Token");
    (void)detail::ensure_correlation_id(res);
}

/// An A4 error. `retry_seconds` > 0 sets `Retry-After` and `retry_after_ms`.
void rest_error(httplib::Response& res, int status, std::string_view message,
                std::string_view reason = {}, std::string_view remediation = {},
                std::uint32_t retry_seconds = 0) {
    res.status = status;
    detail::A4ErrorOpts opts;
    if (retry_seconds > 0) {
        opts.retry_after_ms = ob::retry_after_ms_of(retry_seconds);
        res.set_header("Retry-After", std::to_string(retry_seconds));
    }
    opts.remediation = remediation;
    opts.reason = reason;
    res.set_content(detail::a4_error(res, message, opts), "application/json");
}

std::unexpected<ob::ResolutionBodyFault> fault(std::string_view message) {
    return std::unexpected(ob::ResolutionBodyFault{message});
}

constexpr std::string_view kNotObject = "the body is not one JSON object with unique keys";

/// A JSON integer in [lo, hi], or nullopt.
std::optional<std::int64_t> integer_in(const json& value, std::int64_t lo, std::int64_t hi) {
    if (!value.is_number_integer())
        return std::nullopt;
    if (value.is_number_unsigned()) {
        const auto v = value.get<std::uint64_t>();
        if (v > static_cast<std::uint64_t>(hi) || static_cast<std::int64_t>(v) < lo)
            return std::nullopt;
        return static_cast<std::int64_t>(v);
    }
    const auto v = value.get<std::int64_t>();
    if (v < lo || v > hi)
        return std::nullopt;
    return v;
}

/// The `note` of `doc` when it has one: nullopt for none, a fault for a wrong type or a note the
/// service would refuse.
std::expected<std::optional<std::string>, ob::ResolutionBodyFault> note_of(const json& doc) {
    const auto it = doc.find("note");
    if (it == doc.end())
        return std::optional<std::string>{};
    const auto* text = it->get_ptr<const std::string*>();
    if (text == nullptr)
        return fault("note must be a string");
    if (!ob::valid_note(*text))
        return fault("note is too long, holds a control character or is not UTF-8 text");
    return std::optional<std::string>{*text};
}

/// The `preview_token` of `doc`: a fault for a wrong type or a token the service would not look at.
std::expected<std::string, ob::ResolutionBodyFault> preview_token_of(const json& value) {
    const auto* text = value.get_ptr<const std::string*>();
    if (text == nullptr)
        return fault("preview_token must be a string");
    if (!ob::valid_preview_token(*text))
        return fault(
            "preview_token must be 32 lower-case hexadecimal digits, as the preview gave it");
    return *text;
}

} // namespace

namespace outbound {

std::expected<ResolveBody, ResolutionBodyFault> parse_resolve_body(std::string_view body) {
    auto parsed = parse_strict(body, kResolutionBodyMaxBytes);
    if (!parsed || !parsed->is_object())
        return fault(kNotObject);
    const json& doc = *parsed;

    for (const auto& item : doc.items()) {
        const std::string_view key = item.key();
        if (key != "action" && key != "expected_attempt_no" && key != "external_ref" &&
            key != "confirm_duplicate_risk" && key != "preview_token" && key != "note")
            return fault("the body holds an unknown field");
    }

    ResolveBody out;
    const auto action_it = doc.find("action");
    const auto* action_text =
        action_it == doc.end() ? nullptr : action_it->get_ptr<const std::string*>();
    if (action_text == nullptr)
        return fault("action is required and must be a string");
    const auto action = resolve_action_from_name(*action_text);
    if (!action)
        return fault("action must be delivered, send_again or abandon");
    out.action = *action;

    const auto attempt_it = doc.find("expected_attempt_no");
    const auto attempt = attempt_it == doc.end()
                             ? std::nullopt
                             : integer_in(*attempt_it, 1, std::numeric_limits<std::int32_t>::max());
    if (!attempt)
        return fault("expected_attempt_no is required and must be a positive integer");
    out.expected_attempt_no = static_cast<std::int32_t>(*attempt);

    if (const auto it = doc.find("external_ref"); it != doc.end()) {
        if (out.action != ResolveAction::Delivered)
            return fault("external_ref is accepted only with the action delivered");
        const auto* text = it->get_ptr<const std::string*>();
        if (text == nullptr)
            return fault("external_ref must be a string");
        if (!valid_external_ref(*text))
            return fault(
                "external_ref must be 1 to 256 bytes of UTF-8 text without a control character");
        out.external_ref = *text;
    }

    if (const auto it = doc.find("confirm_duplicate_risk"); it != doc.end()) {
        if (!it->is_boolean())
            return fault("confirm_duplicate_risk must be true or false");
        out.confirm_duplicate_risk = it->get<bool>();
        if (out.confirm_duplicate_risk && out.action != ResolveAction::SendAgain)
            return fault("confirm_duplicate_risk applies to the action send_again only");
    }

    if (const auto it = doc.find("preview_token"); it != doc.end()) {
        if (out.action != ResolveAction::SendAgain)
            return fault("preview_token is accepted only with the action send_again");
        auto token = preview_token_of(*it);
        if (!token)
            return std::unexpected(token.error());
        out.preview_token = std::move(*token);
    }

    auto note = note_of(doc);
    if (!note)
        return std::unexpected(note.error());
    out.note = std::move(*note);
    return out;
}

std::expected<ReplayBody, ResolutionBodyFault> parse_replay_body(std::string_view body) {
    auto parsed = parse_strict(body, kResolutionBodyMaxBytes);
    if (!parsed || !parsed->is_object())
        return fault(kNotObject);
    const json& doc = *parsed;

    for (const auto& item : doc.items()) {
        const std::string_view key = item.key();
        if (key != "expected_attempt_no" && key != "preview_token" && key != "note")
            return fault("the body holds an unknown field");
    }

    ReplayBody out;
    const auto attempt_it = doc.find("expected_attempt_no");
    const auto attempt = attempt_it == doc.end()
                             ? std::nullopt
                             : integer_in(*attempt_it, 1, std::numeric_limits<std::int32_t>::max());
    if (!attempt)
        return fault("expected_attempt_no is required and must be a positive integer");
    out.expected_attempt_no = static_cast<std::int32_t>(*attempt);

    const auto token_it = doc.find("preview_token");
    if (token_it == doc.end())
        return fault("preview_token is required: read the preview of the request first");
    auto token = preview_token_of(*token_it);
    if (!token)
        return std::unexpected(token.error());
    out.preview_token = std::move(*token);

    auto note = note_of(doc);
    if (!note)
        return std::unexpected(note.error());
    out.note = std::move(*note);
    return out;
}

std::expected<std::optional<std::string>, ResolutionBodyFault>
parse_cancel_body(std::string_view body) {
    if (body.empty())
        return std::optional<std::string>{};
    auto parsed = parse_strict(body, kResolutionBodyMaxBytes);
    if (!parsed || !parsed->is_object())
        return fault(kNotObject);
    const json& doc = *parsed;
    for (const auto& item : doc.items()) {
        if (item.key() != "note")
            return fault("the body holds an unknown field");
    }
    return note_of(doc);
}

std::string state_remediation(const ResolutionFailure& failure) {
    const bool has_refusal = failure.error == ResolutionError::NotReplayable && failure.refusal;
    if (!failure.current_state && !has_refusal)
        return {};
    const auto refusal = resolution_refusal_of(failure.error);
    std::string out{refusal.remediation};
    if (has_refusal) {
        if (!out.empty())
            out += "; ";
        out += "a send would be refused as ";
        out += preview_refusal_name(*failure.refusal);
    }
    if (failure.current_state) {
        if (!out.empty())
            out += "; ";
        out += "the request is now ";
        out += state_name(*failure.current_state);
    }
    return out;
}

json preview_view(const ReplayPreview& preview) {
    json headers = json::array();
    for (const auto& h : preview.headers) {
        // A credential header is named, never valued, whatever the preview held.
        headers.push_back(json{{"name", h.name},
                               {"value", h.credential ? std::string{"[credential]"} : h.value},
                               {"credential", h.credential}});
    }
    json masked = json::array();
    for (const auto& variable : preview.masked)
        masked.push_back(variable);
    return json{{"request_id", preview.request_id},
                {"state", std::string{state_name(preview.state)}},
                {"next_generation", preview.next_generation},
                {"guarantee", std::string{name(preview.guarantee)}},
                {"method", preview.method},
                {"url", preview.url},
                {"headers", std::move(headers)},
                {"content_type", preview.content_type},
                {"body", preview.body},
                {"body_shown", preview.body_shown},
                {"masked", std::move(masked)},
                {"paused", preview.paused},
                {"preview_token", preview.preview_token}};
}

} // namespace outbound

void OutboundResolutionRoutes::register_routes(httplib::Server& svr, Deps deps) {
    HttplibRouteSink sink(svr);
    register_routes(sink, std::move(deps));
}

void OutboundResolutionRoutes::register_routes(HttpRouteSink& sink, Deps deps) {
    deps_ = std::move(deps);

    // One row of the route's own for a refusal it makes before the service runs.
    const auto refuse_audited = [this](const httplib::Request& req, httplib::Response& res,
                                       const char* verb, const std::string& id, int status,
                                       std::string_view message, std::string_view reason) {
        (void)detail::emit_behavioral_audit(
            deps_.audit_fn, req, res, verb, "denied", kTargetType, id,
            "reason=" + std::string{reason} +
                " correlation_id=" + detail::ensure_correlation_id(res));
        rest_error(res, status, message, reason);
    };

    // The gates the routes share, in the order of the file comment. Returns the session, or
    // nullopt when a gate wrote the answer. `write` is false for the preview, a read: it has no
    // same-site check.
    const auto gate = [this](const httplib::Request& req, httplib::Response& res, const char* verb,
                             const std::string& id,
                             bool write = true) -> std::optional<auth::Session> {
        prepare(res);
        if (!deps_.auth_fn || !deps_.perm_fn) {
            rest_error(res, 503, "service unavailable"); // a wiring fault lasts until a restart
            return std::nullopt;
        }
        auto session = deps_.auth_fn(req, res);
        if (!session)
            return std::nullopt;
        if (session->is_engine() &&
            detail::deny_engine_session(*session, req, res, deps_.audit_fn, verb,
                                        kTargetType.c_str(), id.c_str()))
            return std::nullopt;
        // The permission gate also refuses a service-scoped token and an operator or read-only
        // MCP-tier token, and tells a supervised MCP-tier token to use the MCP tool.
        if (!deps_.perm_fn(req, res, kTargetType, "Write"))
            return std::nullopt;
        if (write && deps_.write_gate.refuse_cross_site(deps_.audit_fn, req, res, verb))
            return std::nullopt;
        return session;
    };

    // The gates after step-up, in the order of the file comment: store readiness, then body size.
    // Each handler calls step_up_fn itself, with its own literal label, between gate and this.
    const auto gate_tail = [this](const httplib::Request& req, httplib::Response& res) {
        if (!deps_.ready_fn || !deps_.ready_fn()) {
            rest_error(res, 503, ob::resolution_error_message(ob::ResolutionError::Unavailable),
                       ob::resolution_error_name(ob::ResolutionError::Unavailable), {},
                       ob::kStoreUnavailableRetrySeconds);
            return false;
        }
        if (req.body.size() > ob::kResolutionBodyMaxBytes) {
            rest_error(res, 413, "request body too large", "body_too_large");
            return false;
        }
        return true;
    };

    const auto actor_of = [this](const httplib::Request& req, const auth::Session& session,
                                 httplib::Response& res) {
        ob::Actor actor;
        actor.principal = session.username;
        actor.correlation_id = detail::ensure_correlation_id(res);
        actor.surface = ob::SubmitSurface::Rest;
        // Recorded for the day tokens can be recalled; a token id past the column is not recorded.
        if (!session.api_token_id.empty() && session.api_token_id.size() <= ob::kMaxTokenIdBytes)
            actor.token_id = session.api_token_id;
        if (deps_.attribution_fn)
            actor.attribution = deps_.attribution_fn(req);
        return actor;
    };

    // The answer of an applied or repeated action, and of a refused one.
    const auto answer = [](httplib::Response& res,
                           const ob::ResolutionService::Result<ob::ResolutionResult>& result) {
        if (!result) {
            const auto refusal = ob::resolution_refusal_of(result.error().error);
            const auto remediation = ob::state_remediation(result.error());
            rest_error(res, refusal.status, refusal.message, refusal.reason,
                       remediation.empty() ? refusal.remediation : std::string_view{remediation},
                       refusal.retry_after_seconds);
            return;
        }
        json data{{"request_id", result->request_id},
                  {"state", std::string{ob::state_name(result->state)}},
                  {"generation", result->generation},
                  {"repeat", result->repeat}};
        if (!result->audit_persisted) {
            data["audit_persisted"] = false;
            res.set_header("Sec-Audit-Failed", "true");
        }
        res.status = 200;
        res.set_content(ok_json(std::move(data)), "application/json");
    };

    sink.Post(R"(/api/v1/outbound/requests/([0-9A-Za-z-]{1,64})/cancel)",
              [this, gate, gate_tail, refuse_audited, actor_of, answer](const httplib::Request& req,
                                                             httplib::Response& res) {
                  const std::string id = req.matches[1].str();
                  const auto session = gate(req, res, "outbound.request.cancel", id);
                  if (!session)
                      return;
                  if (deps_.step_up_fn &&
                      !deps_.step_up_fn(req, res, *session,
                                        "POST /api/v1/outbound/requests/{id}/cancel"))
                      return;
                  if (!gate_tail(req, res))
                      return;
                  const auto note = ob::parse_cancel_body(req.body);
                  if (!note) {
                      refuse_audited(req, res, "outbound.request.cancel", id, 400,
                                     note.error().message, "bad_body");
                      return;
                  }
                  if (!deps_.cancel_fn) {
                      rest_error(res, 503, "service unavailable");
                      return;
                  }
                  answer(res, deps_.cancel_fn(actor_of(req, *session, res), id, *note));
              });

    sink.Post(R"(/api/v1/outbound/requests/([0-9A-Za-z-]{1,64})/resolve)",
              [this, gate, gate_tail, refuse_audited, actor_of, answer](const httplib::Request& req,
                                                             httplib::Response& res) {
                  const std::string id = req.matches[1].str();
                  const auto session =
                      gate(req, res, "outbound.request.resolve", id);
                  if (!session)
                      return;
                  if (deps_.step_up_fn &&
                      !deps_.step_up_fn(req, res, *session,
                                        "POST /api/v1/outbound/requests/{id}/resolve"))
                      return;
                  if (!gate_tail(req, res))
                      return;
                  auto body = ob::parse_resolve_body(req.body);
                  if (!body) {
                      refuse_audited(req, res, "outbound.request.resolve", id, 400,
                                     body.error().message, "bad_body");
                      return;
                  }
                  if (!deps_.resolve_fn) {
                      rest_error(res, 503, "service unavailable");
                      return;
                  }
                  ob::ResolveCommand command;
                  command.id = id;
                  command.action = body->action;
                  command.expected_attempt_no = body->expected_attempt_no;
                  command.external_ref = std::move(body->external_ref);
                  command.confirm_duplicate_risk = body->confirm_duplicate_risk;
                  command.preview_token = std::move(body->preview_token);
                  command.note = std::move(body->note);
                  answer(res, deps_.resolve_fn(actor_of(req, *session, res), command));
              });

    sink.Post(
        R"(/api/v1/outbound/requests/([0-9A-Za-z-]{1,64})/replay)",
        [this, gate, gate_tail, refuse_audited, actor_of, answer](const httplib::Request& req,
                                                                  httplib::Response& res) {
            const std::string id = req.matches[1].str();
            const auto session = gate(req, res, "outbound.request.replay", id);
            if (!session)
                return;
            if (deps_.step_up_fn &&
                !deps_.step_up_fn(req, res, *session, "POST /api/v1/outbound/requests/{id}/replay"))
                return;
            if (!gate_tail(req, res))
                return;
            auto body = ob::parse_replay_body(req.body);
            if (!body) {
                refuse_audited(req, res, "outbound.request.replay", id, 400, body.error().message,
                               "bad_body");
                return;
            }
            if (!deps_.replay_fn) {
                rest_error(res, 503, "service unavailable");
                return;
            }
            ob::ReplayCommand command;
            command.id = id;
            command.expected_attempt_no = body->expected_attempt_no;
            command.preview_token = std::move(body->preview_token);
            command.note = std::move(body->note);
            answer(res, deps_.replay_fn(actor_of(req, *session, res), command));
        });

    // The preview is a read of what the next send would be: no step-up, no same-site check, no
    // body, and no `outbound.request.*` audit row of its own except the denied row an engine
    // principal's refused call writes in `gate` (a permission refusal also writes the standard
    // `auth.permission_required` row, or `auth.approval_required` for a supervised MCP-tier token;
    // the service counts the preview). The scope check after the gate writes no audit row. The
    // request is read with the caller's scope, so another submitter's id answers as an unknown id.
    sink.Get(
        R"(/api/v1/outbound/requests/([0-9A-Za-z-]{1,64})/preview)",
        [this, gate, gate_tail, actor_of](const httplib::Request& req, httplib::Response& res) {
            const std::string id = req.matches[1].str();
            const auto session = gate(req, res, "outbound.request.preview", id, /*write=*/false);
            if (!session)
                return;
            if (!gate_tail(req, res))
                return;
            if (!deps_.preview_fn || !deps_.read_scope_fn) {
                rest_error(res, 503, "service unavailable");
                return;
            }
            // Whose requests this caller may preview. A scope that cannot be decided is the
            // answer of a store that is unavailable; the service is not asked.
            const auto scope = deps_.read_scope_fn(req, session->username);
            if (!scope) {
                const auto refusal = ob::resolution_refusal_of(ob::ResolutionError::Unavailable);
                rest_error(res, refusal.status, refusal.message, refusal.reason,
                           refusal.remediation, refusal.retry_after_seconds);
                return;
            }
            const auto preview = deps_.preview_fn(actor_of(req, *session, res), id, *scope);
            if (!preview) {
                const auto refusal = ob::resolution_refusal_of(preview.error().error);
                const auto remediation = ob::state_remediation(preview.error());
                rest_error(res, refusal.status, refusal.message, refusal.reason,
                           remediation.empty() ? refusal.remediation
                                               : std::string_view{remediation},
                           refusal.retry_after_seconds);
                return;
            }
            res.status = 200;
            res.set_content(ok_json(ob::preview_view(*preview)), "application/json");
        });
}

} // namespace yuzu::server
