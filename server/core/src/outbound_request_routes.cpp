/// @file outbound_request_routes.cpp
/// `/api/v1/outbound/requests` route registration (the single and the batch submit, the list and
/// the get), the strict body parser and the request views - see outbound_request_routes.hpp for the
/// gate, answer and audit contract.

#include "outbound_request_routes.hpp"

#include <charconv>
#include <chrono>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <spdlog/spdlog.h>
#include <yuzu/metrics.hpp>

#include "body_cap_policy.hpp" // the pre-routing twin of kSubmitBodyMaxBytes and kBatchBodyMaxBytes
#include "outbound_strict_json.hpp"
#include "rest_a4_envelope_http.hpp"
#include "rest_admin_session_denials.hpp"
#include "rest_audit.hpp"

namespace yuzu::server {

namespace ob = outbound;

namespace {

using json = nlohmann::json;

static_assert(resolve_body_cap("POST", "/api/v1/outbound/requests").max_body_bytes ==
                  ob::kSubmitBodyMaxBytes,
              "body_cap_policy.hpp's /api/v1/outbound/requests row must mirror "
              "outbound::kSubmitBodyMaxBytes");
static_assert(resolve_body_cap("POST", "/api/v1/outbound/requests").max_json_values ==
                  ob::kSubmitBodyMaxJsonValues,
              "body_cap_policy.hpp's /api/v1/outbound/requests row must mirror "
              "outbound::kSubmitBodyMaxJsonValues");

static_assert(resolve_body_cap("POST", "/api/v1/outbound/requests/batch").max_body_bytes ==
                  ob::kBatchBodyMaxBytes,
              "body_cap_policy.hpp's /api/v1/outbound/requests/batch row must mirror "
              "outbound::kBatchBodyMaxBytes");
static_assert(resolve_body_cap("POST", "/api/v1/outbound/requests/batch").max_json_values ==
                  ob::kBatchBodyMaxJsonValues,
              "body_cap_policy.hpp's /api/v1/outbound/requests/batch row must mirror "
              "outbound::kBatchBodyMaxJsonValues");

constexpr const char* kSubmitVerb = "outbound.request.submit";
constexpr const char* kBatchVerb = "outbound.request.submit_batch";
static_assert(std::string_view{kBatchVerb} == ob::kBatchAuditAction,
              "the route's batch audit verb must be the one the runner writes");
constexpr std::int64_t kDefaultPage = 50;
/// The start of every reason an operator action writes (outbound_request.hpp, `reason`).
constexpr std::string_view kOperatorReasonPrefix = "operator_";
/// Hex characters of the payload digest a get shows.
constexpr std::size_t kDigestPrefixChars = 16;
const std::string kTargetType{ob::kRequestTargetType};

std::string ok_json(json data) {
    json out;
    out["data"] = std::move(data);
    out["meta"] = json{{"api_version", "v1"}};
    return out.dump(-1, ' ', false, json::error_handler_t::replace);
}

// Per-caller, never cached by a shared cache, keyed by any private one on every credential.
std::string prepare(httplib::Response& res) {
    res.set_header("Cache-Control", "no-store, private");
    res.set_header("Vary", "Authorization, Cookie, X-Yuzu-Token");
    return detail::ensure_correlation_id(res);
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

void refuse_with(httplib::Response& res, const ob::SubmitRefusal& r) {
    rest_error(res, r.status, r.message, r.reason, r.remediation, r.retry_after_seconds);
}

/// A read refusal: an id that is no request or no stored one is one answer.
void refuse_read(httplib::Response& res, ob::RequestError error) {
    if (error == ob::RequestError::NotFound || error == ob::RequestError::BadId) {
        rest_error(res, 404, ob::request_error_message(ob::RequestError::NotFound), "not_found");
        return;
    }
    refuse_with(res, ob::submit_refusal_of(error));
}

/// A whole number in [lo, hi], or nullopt.
std::optional<std::int64_t> whole_number(std::string_view text, std::int64_t lo, std::int64_t hi) {
    std::int64_t v = 0;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), v);
    if (ec != std::errc{} || end != text.data() + text.size() || v < lo || v > hi)
        return std::nullopt;
    return v;
}

/// An integer JSON value in [lo, hi], or nullopt.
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

const std::string* string_at(const json& object, const char* key) {
    const auto it = object.find(key);
    return it == object.end() ? nullptr : it->get_ptr<const std::string*>();
}

std::unexpected<ob::SubmitBodyFault> fault(std::string_view message) {
    return std::unexpected(ob::SubmitBodyFault{message});
}

constexpr std::string_view kNotObject = "the body is not one JSON object with unique keys";

} // namespace

namespace outbound {

std::expected<SubmitBody, SubmitBodyFault> parse_submit_body(std::string_view body) {
    auto parsed = parse_strict(body, kSubmitBodyMaxBytes);
    if (!parsed || !parsed->is_object())
        return fault(kNotObject);
    const json& doc = *parsed;

    for (const auto& item : doc.items()) {
        const std::string_view key = item.key();
        if (key != "connection_id" && key != "pack" && key != "definition_id" &&
            key != "variables" && key != "caller_key" && key != "ordering_key" &&
            key != "ttl_seconds")
            return fault("the body holds an unknown field");
    }

    SubmitBody out;
    const auto id_it = doc.find("connection_id");
    const auto id = id_it == doc.end()
                        ? std::nullopt
                        : integer_in(*id_it, 1, std::numeric_limits<std::int64_t>::max());
    if (!id)
        return fault("connection_id is required and must be a positive integer");
    out.connection_id = *id;

    const auto* pack = string_at(doc, "pack");
    if (pack == nullptr)
        return fault("pack is required and must be a string");
    out.pack = *pack;
    const auto* definition = string_at(doc, "definition_id");
    if (definition == nullptr)
        return fault("definition_id is required and must be a string");
    out.definition_id = *definition;

    const auto vars = doc.find("variables");
    if (vars == doc.end() || !vars->is_object())
        return fault("variables is required and must be an object of strings");
    if (vars->size() > kMaxVariablesPerDefinition)
        return fault("variables holds more entries than a definition may declare");
    for (const auto& item : vars->items()) {
        const auto* text = item.value().get_ptr<const std::string*>();
        if (text == nullptr)
            return fault("every variable value must be a string");
        out.variables.emplace(item.key(), *text);
    }

    if (doc.contains("caller_key")) {
        const auto* key = string_at(doc, "caller_key");
        if (key == nullptr)
            return fault("caller_key must be a string");
        out.caller_key = *key;
    }
    if (doc.contains("ordering_key")) {
        const auto* key = string_at(doc, "ordering_key");
        if (key == nullptr)
            return std::unexpected(
                ob::SubmitBodyFault{"ordering_key must be a string", "bad_ordering_key"});
        out.ordering_key = *key;
    }
    // An ordering key without a caller key is refused: a repeat of a submit whose answer was lost
    // carries no key to find the first request by, so it would queue a copy behind later requests
    // of the same ordering key.
    if (out.ordering_key && !out.caller_key)
        return std::unexpected(ob::SubmitBodyFault{
            "ordering_key needs a caller_key, so that a repeat of the submit finds the first "
            "request",
            "ordering_key_needs_caller_key"});
    if (const auto it = doc.find("ttl_seconds"); it != doc.end()) {
        // Wide enough that the service, not the parser, names an out-of-range lifetime.
        const auto ttl = integer_in(*it, std::numeric_limits<std::int32_t>::min(),
                                    std::numeric_limits<std::int32_t>::max());
        if (!ttl)
            return fault("ttl_seconds must be an integer");
        out.ttl_seconds = *ttl;
    }
    return out;
}

json request_item_view(const RequestRecord& r, std::string_view connection_slug) {
    json v;
    v["id"] = r.id;
    v["connection_id"] = r.connection_id;
    if (!connection_slug.empty())
        v["connection_slug"] = std::string{connection_slug};
    v["pack"] = r.pack;
    v["definition_id"] = r.definition_id;
    v["state"] = std::string{state_name(r.state)};
    if (r.outcome)
        v["outcome"] = *r.outcome;
    if (r.outcome_reason)
        v["outcome_reason"] = std::string{neutral_outcome_reason(*r.outcome_reason)};
    v["attempt_no"] = r.attempt_no;
    v["created_at_ms"] = r.created_at_ms;
    v["updated_at_ms"] = r.updated_at_ms;
    v["expires_at_ms"] = r.expires_at_ms;
    v["next_attempt_at_ms"] = r.next_attempt_at_ms;
    v["has_ref"] = r.external_ref.has_value();
    return v;
}

json request_view(const RequestRecord& r, std::string_view connection_slug) {
    json v = request_item_view(r, connection_slug);
    v["submitter"] = r.submitter;
    v["generation"] = r.generation;
    v["pack_version"] = r.pack_version;
    v["has_caller_key"] = r.caller_key.has_value();
    v["has_ordering_key"] = r.ordering_key.has_value();
    if (r.blocked_by)
        v["blocked_by"] = *r.blocked_by;
    v["payload_digest"] = r.payload_digest_hex.substr(0, kDigestPrefixChars);
    v["audit_pending"] = r.audit_owed;
    // A check is open while its deadline is set: the request is in needs_resolution while the
    // check waits and in sending while it is sent. A request whose check is open, or found more
    // than one row, is not sent again by an operator: send_again is not among its actions.
    const bool check_open = r.probe_deadline_ms.has_value();
    json actions = json::array();
    for (const auto action :
         accepted_actions(r.state, r.ordering_key.has_value(), check_open || r.duplicate_found))
        actions.push_back(std::string{action});
    v["accepted_actions"] = std::move(actions);
    v["resolved_by_operator"] =
        r.outcome_reason.has_value() && r.outcome_reason->starts_with(kOperatorReasonPrefix);
    // Only while the check is open, or after a check or a duplicate look found more than one
    // record. A delivered request that a look flagged shows `open: false, duplicate_found: true`;
    // a look that found none or ended unchecked leaves nothing to show.
    if (check_open || r.duplicate_found) {
        json check{{"open", check_open}, {"duplicate_found", r.duplicate_found}};
        if (check_open)
            check["deadline_ms"] = *r.probe_deadline_ms;
        v["check"] = std::move(check);
    }
    if (r.external_ref)
        v["external_ref"] = *r.external_ref;
    return v;
}

std::vector<std::string_view> accepted_actions(RequestState state, bool has_ordering_key,
                                               bool send_again_refused) {
    switch (state) {
    case RequestState::Pending:
    case RequestState::RetryWait:
        return {"cancel"};
    case RequestState::NeedsResolution:
        if (send_again_refused)
            return {"delivered", "abandon"};
        return {"delivered", "send_again", "abandon"};
    case RequestState::Dead:
        // A dead request is sent again by an operator's replay, unless a check found more than
        // one row (`send_again_refused`): then no replay is accepted. A keyed one also accepts
        // the release of its key (cancel); an unkeyed dead request blocks nothing.
        if (send_again_refused)
            return has_ordering_key ? std::vector<std::string_view>{"cancel"}
                                    : std::vector<std::string_view>{};
        if (has_ordering_key)
            return {"cancel", "replay"};
        return {"replay"};
    case RequestState::Sending:
    case RequestState::Delivered:
    case RequestState::Cancelled:
    case RequestState::Expired:
    case RequestState::Abandoned:
    case RequestState::kCount:
        break;
    }
    return {};
}

json attempts_view(const std::vector<AttemptEvidence>& attempts) {
    json rows = json::array();
    for (const auto& a : attempts) {
        json row{{"attempt_no", a.attempt_no},
                 {"send_intent_at_ms", a.send_intent_at_ms},
                 {"late_result", a.late_result}};
        if (a.result)
            row["result"] = *a.result;
        if (a.settled_at_ms)
            row["settled_at_ms"] = *a.settled_at_ms;
        rows.push_back(std::move(row));
    }
    return rows;
}

} // namespace outbound

void OutboundRequestRoutes::register_routes(httplib::Server& svr, Deps deps) {
    HttplibRouteSink sink(svr);
    register_routes(sink, std::move(deps));
}

void OutboundRequestRoutes::register_routes(HttpRouteSink& sink, Deps deps) {
    deps_ = std::move(deps);

    if (deps_.metrics != nullptr) {
        deps_.metrics->describe(std::string{ob::kSubmitRefusedMetric},
                                "Outbound request submits refused, by reason", "counter");
        for (const auto reason :
             {ob::kRefusedForbidden, ob::kRefusedBadRequest, ob::kRefusedUnavailable})
            deps_.metrics->counter(std::string{ob::kSubmitRefusedMetric},
                                   {{"reason", std::string{reason}}});
    }
    const auto count = [this](std::string_view reason) {
        if (deps_.metrics != nullptr)
            deps_.metrics
                ->counter(std::string{ob::kSubmitRefusedMetric}, {{"reason", std::string{reason}}})
                .increment();
    };

    const auto unwired = [this](httplib::Response& res) {
        if (deps_.auth_fn && deps_.perm_fn)
            return false;
        rest_error(res, 503, "service unavailable"); // a wiring fault lasts until a restart
        return true;
    };

    // The answer of a store that is unavailable: 503 with the store wait. It counts under the
    // submit-refused metric only when `counted` is true: the metric counts refused submits, and a
    // read (a list or a get, including one whose scope could not be decided) is never one.
    const auto answer_unavailable = [count](httplib::Response& res, bool counted) {
        if (counted)
            count(ob::kRefusedUnavailable);
        rest_error(res, 503, ob::request_error_message(ob::RequestError::Unavailable),
                   ob::request_error_name(ob::RequestError::Unavailable), {},
                   ob::kStoreUnavailableRetrySeconds);
    };

    // The service and its stores are open (and, for a read, the scope closure is wired; for a
    // batch, the runner). 503 with the store wait when not. Only a submit is counted: the metric
    // counts refused submits.
    const auto ready = [this, answer_unavailable](httplib::Response& res, bool reading,
                                                  bool batch = false) {
        const bool wired =
            reading
                ? static_cast<bool>(deps_.get_fn && deps_.list_fn && deps_.read_scope_fn)
                : (batch ? static_cast<bool>(deps_.batch_fn) : static_cast<bool>(deps_.submit_fn));
        if (wired && deps_.ready_fn && deps_.ready_fn())
            return true;
        answer_unavailable(res, /*counted=*/!reading);
        return false;
    };

    // The gates of a read, in order: prepare, unwired, auth_fn, perm_fn (OutboundRequest:Read),
    // ready, then the scope. Gives the caller's scope, or nullopt when the call has been answered.
    // A scope that could not be decided answers as an unavailable store does, before any read.
    const auto read_gate = [this, unwired, ready, answer_unavailable](
                               const httplib::Request& req,
                               httplib::Response& res) -> std::optional<ob::RequestReadScope> {
        (void)prepare(res);
        if (unwired(res))
            return std::nullopt;
        const auto session = deps_.auth_fn(req, res);
        if (!session)
            return std::nullopt;
        if (!deps_.perm_fn(req, res, kTargetType, "Read"))
            return std::nullopt;
        if (!ready(res, true))
            return std::nullopt;
        auto scope = deps_.read_scope_fn(req, session->username);
        if (!scope) {
            answer_unavailable(res, /*counted=*/false);
            return std::nullopt;
        }
        return std::move(*scope);
    };

    // The slug of each connection a page names, looked up once per id.
    const auto slug_of = [this](std::map<std::int64_t, std::string>& cache, std::int64_t id) {
        if (const auto it = cache.find(id); it != cache.end())
            return it->second;
        std::string slug;
        if (deps_.slug_fn) {
            if (auto found = deps_.slug_fn(id))
                slug = std::move(*found);
        }
        return cache.emplace(id, std::move(slug)).first->second;
    };

    // One row of the route's own for a refusal it makes before the service runs.
    const auto refuse_audited =
        [this, count](const httplib::Request& req, httplib::Response& res, const char* verb,
                      int status, std::string_view message, std::string_view reason,
                      std::string_view remediation, std::string_view metric_reason) {
            count(metric_reason);
            (void)detail::emit_behavioral_audit(
                deps_.audit_fn, req, res, verb, "denied", kTargetType, "new",
                "reason=" + std::string{reason} +
                    " correlation_id=" + detail::ensure_correlation_id(res));
            rest_error(res, status, message, reason, remediation);
        };

    // The gates a submit and a batch share, in order: prepare, unwired, auth_fn, an engine
    // principal, perm_fn (OutboundRequest:Execute), a federated principal, the same-site check,
    // step-up, ready. `verb` is the route's audit verb. `step_up` is the route's own step-up call,
    // so each route passes its own label as a literal. Gives the session, or nullopt when the call
    // has been answered.
    const auto submit_gate =
        [this, unwired, ready, count, refuse_audited](
            const httplib::Request& req, httplib::Response& res, const char* verb, bool batch,
            const std::function<bool(const std::optional<auth::Session>&)>& step_up)
        -> std::optional<auth::Session> {
        (void)prepare(res);
        if (unwired(res))
            return std::nullopt;
        auto session = deps_.auth_fn(req, res);
        if (!session)
            return std::nullopt;
        if (session->is_engine()) {
            count(ob::kRefusedForbidden);
            if (detail::deny_engine_session(*session, req, res, deps_.audit_fn, verb,
                                            kTargetType.c_str(), "new"))
                return std::nullopt;
        }
        // The permission gate also refuses a service-scoped token, and an MCP-tier token by the
        // tier policy (a supervised token is told to use the MCP tool and its approval ticket).
        if (!deps_.perm_fn(req, res, kTargetType, "Execute")) {
            count(ob::kRefusedForbidden);
            return std::nullopt;
        }
        // The root principal of a token is its owner, so a token of a federated owner is refused
        // here too.
        if (ob::is_federated_principal(session->username)) {
            refuse_audited(req, res, verb, 403, ob::kFederatedMessage, ob::kFederatedReason,
                           ob::kFederatedRemediation, ob::kRefusedForbidden);
            return std::nullopt;
        }
        if (deps_.write_gate.refuse_cross_site(deps_.audit_fn, req, res, verb))
            return std::nullopt;
        if (!step_up(session))
            return std::nullopt;
        if (!ready(res, false, batch))
            return std::nullopt;
        return session;
    };

    sink.Post("/api/v1/outbound/requests", [this, submit_gate, count,
                                            refuse_audited](const httplib::Request& req,
                                                            httplib::Response& res) {
        const auto session = submit_gate(
            req, res, kSubmitVerb, /*batch=*/false,
            [&](const std::optional<auth::Session>& session) {
                return !deps_.step_up_fn ||
                       deps_.step_up_fn(req, res, *session, "POST /api/v1/outbound/requests");
            });
        if (!session)
            return;

        if (req.body.size() > ob::kSubmitBodyMaxBytes) {
            count(ob::kRefusedBadRequest);
            rest_error(res, 413, "request body too large", "body_too_large");
            return;
        }
        const auto body = ob::parse_submit_body(req.body);
        if (!body) {
            refuse_audited(req, res, kSubmitVerb, 400, body.error().message, body.error().reason,
                           {}, ob::kRefusedBadRequest);
            return;
        }

        ob::SubmitRequest submit;
        submit.submitter = session->username;
        submit.audit_principal = session->username;
        submit.correlation_id = detail::ensure_correlation_id(res);
        submit.connection_id = body->connection_id;
        submit.pack = body->pack;
        submit.definition_id = body->definition_id;
        submit.variables = body->variables;
        submit.caller_key = body->caller_key;
        submit.ordering_key = body->ordering_key;
        if (body->ttl_seconds)
            submit.ttl = std::chrono::seconds{*body->ttl_seconds};
        submit.surface = ob::SubmitSurface::Rest;
        if (deps_.attribution_fn)
            submit.attribution = deps_.attribution_fn(req);
        // Recorded for the day tokens can be recalled; a token id past the column is not recorded.
        if (!session->api_token_id.empty() && session->api_token_id.size() <= ob::kMaxTokenIdBytes)
            submit.token_id = session->api_token_id;

        const auto accepted = deps_.submit_fn(submit);
        if (!accepted) {
            // The service counted this refusal under its own reason.
            refuse_with(res, ob::submit_refusal_of(accepted.error()));
            return;
        }
        json data{{"request_id", accepted->request_id},
                  {"state", std::string{ob::state_name(accepted->state)}},
                  {"existing", accepted->existing}};
        if (!accepted->audit_persisted) {
            data["audit_persisted"] = false;
            res.set_header("Sec-Audit-Failed", "true");
        }
        res.set_header("Location", "/api/v1/outbound/requests/" + accepted->request_id);
        res.status = accepted->existing ? 200 : 202;
        res.set_content(ok_json(std::move(data)), "application/json");
    });

    // The batch submit: the same gate under its own verb and label, then the call is read whole
    // and refused whole, and the runner submits the items in order (outbound_submit_batch.hpp).
    sink.Post("/api/v1/outbound/requests/batch", [this, submit_gate, count,
                                                  refuse_audited](const httplib::Request& req,
                                                                  httplib::Response& res) {
        const auto session = submit_gate(
            req, res, kBatchVerb, /*batch=*/true, [&](const std::optional<auth::Session>& session) {
                return !deps_.step_up_fn ||
                       deps_.step_up_fn(req, res, *session, "POST /api/v1/outbound/requests/batch");
            });
        if (!session)
            return;

        if (req.body.size() > ob::kBatchBodyMaxBytes) {
            count(ob::kRefusedBadRequest);
            rest_error(res, 413, "request body too large", "body_too_large");
            return;
        }
        const auto doc = ob::parse_strict(req.body, ob::kBatchBodyMaxBytes);
        if (!doc || !doc->is_object()) {
            refuse_audited(req, res, kBatchVerb, 400, kNotObject, "bad_body", {},
                           ob::kRefusedBadRequest);
            return;
        }
        const auto batch = ob::parse_batch(*doc, ob::kRestBatchLimits);
        if (!batch) {
            refuse_audited(req, res, kBatchVerb, 400, ob::batch_fault_text(batch.error()),
                           batch.error().reason, {}, ob::kRefusedBadRequest);
            return;
        }

        ob::BatchCaller caller;
        caller.principal = session->username;
        caller.correlation_id = detail::ensure_correlation_id(res);
        caller.surface = ob::SubmitSurface::Rest;
        if (deps_.attribution_fn)
            caller.attribution = deps_.attribution_fn(req);
        // Recorded for the day tokens can be recalled; a token id past the column is not recorded.
        if (!session->api_token_id.empty() && session->api_token_id.size() <= ob::kMaxTokenIdBytes)
            caller.token_id = session->api_token_id;

        const auto outcome = deps_.batch_fn(*batch, batch->ttl.value_or(ob::kDefaultTtl), caller);
        if (outcome.call_error) {
            // No item has a result: the answer is the single submit's for this error. The service
            // counts a refusal of the first item; a call whose own first audit row was not stored
            // reached no item and is not counted.
            refuse_with(res, ob::submit_refusal_of(*outcome.call_error));
            return;
        }
        if (!outcome.audit_persisted)
            res.set_header("Sec-Audit-Failed", "true");
        res.status = 200;
        res.set_content(ok_json(ob::batch_view(outcome)), "application/json");
    });

    sink.Get("/api/v1/outbound/requests", [this, read_gate, slug_of](const httplib::Request& req,
                                                                     httplib::Response& res) {
        const auto scope = read_gate(req, res);
        if (!scope)
            return;
        const auto bad = [&](std::string_view message) {
            rest_error(res, 400, message, "bad_query");
        };
        ob::ListFilter filter;
        std::optional<ob::ListCursor> after;
        std::int64_t limit = kDefaultPage;
        std::string seen;
        for (const auto& [name, value] : req.params) {
            if (seen.find("," + name + ",") != std::string::npos)
                return bad("a query parameter is given twice");
            seen += "," + name + ",";
            if (name == "state") {
                const auto state = ob::state_from_name(value);
                if (!state)
                    return bad("state is not a request state");
                filter.state = *state;
            } else if (name == "connection_id") {
                const auto id = whole_number(value, 1, std::numeric_limits<std::int64_t>::max());
                if (!id)
                    return bad("connection_id must be a positive integer");
                filter.connection_id = *id;
            } else if (name == "limit") {
                const auto n = whole_number(value, 1, static_cast<std::int64_t>(ob::kMaxListPage));
                if (!n)
                    return bad("limit must be an integer from 1 to 100");
                limit = *n;
            } else if (name == "cursor") {
                after = ob::parse_list_cursor(value);
                if (!after)
                    return bad("cursor is not a cursor this server gave");
            } else {
                return bad("the query holds an unknown parameter");
            }
        }
        const auto page = deps_.list_fn(*scope, filter, after, static_cast<std::size_t>(limit));
        if (!page) {
            refuse_read(res, page.error());
            return;
        }
        std::map<std::int64_t, std::string> slugs;
        json rows = json::array();
        for (const auto& r : page->rows)
            rows.push_back(ob::request_item_view(r, slug_of(slugs, r.connection_id)));
        json data{{"requests", std::move(rows)}};
        data["next_cursor"] =
            page->next ? json(ob::encode_list_cursor(*page->next)) : json(nullptr);
        res.set_content(ok_json(std::move(data)), "application/json");
    });

    sink.Get(R"(/api/v1/outbound/requests/([0-9A-Za-z-]{1,64}))",
             [this, read_gate, slug_of](const httplib::Request& req, httplib::Response& res) {
                 const auto scope = read_gate(req, res);
                 if (!scope)
                     return;
                 const std::string id = req.matches[1].str();
                 const auto found = deps_.get_fn(id, *scope);
                 if (!found) {
                     // A stored row that was fetched and fails the checked parse
                     // (UnreadableRow), whose classifying columns still read, exists, is the
                     // caller's to see and cannot be shown: say so, and keep cancel and abandon
                     // (which never parse the row) reachable by id. A failed query (DbError), and
                     // an UnreadableRow whose columns do not read, answer the 503 below, with
                     // no cancel or abandon text. A request the scope does not admit is NotFound
                     // here and in the columns read too.
                     if (found.error() == ob::RequestError::UnreadableRow && deps_.head_fn &&
                         deps_.head_fn(id, *scope)) {
                         spdlog::warn("outbound request {} cannot be read by the checked parser", id);
                         rest_error(res, 422, ob::kUnreadableRowMessage, ob::kUnreadableRowReason,
                                    ob::kUnreadableRowRemediation);
                         return;
                     }
                     refuse_read(res, found.error());
                     return;
                 }
                 std::map<std::int64_t, std::string> slugs;
                 auto view = ob::request_view(*found, slug_of(slugs, found->connection_id));
                 // The evidence an operator decides on. Without it the read fails rather than
                 // showing a request that looks undecidable.
                 if (found->state == ob::RequestState::NeedsResolution && deps_.attempts_fn) {
                     const auto attempts = deps_.attempts_fn(id, *scope);
                     if (!attempts) {
                         refuse_read(res, attempts.error());
                         return;
                     }
                     view["attempts"] = ob::attempts_view(*attempts);
                 }
                 res.set_content(ok_json(std::move(view)), "application/json");
             });
}

} // namespace yuzu::server
