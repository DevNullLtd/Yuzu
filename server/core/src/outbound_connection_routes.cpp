/// @file outbound_connection_routes.cpp
/// `/api/v1/outbound/connections` route registration - see outbound_connection_routes.hpp for the
/// gate and audit contract.

#include "outbound_connection_routes.hpp"

#include <charconv>
#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include "body_cap_policy.hpp" // the pre-routing twin of kConnectionBodyMaxBytes
#include "outbound_client_identity.hpp"
#include "outbound_connection_health.hpp" // health_json
#include "outbound_connection_store.hpp"
#include "outbound_credential_trial.hpp"
#include "outbound_pack.hpp"
#include "refusal_throttle.hpp"
#include "rest_a4_envelope_http.hpp"
#include "rest_admin_session_denials.hpp"
#include "rest_audit.hpp"

namespace yuzu::server {

namespace {

namespace ob = outbound;
using json = nlohmann::json;

static_assert(resolve_body_cap("POST", "/api/v1/outbound/connections").max_body_bytes ==
                  ob::kConnectionBodyMaxBytes,
              "body_cap_policy.hpp's /api/v1/outbound/connections row must mirror "
              "outbound::kConnectionBodyMaxBytes");
static_assert(resolve_body_cap("PUT", "/api/v1/outbound/connections/1").max_body_bytes ==
                  ob::kConnectionBodyMaxBytes,
              "the PUT must resolve to the same row");
static_assert(resolve_body_cap("POST", "/api/v1/outbound/connections/1/credential/stage")
                      .max_body_bytes == ob::kConnectionBodyMaxBytes,
              "the credential routes must resolve to the same row");
static_assert(resolve_body_cap("POST", "/api/v1/outbound/connections/1/credential/test")
                      .max_body_bytes == ob::kConnectionBodyMaxBytes,
              "the credential test must resolve to the same row");

constexpr std::int64_t kRetryAfterMs = 5000;
/// The retry time of a test that ended in a fault: the call may have been made, which uses up the
/// trial's interval, so asking sooner is refused.
constexpr std::int64_t kTestFailedRetryMs =
    std::chrono::duration_cast<std::chrono::milliseconds>(ob::kTrialInterval).count();
const std::string kTargetType{ob::kConnectionTargetType};

/// One mutating route: its audit verb and RBAC operation. Its step-up label is written at the
/// handler's own call, where the label pinning test reads it.
struct Action {
    const char* verb;
    const char* operation;
};
constexpr Action kCreate{"outbound.connection.create", "Write"};
constexpr Action kUpdate{"outbound.connection.update", "Write"};
constexpr Action kDelete{"outbound.connection.delete", "Delete"};
constexpr Action kPause{"outbound.connection.pause", "Write"};
constexpr Action kResume{"outbound.connection.resume", "Write"};
constexpr Action kStage{"outbound.connection.credential.stage", "Write"};
constexpr Action kPromote{"outbound.connection.credential.promote", "Write"};
constexpr Action kDiscard{"outbound.connection.credential.discard", "Write"};
constexpr Action kTest{"outbound.connection.credential.test", "Write"};

/// One warning line for a test that ended in a fault: fixed words and the connection id, never the
/// text of the exception. A logging failure never changes the answer.
void log_test_failed(std::int64_t id) noexcept {
    try {
        spdlog::warn("outbound_connection_routes: the credential test of connection {} ended in a "
                     "fault",
                     id);
    } catch (...) { // NOLINT(bugprone-empty-catch): the answer matters more than its log line
    }
}

/// One warning per connection per window when a write is answered 503 because the server's own
/// addresses could not be determined. It names the slug and no address.
void warn_own_addresses_unavailable(const std::string& slug) noexcept {
    try {
        static RefusalThrottle throttle;
        if (throttle.admit(static_cast<std::int64_t>(std::hash<std::string>{}(slug))))
            spdlog::warn("outbound_connection_routes: write of connection {}: this server's "
                         "network interfaces could not be read; the write was refused and may be "
                         "repeated",
                         slug);
    } catch (...) { // NOLINT(bugprone-empty-catch): the answer matters more than its log line
    }
}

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

/// An A4 error. `reason` is the closed machine token that names the cause (`error.reason`); empty
/// for an answer that has none. `retry_after_ms` above zero is a retry time of the caller's own:
/// it is the body's `retry_after_ms` and, in whole seconds rounded up, the `Retry-After` header.
/// Otherwise a `retryable` answer carries the fixed kRetryAfterMs in the body only.
void rest_error(httplib::Response& res, int status, std::string_view message,
                bool retryable = false, std::string_view remediation = {},
                std::string_view reason = {}, std::int64_t retry_after_ms = 0) {
    res.status = status;
    detail::A4ErrorOpts opts;
    if (retry_after_ms > 0) {
        opts.retry_after_ms = retry_after_ms;
        res.set_header("Retry-After", std::to_string((retry_after_ms + 999) / 1000));
    } else if (retryable) {
        opts.retry_after_ms = kRetryAfterMs;
    }
    opts.remediation = remediation;
    opts.reason = reason;
    res.set_content(detail::a4_error(res, message, opts), "application/json");
}

void store_error(httplib::Response& res, ob::ConnectionError error) {
    const auto r = ob::refusal_of(error);
    rest_error(res, r.status, r.message, r.retryable, r.remediation,
               ob::connection_error_name(error));
}

/// The id a path names, or nullopt for digits that do not fit.
std::optional<std::int64_t> parse_id(std::string_view digits) {
    std::int64_t id = 0;
    const auto [end, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), id);
    if (ec != std::errc{} || end != digits.data() + digits.size())
        return std::nullopt;
    return id;
}

/// The audit target of a request that names a connection by path: the id as the store has it, so
/// `/connections/007/pause` and `/connections/7/pause` leave the same target, and a fixed token for
/// digits that are no id, so a long path never becomes an audit value.
std::string audit_target(std::string_view digits) {
    const auto id = parse_id(digits);
    return id ? std::to_string(*id) : std::string{"invalid-id"};
}

/// Does a replace that leaves out the TLS settings name a revision other than the one just read?
/// The store answers `changed` for it too, unless a racing replace that adds settings has moved the
/// row to the stated number: it would then accept the replace and remove those settings. The route
/// answers it first.
bool tls_left_out_stale(const ob::ConnectionRequest& body, const ob::Connection& current) {
    return !body.tls_stated && body.revision != current.revision;
}

/// Does a replace leave out the TLS settings of a connection that has them? A replace says what
/// becomes of them: its own settings, or null for none.
bool tls_left_out(const ob::ConnectionRequest& body, const ob::Connection& current) {
    return !body.tls_stated && current.spec.tls;
}

ob::CredentialChange snapshot_credential(const ob::ConnectionSpec& spec) {
    return spec.auth == ob::AuthScheme::None ? ob::CredentialChange::None
                                             : ob::CredentialChange::Kept;
}

/// What a delete did to the credential: it removed the one the connection held, if any.
ob::CredentialChange removal_credential(const ob::ConnectionSpec& spec) {
    return spec.auth == ob::AuthScheme::None ? ob::CredentialChange::None
                                             : ob::CredentialChange::Removed;
}

} // namespace

void OutboundConnectionRoutes::register_routes(httplib::Server& svr, Deps deps) {
    HttplibRouteSink sink(svr);
    register_routes(sink, std::move(deps));
}

void OutboundConnectionRoutes::register_routes(HttpRouteSink& sink, Deps deps) {
    deps_ = std::move(deps);
    if (!deps_.resolver_pool)
        deps_.resolver_pool = std::make_shared<net::ResolverPool>(ob::kHostLookupPoolSize);

    const auto unwired = [this](httplib::Response& res) {
        if (deps_.auth_fn && deps_.perm_fn)
            return false;
        rest_error(res, 503, "service unavailable"); // a wiring fault lasts until a restart
        return true;
    };

    const auto store_ready = [this](httplib::Response& res) {
        if (deps_.store != nullptr && deps_.store->is_open() && deps_.catalogue != nullptr)
            return true;
        store_error(res, ob::ConnectionError::StoreUnavailable);
        return false;
    };

    const auto read_gate = [this, unwired, store_ready](const httplib::Request& req,
                                                        httplib::Response& res) {
        (void)prepare(res);
        if (unwired(res))
            return false;
        if (!deps_.auth_fn(req, res))
            return false;
        if (!deps_.perm_fn(req, res, kTargetType, "Read"))
            return false;
        return store_ready(res);
    };

    // The first gates of a mutation, in the order of the file banner of the header. The session
    // when they pass; the handler then runs MFA step-up and checks the store.
    const auto write_gate =
        [this, unwired](const httplib::Request& req, httplib::Response& res, const Action& action,
                        const std::string& target) -> std::optional<auth::Session> {
        (void)prepare(res);
        if (unwired(res))
            return std::nullopt;
        auto session = deps_.auth_fn(req, res);
        if (!session)
            return std::nullopt;
        if (detail::deny_mcp_token_session(
                *session, req, res, deps_.audit_fn, action.verb, kTargetType.c_str(), "",
                target.c_str(),
                "MCP tokens cannot change outbound connections; MCP can only read them"))
            return std::nullopt;
        if (!deps_.perm_fn(req, res, kTargetType, action.operation))
            return std::nullopt; // the gate wrote 401/403/503 and its own denial row
        if (deps_.write_gate.refuse_cross_site(deps_.audit_fn, req, res, action.verb))
            return std::nullopt;
        return session;
    };

    // A refusal before or after the attempted row: one row, then the A4 error.
    const auto refuse = [this](const httplib::Request& req, httplib::Response& res,
                               const Action& action, const std::string& target,
                               std::string_view reason, std::string_view slug, int status,
                               std::string_view message, bool caller_fault, bool retryable,
                               std::string_view remediation, std::int64_t retry_after_ms = 0) {
        (void)detail::emit_behavioral_audit(
            deps_.audit_fn, req, res, action.verb, caller_fault ? "denied" : "failure", kTargetType,
            target, ob::refusal_audit_detail(detail::ensure_correlation_id(res), reason, slug));
        rest_error(res, status, message, retryable, remediation, reason, retry_after_ms);
    };
    const auto refuse_error = [refuse](const httplib::Request& req, httplib::Response& res,
                                       const Action& action, const std::string& target,
                                       ob::ConnectionError error, std::string_view slug = {}) {
        const auto r = ob::refusal_of(error);
        refuse(req, res, action, target, ob::connection_error_name(error), slug, r.status,
               r.message, r.caller_fault, r.retryable, r.remediation);
    };

    // The key of a client certificate, loaded once and dropped at once: the write is refused here
    // when it cannot be used, so nothing is stored for a key this server cannot read.
    const auto client_identity_loads =
        [this, refuse](const httplib::Request& req, httplib::Response& res, const Action& action,
                       const std::string& target, const ob::TlsSettings& tls,
                       std::string_view slug) {
            if (deps_.client_identities == nullptr) {
                refuse(req, res, action, target, "client_key_source_unavailable", slug, 503,
                       "client keys are not available on this server", false, false, {});
                return false;
            }
            const auto identity = deps_.client_identities->load(tls);
            if (identity)
                return true;
            refuse(req, res, action, target,
                   ob::connection_error_name(ob::ConnectionError::BadClientKey), slug, 400,
                   ob::client_identity_fault_text(identity.error()), true, false, {});
            return false;
        };

    // The body of a create or replace, read and judged; nullopt when it was answered.
    const auto read_body =
        [this, refuse, refuse_error, client_identity_loads](
            const httplib::Request& req, httplib::Response& res, const Action& action,
            const std::string& target, ob::BodyMode mode) -> std::optional<ob::ConnectionRequest> {
        if (req.body.size() > ob::kConnectionBodyMaxBytes) {
            rest_error(res, 413, "request body too large", false, {}, "body_too_large");
            return std::nullopt;
        }
        // Known residual: `req.body` is the HTTP library's buffer and holds the plaintext
        // credential until the request ends. It is not wiped here (the library owns it), and the
        // parser may have copied it. parse_connection_body zeroes the parsed credential strings it
        // builds.
        auto parsed = ob::parse_connection_body(req.body, mode);
        if (!parsed) {
            refuse(req, res, action, target, "bad_body", {}, 400, parsed.error().message, true,
                   false, {});
            return std::nullopt;
        }
        if (const auto fault = ob::validate_connection(parsed->spec, *deps_.catalogue)) {
            refuse_error(req, res, action, target, *fault, parsed->spec.slug);
            return std::nullopt;
        }
        // A replace may omit the credential; the store then demands it if the destination moved.
        if (mode == ob::BodyMode::Create || parsed->credential) {
            std::optional<ob::CredentialInput> credential;
            if (parsed->credential)
                credential = parsed->credential->input();
            if (const auto fault = ob::validate_credential(parsed->spec, credential)) {
                refuse_error(req, res, action, target, *fault, parsed->spec.slug);
                return std::nullopt;
            }
        }
        if (parsed->spec.tls && parsed->spec.tls->has_client_certificate() &&
            !client_identity_loads(req, res, action, target, *parsed->spec.tls, parsed->spec.slug))
            return std::nullopt;
        return std::optional<ob::ConnectionRequest>{std::move(*parsed)};
    };

    // The destination check of a new or changed host.
    const auto host_admitted = [this, refuse,
                                refuse_error](const httplib::Request& req, httplib::Response& res,
                                              const Action& action, const std::string& target,
                                              const ob::ConnectionSpec& spec) {
        switch (
            ob::judge_host(spec, deps_.lookup, deps_.resolver_pool, deps_.address_rules.get())) {
        case ob::HostVerdict::Allowed:
            return true;
        case ob::HostVerdict::Refused:
            refuse_error(req, res, action, target, ob::ConnectionError::DestinationRefused,
                         spec.slug);
            return false;
        case ob::HostVerdict::Unresolved:
            refuse(req, res, action, target, "host_unresolved", spec.slug, 400,
                   "the host did not resolve to a public address", true, false, {});
            return false;
        case ob::HostVerdict::OwnAddressesUnknown:
            warn_own_addresses_unavailable(spec.slug);
            refuse(req, res, action, target, "own_addresses_unavailable", spec.slug, 503,
                   "this server's own addresses could not be determined", false, true, {});
            return false;
        case ob::HostVerdict::Busy:
            break;
        }
        refuse(req, res, action, target, "resolver_busy", spec.slug, 503,
               "too many host names are being looked up", false, true, {});
        return false;
    };

    // The same check for the token endpoint of an oauth2_client_credentials connection: the
    // client secret is sent there, so its host is held to the same rule as the connection's own.
    const auto token_host_admitted = [this, refuse](const httplib::Request& req,
                                                    httplib::Response& res, const Action& action,
                                                    const std::string& target,
                                                    const ob::ConnectionSpec& spec) {
        switch (ob::judge_token_host(spec, deps_.lookup, deps_.resolver_pool,
                                     deps_.address_rules.get())) {
        case ob::HostVerdict::Allowed:
            return true;
        case ob::HostVerdict::Refused:
            refuse(req, res, action, target, "token_destination_refused", spec.slug, 400,
                   "destination refused: the token host must be a public address that is not "
                   "one of this server's own",
                   true, false, {});
            return false;
        case ob::HostVerdict::Unresolved:
            refuse(req, res, action, target, "token_host_unresolved", spec.slug, 400,
                   "the token host did not resolve to a public address", true, false, {});
            return false;
        case ob::HostVerdict::OwnAddressesUnknown:
            warn_own_addresses_unavailable(spec.slug);
            refuse(req, res, action, target, "own_addresses_unavailable", spec.slug, 503,
                   "this server's own addresses could not be determined", false, true, {});
            return false;
        case ob::HostVerdict::Busy:
            break;
        }
        refuse(req, res, action, target, "resolver_busy", spec.slug, 503,
               "too many host names are being looked up", false, true, {});
        return false;
    };

    // The success row and the reply: the status stands even when the row is lost.
    // The outcome row says `success` unless the caller names another result: a credential test
    // that ran and did not pass is a `failure` row with the 200.
    const auto succeed = [this](const httplib::Request& req, httplib::Response& res,
                                const Action& action, const std::string& target,
                                const std::string& detail_text, int status, json data,
                                const char* result = "success") {
        if (!detail::emit_behavioral_audit(deps_.audit_fn, req, res, action.verb, result,
                                           kTargetType, target, detail_text))
            data["audit_persisted"] = false;
        res.status = status;
        res.set_content(ok_json(std::move(data)), "application/json");
    };

    // The view after a committed write; only the id when it cannot be read back.
    const auto reread = [this](std::int64_t id) {
        const auto now = deps_.store->get(id);
        return now ? ob::connection_view(*now, *deps_.catalogue) : json{{"id", id}};
    };

    // The reply of a stage, promote or discard. The numbers are the ones that call committed. The
    // view is read back after the commit, so it is the reply only when it holds both of them:
    // another call may have written the row first, and its numbers are never reported as this
    // call's. Otherwise the reply is the id and the committed numbers, which a caller can act on.
    const auto reply_of = [this](std::int64_t id, const ob::CredentialNumbers& numbers) {
        const auto now = deps_.store->get(id);
        if (now && now->revision == numbers.revision && now->next_revision == numbers.next_revision)
            return ob::connection_view(*now, *deps_.catalogue);
        return json{
            {"id", id}, {"revision", numbers.revision}, {"next_revision", numbers.next_revision}};
    };

    // The connection a mutation names, or nullopt when it was answered.
    const auto target_of = [this,
                            refuse_error](const httplib::Request& req, httplib::Response& res,
                                          const Action& action,
                                          const std::string& raw) -> std::optional<ob::Connection> {
        const auto id = parse_id(raw);
        if (!id) {
            refuse_error(req, res, action, "invalid-id", ob::ConnectionError::NotFound);
            return std::nullopt;
        }
        auto current = deps_.store->get(*id);
        if (!current) {
            refuse_error(req, res, action, audit_target(raw), current.error());
            return std::nullopt;
        }
        return std::move(*current);
    };

    sink.Get("/api/v1/outbound/connections", [this, read_gate](const httplib::Request& req,
                                                               httplib::Response& res) {
        if (!read_gate(req, res))
            return;
        const auto list = deps_.store->list();
        if (!list) {
            store_error(res, list.error());
            return;
        }
        json connections = json::array();
        for (const auto& c : *list)
            connections.push_back(ob::connection_view(c, *deps_.catalogue));
        res.set_content(
            ok_json(json{{"connections", std::move(connections)}, {"total", list->size()}}),
            "application/json");
    });

    // Per-connection queue depth, circuit state and health. Reads no connection store row itself:
    // the closure builds the report. Two read permissions, the connection one first; the second is
    // the all-submitters read, because the counts cover every submitter's requests.
    sink.Get("/api/v1/outbound/connections/health",
             [this, unwired](const httplib::Request& req, httplib::Response& res) {
                 (void)prepare(res);
                 if (unwired(res)) {
                     return;
                 }
                 if (!deps_.auth_fn(req, res)) {
                     return;
                 }
                 if (!deps_.perm_fn(req, res, "OutboundConnection", "Read")) {
                     return;
                 }
                 if (!deps_.perm_fn(req, res, "OutboundRequestAll", "Read")) {
                     return;
                 }
                 if (!deps_.health_fn) {
                     store_error(res, ob::ConnectionError::StoreUnavailable);
                     return;
                 }
                 const auto report = deps_.health_fn();
                 if (!report) {
                     store_error(res, report.error());
                     return;
                 }
                 res.set_content(ok_json(ob::health_json(*report)), "application/json");
             });

    sink.Get(R"(/api/v1/outbound/connections/([0-9]+))",
             [this, read_gate](const httplib::Request& req, httplib::Response& res) {
                 if (!read_gate(req, res))
                     return;
                 const auto id = parse_id(req.matches[1].str());
                 if (!id) {
                     store_error(res, ob::ConnectionError::NotFound);
                     return;
                 }
                 const auto found = deps_.store->get(*id);
                 if (!found) {
                     store_error(res, found.error());
                     return;
                 }
                 res.set_content(ok_json(ob::connection_view(*found, *deps_.catalogue)),
                                 "application/json");
             });

    sink.Post("/api/v1/outbound/connections",
              [this, write_gate, store_ready, read_body, host_admitted, token_host_admitted,
               refuse_error, succeed, reread](const httplib::Request& req, httplib::Response& res) {
                  const auto session = write_gate(req, res, kCreate, "new");
                  if (!session)
                      return;
                  if (deps_.step_up_fn &&
                      !deps_.step_up_fn(req, res, *session, "POST /api/v1/outbound/connections"))
                      return;
                  if (!store_ready(res))
                      return;
                  const auto body = read_body(req, res, kCreate, "new", ob::BodyMode::Create);
                  if (!body || !host_admitted(req, res, kCreate, "new", body->spec))
                      return;
                  // A token host equal to the host just judged is not looked up again.
                  if (body->spec.auth == ob::AuthScheme::OAuth2ClientCredentials &&
                      body->spec.oauth.token_host != body->spec.host &&
                      !token_host_admitted(req, res, kCreate, "new", body->spec))
                      return;
                  std::optional<ob::CredentialInput> credential;
                  if (body->credential)
                      credential = body->credential->input();
                  const auto detail_text = ob::connection_audit_detail(
                      detail::ensure_correlation_id(res), body->spec,
                      credential ? ob::CredentialChange::Set : ob::CredentialChange::None);
                  if (!detail::audit_attempted(deps_.audit_fn, req, res, kCreate.verb, kTargetType,
                                               "new", detail_text))
                      return;
                  const auto made = deps_.store->create(body->spec, credential);
                  if (!made) {
                      refuse_error(req, res, kCreate, "new", made.error(), body->spec.slug);
                      return;
                  }
                  const auto id = std::to_string(*made);
                  res.set_header("Location", "/api/v1/outbound/connections/" + id);
                  succeed(req, res, kCreate, id, detail_text, 201, reread(*made));
              });

    sink.Put(R"(/api/v1/outbound/connections/([0-9]+))",
             [this, write_gate, store_ready, read_body, target_of, host_admitted,
              token_host_admitted, refuse_error, succeed,
              reread](const httplib::Request& req, httplib::Response& res) {
                 const std::string raw = req.matches[1].str();
                 const std::string target = audit_target(raw);
                 const auto session = write_gate(req, res, kUpdate, target);
                 if (!session)
                     return;
                 if (deps_.step_up_fn &&
                     !deps_.step_up_fn(req, res, *session, "PUT /api/v1/outbound/connections/{id}"))
                     return;
                 if (!store_ready(res))
                     return;
                 const auto body = read_body(req, res, kUpdate, target, ob::BodyMode::Replace);
                 if (!body)
                     return;
                 const auto current = target_of(req, res, kUpdate, raw);
                 if (!current)
                     return;
                 if (tls_left_out_stale(*body, *current)) {
                     refuse_error(req, res, kUpdate, target, ob::ConnectionError::Changed,
                                  body->spec.slug);
                     return;
                 }
                 if (tls_left_out(*body, *current)) {
                     refuse_error(req, res, kUpdate, target, ob::ConnectionError::TlsRequired,
                                  body->spec.slug);
                     return;
                 }
                 if (!body->credential &&
                     ob::oauth_credential_must_be_resent(current->spec, body->spec)) {
                     refuse_error(req, res, kUpdate, target,
                                  ob::ConnectionError::CredentialRequired, body->spec.slug);
                     return;
                 }
                 // An unchanged host is not looked up again, so a name service outage blocks no
                 // replace that keeps it. The token host follows the same rule, and is not looked
                 // up a second time when it is the host that was just judged.
                 const bool host_moved = body->spec.host != current->spec.host;
                 if (host_moved && !host_admitted(req, res, kUpdate, target, body->spec))
                     return;
                 if (body->spec.auth == ob::AuthScheme::OAuth2ClientCredentials &&
                     body->spec.oauth.token_host != current->spec.oauth.token_host &&
                     !(host_moved && body->spec.oauth.token_host == body->spec.host) &&
                     !token_host_admitted(req, res, kUpdate, target, body->spec))
                     return;
                 std::optional<ob::CredentialInput> credential;
                 if (body->credential)
                     credential = body->credential->input();
                 const auto change =
                     credential ? ob::CredentialChange::Set : snapshot_credential(body->spec);
                 const auto detail_text = ob::connection_audit_detail(
                     detail::ensure_correlation_id(res), body->spec, change, &current->spec);
                 if (!detail::audit_attempted(deps_.audit_fn, req, res, kUpdate.verb, kTargetType,
                                              target, detail_text))
                     return;
                 const auto done =
                     deps_.store->update(current->id, body->revision, body->spec, credential);
                 if (!done) {
                     refuse_error(req, res, kUpdate, target, done.error(), body->spec.slug);
                     return;
                 }
                 // A replace that drops a staged credential says so on its success row.
                 succeed(req, res, kUpdate, target,
                         done->staged_dropped ? detail_text + std::string{ob::kStagedDroppedNote}
                                              : detail_text,
                         200, reread(current->id));
             });

    sink.Delete(R"(/api/v1/outbound/connections/([0-9]+))", [this, write_gate, store_ready,
                                                             target_of, refuse_error,
                                                             succeed](const httplib::Request& req,
                                                                      httplib::Response& res) {
        const std::string raw = req.matches[1].str();
        const std::string target = audit_target(raw);
        const auto session = write_gate(req, res, kDelete, target);
        if (!session)
            return;
        if (deps_.step_up_fn &&
            !deps_.step_up_fn(req, res, *session, "DELETE /api/v1/outbound/connections/{id}"))
            return;
        if (!store_ready(res))
            return;
        const auto current = target_of(req, res, kDelete, raw);
        if (!current)
            return;
        const auto detail_text = ob::connection_audit_detail(
            detail::ensure_correlation_id(res), current->spec, removal_credential(current->spec));
        if (!detail::audit_attempted(deps_.audit_fn, req, res, kDelete.verb, kTargetType, target,
                                     detail_text))
            return;
        const auto done = deps_.store->remove(current->id);
        if (!done) {
            refuse_error(req, res, kDelete, target, done.error(), current->spec.slug);
            return;
        }
        succeed(req, res, kDelete, target, detail_text, 200,
                json{{"id", current->id}, {"removed", true}});
    });

    // Pause and resume differ only in the flag. Neither looks a name up: the stop switch must
    // work during a name service outage.
    const auto set_flag = [this, target_of, refuse_error, succeed,
                           reread](const httplib::Request& req, httplib::Response& res,
                                   const Action& action, bool paused) {
        const std::string raw = req.matches[1].str();
        const std::string target = audit_target(raw);
        const auto current = target_of(req, res, action, raw);
        if (!current)
            return;
        const auto detail_text = ob::connection_audit_detail(
            detail::ensure_correlation_id(res), current->spec, snapshot_credential(current->spec));
        if (!detail::audit_attempted(deps_.audit_fn, req, res, action.verb, kTargetType, target,
                                     detail_text))
            return;
        const auto done = deps_.store->set_paused(current->id, paused);
        if (!done) {
            refuse_error(req, res, action, target, done.error(), current->spec.slug);
            return;
        }
        succeed(req, res, action, target, detail_text, 200, reread(current->id));
    };

    // Stage, promote and discard differ in the body and in one store call. The numbers passed to
    // the store are the BODY's, never those of the read made here: that read only names the
    // connection in the audit row and judges a staged credential against the stored scheme, and
    // the store compares the caller's numbers against the row it locks.
    const auto credential_op = [this, target_of, refuse, refuse_error, succeed,
                                reply_of](const httplib::Request& req, httplib::Response& res,
                                          const Action& action, ob::CredentialOp op) {
        const std::string raw = req.matches[1].str();
        const std::string target = audit_target(raw);
        if (req.body.size() > ob::kConnectionBodyMaxBytes) {
            rest_error(res, 413, "request body too large", false, {}, "body_too_large");
            return;
        }
        // Known residual, as for a create: `req.body` is the HTTP library's buffer and holds the
        // plaintext credential of a stage until the request ends. parse_credential_body zeroes the
        // parsed credential strings it builds.
        auto parsed = ob::parse_credential_body(req.body, op);
        if (!parsed) {
            refuse(req, res, action, target, "bad_body", {}, 400, parsed.error().message, true,
                   false, {});
            return;
        }
        const auto current = target_of(req, res, action, raw);
        if (!current)
            return;
        std::optional<ob::CredentialInput> credential;
        if (parsed->credential) {
            credential = parsed->credential->input();
            if (const auto fault = ob::validate_credential(current->spec, credential)) {
                refuse_error(req, res, action, target, *fault, current->spec.slug);
                return;
            }
        }
        const auto detail_text = ob::credential_audit_detail(
            detail::ensure_correlation_id(res), current->spec,
            op == ob::CredentialOp::Discard ? std::nullopt
                                            : std::optional<std::int64_t>{parsed->revision},
            parsed->next_revision);
        if (!detail::audit_attempted(deps_.audit_fn, req, res, action.verb, kTargetType, target,
                                     detail_text))
            return;
        const auto done = [&] {
            switch (op) {
            case ob::CredentialOp::Stage:
                // parse_credential_body always reads a credential for a stage.
                if (!credential)
                    return ob::OutboundConnectionStore::Result<ob::CredentialNumbers>{
                        std::unexpected(ob::ConnectionError::CredentialRequired)};
                return deps_.store->stage(current->id, parsed->revision, parsed->next_revision,
                                          *credential);
            case ob::CredentialOp::Promote:
                return deps_.store->promote(current->id, parsed->revision, parsed->next_revision);
            case ob::CredentialOp::Test: // answered by credential_test, never by this handler
                return ob::OutboundConnectionStore::Result<ob::CredentialNumbers>{
                    std::unexpected(ob::ConnectionError::DbError)};
            case ob::CredentialOp::Discard:
                break;
            }
            return deps_.store->discard(current->id, parsed->next_revision);
        }();
        if (!done) {
            refuse_error(req, res, action, target, done.error(), current->spec.slug);
            return;
        }
        // The success row and the reply carry the numbers this call committed.
        succeed(req, res, action, target, ob::credential_success_detail(detail_text, *done), 200,
                reply_of(current->id, *done));
    };

    // The test of a staged credential. The route asks for the store first. Checks here, in order:
    // the body, the connection, the scheme, the two numbers, the staged value, the limits, the
    // attempted row; then the one call and the outcome row. The numbers passed on are the BODY's,
    // as for a promote. A test that ran answers 200 whatever the token endpoint said; its outcome
    // row says `success` only for a pass.
    const auto credential_test = [this, target_of, refuse, refuse_error,
                                  succeed](const httplib::Request& req, httplib::Response& res,
                                           const Action& action) {
        const std::string raw = req.matches[1].str();
        const std::string target = audit_target(raw);
        if (req.body.size() > ob::kConnectionBodyMaxBytes) {
            rest_error(res, 413, "request body too large", false, {}, "body_too_large");
            return;
        }
        const auto parsed = ob::parse_credential_body(req.body, ob::CredentialOp::Test);
        if (!parsed) {
            refuse(req, res, action, target, "bad_body", {}, 400, parsed.error().message, true,
                   false, {});
            return;
        }
        const auto current = target_of(req, res, action, raw);
        if (!current)
            return;
        const std::string& slug = current->spec.slug;
        if (current->spec.auth != ob::AuthScheme::OAuth2ClientCredentials) {
            refuse_error(req, res, action, target, ob::ConnectionError::TestNotSupported, slug);
            return;
        }
        if (current->revision != parsed->revision ||
            current->next_revision != parsed->next_revision) {
            refuse_error(req, res, action, target, ob::ConnectionError::Changed, slug);
            return;
        }
        if (!current->next_staged_at) {
            refuse_error(req, res, action, target, ob::ConnectionError::NextMissing, slug);
            return;
        }
        auto permit = deps_.trial->admit(current->id);
        if (!permit) {
            // The denial's own time is the hint, in the header and the body.
            const auto& denied = permit.error();
            const auto r = ob::refusal_of(denied.error);
            refuse(req, res, action, target, ob::connection_error_name(denied.error), slug,
                   r.status, r.message, r.caller_fault, r.retryable, r.remediation,
                   denied.retry_after.count());
            return;
        }
        const auto detail_text =
            ob::credential_audit_detail(detail::ensure_correlation_id(res), current->spec,
                                        parsed->revision, parsed->next_revision);
        // No row, no call: the permit goes back when this returns.
        if (!detail::audit_attempted(deps_.audit_fn, req, res, action.verb, kTargetType, target,
                                     detail_text))
            return;
        std::expected<ob::TrialResult, ob::ConnectionError> outcome =
            std::unexpected(ob::ConnectionError::DbError);
        try {
            outcome = deps_.trial->run(std::move(*permit), parsed->revision, parsed->next_revision);
        } catch (...) {
            // The place is back (the permit is the trial's parameter). The log line, the row and
            // the answer carry no text of the exception. The call may have been made, so the
            // retry time is the whole interval.
            log_test_failed(current->id);
            (void)detail::emit_behavioral_audit(
                deps_.audit_fn, req, res, action.verb, "failure", kTargetType, target,
                ob::refusal_audit_detail(detail::ensure_correlation_id(res), "test_failed", slug));
            rest_error(res, 503, "the credential test could not be completed", true, {},
                       "test_failed", kTestFailedRetryMs);
            return;
        }
        if (!outcome) {
            refuse_error(req, res, action, target, outcome.error(), slug);
            return;
        }
        const ob::CredentialNumbers tested{parsed->revision, parsed->next_revision};
        succeed(req, res, action, target, ob::credential_test_detail(detail_text, *outcome), 200,
                ob::credential_test_view(current->id, tested, *outcome),
                outcome->result == "ok" ? "success" : "failure");
    };

    sink.Post(R"(/api/v1/outbound/connections/([0-9]+)/pause)",
              [this, write_gate, store_ready, set_flag](const httplib::Request& req,
                                                        httplib::Response& res) {
                  const auto session =
                      write_gate(req, res, kPause, audit_target(req.matches[1].str()));
                  if (!session)
                      return;
                  if (deps_.step_up_fn &&
                      !deps_.step_up_fn(req, res, *session,
                                        "POST /api/v1/outbound/connections/{id}/pause"))
                      return;
                  if (store_ready(res))
                      set_flag(req, res, kPause, true);
              });
    sink.Post(R"(/api/v1/outbound/connections/([0-9]+)/resume)",
              [this, write_gate, store_ready, set_flag](const httplib::Request& req,
                                                        httplib::Response& res) {
                  const auto session =
                      write_gate(req, res, kResume, audit_target(req.matches[1].str()));
                  if (!session)
                      return;
                  if (deps_.step_up_fn &&
                      !deps_.step_up_fn(req, res, *session,
                                        "POST /api/v1/outbound/connections/{id}/resume"))
                      return;
                  if (store_ready(res))
                      set_flag(req, res, kResume, false);
              });

    // The next credential of a connection (stage, promote, discard). Each is a mutation under
    // the same gates, with its step-up label written out at its own call.
    sink.Post(R"(/api/v1/outbound/connections/([0-9]+)/credential/stage)",
              [this, write_gate, store_ready, credential_op](const httplib::Request& req,
                                                             httplib::Response& res) {
                  const auto session =
                      write_gate(req, res, kStage, audit_target(req.matches[1].str()));
                  if (!session)
                      return;
                  if (deps_.step_up_fn &&
                      !deps_.step_up_fn(req, res, *session,
                                        "POST /api/v1/outbound/connections/{id}/credential/stage"))
                      return;
                  if (store_ready(res))
                      credential_op(req, res, kStage, ob::CredentialOp::Stage);
              });
    sink.Post(
        R"(/api/v1/outbound/connections/([0-9]+)/credential/promote)",
        [this, write_gate, store_ready, credential_op](const httplib::Request& req,
                                                       httplib::Response& res) {
            const auto session = write_gate(req, res, kPromote, audit_target(req.matches[1].str()));
            if (!session)
                return;
            if (deps_.step_up_fn &&
                !deps_.step_up_fn(req, res, *session,
                                  "POST /api/v1/outbound/connections/{id}/credential/promote"))
                return;
            if (store_ready(res))
                credential_op(req, res, kPromote, ob::CredentialOp::Promote);
        });
    sink.Post(
        R"(/api/v1/outbound/connections/([0-9]+)/credential/discard)",
        [this, write_gate, store_ready, credential_op](const httplib::Request& req,
                                                       httplib::Response& res) {
            const auto session = write_gate(req, res, kDiscard, audit_target(req.matches[1].str()));
            if (!session)
                return;
            if (deps_.step_up_fn &&
                !deps_.step_up_fn(req, res, *session,
                                  "POST /api/v1/outbound/connections/{id}/credential/discard"))
                return;
            if (store_ready(res))
                credential_op(req, res, kDiscard, ob::CredentialOp::Discard);
        });
    // The test of the staged credential: the same gates and step-up as a promote, then the
    // trial. An unwired trial answers 503 before any gate, like an unwired auth or permission gate.
    sink.Post(
        R"(/api/v1/outbound/connections/([0-9]+)/credential/test)",
        [this, write_gate, store_ready, credential_test](const httplib::Request& req,
                                                         httplib::Response& res) {
            if (deps_.trial == nullptr) {
                (void)prepare(res);
                rest_error(res, 503, "service unavailable"); // a wiring fault lasts until a restart
                return;
            }
            const auto session = write_gate(req, res, kTest, audit_target(req.matches[1].str()));
            if (!session)
                return;
            if (deps_.step_up_fn &&
                !deps_.step_up_fn(req, res, *session,
                                  "POST /api/v1/outbound/connections/{id}/credential/test"))
                return;
            if (store_ready(res))
                credential_test(req, res, kTest);
        });
}

} // namespace yuzu::server
