/**
 * test_outbound_resolution_routes.cpp -- PR 1.9: POST /api/v1/outbound/requests/{id}/cancel and
 * /resolve, and PR 2.4: POST .../replay and GET .../preview, over an in-process TestRouteSink (no
 * socket, no database): the gate order, the strict body parsers, the answer of each refusal, the
 * repeat answer, the preview's JSON, and what never reaches a body or an audit row. The service is
 * a fake behind the routes' closures; the service itself is tested in
 * test_outbound_resolution_service.cpp, and the real permission gate (service-scoped,
 * operator-tier and supervised MCP tokens) in test_auth_routes.cpp.
 */
#include "outbound_resolution_routes.hpp"

#include "body_cap_policy.hpp"
#include "step_up_policy.hpp"
#include "test_route_sink.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <expected>
#include <iterator>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::server;
using namespace yuzu::server::outbound;
using yuzu::server::test::TestRouteSink;
using json = nlohmann::json;

namespace {

constexpr const char* kId = "0b9b1f0e-6f0a-4c36-9f55-0f2f6f3a1111";
constexpr const char* kNoteMarker = "NOTEMARKER-ticket-4711";
constexpr const char* kRefMarker = "REFMARKER-INC0012345";

std::string path_of(std::string_view tail, std::string_view id = kId) {
    return "/api/v1/outbound/requests/" + std::string{id} + std::string{tail};
}

struct AuditRow {
    std::string action, result, target_type, target_id, detail;
};

struct CancelCall {
    Actor actor;
    std::string id;
    std::optional<std::string> note;
};

constexpr const char* kToken = "0123456789abcdef0123456789abcdef";
constexpr const char* kPersonalMarker = "PERSONAL-MARKER-jane.doe";
constexpr const char* kCredentialMarker = "CREDENTIAL-MARKER-s3cr3t";

/// A preview as the core builds it: the credential header named with a stand-in, one personal
/// variable masked.
ReplayPreview make_preview() {
    ReplayPreview p;
    p.request_id = kId;
    p.state = RequestState::Dead;
    p.next_generation = 2;
    p.guarantee = GuaranteeClass::ReceiverDedup;
    p.method = "POST";
    p.url = "https://vendor.example.com/api/tickets";
    p.headers = {{"Accept", "application/json", false}, {"X-Api-Key", "[credential]", true}};
    p.content_type = "application/json";
    p.body = R"({"summary":"[personal]"})";
    p.body_shown = true;
    p.masked = {"caller"};
    p.paused = false;
    p.preview_token = kToken;
    return p;
}

struct Harness {
    // The session and the gates.
    std::string username{"alice"};
    std::string auth_source{"api_token"}; // a token write needs no same-site Origin
    std::string principal_kind{"human"};
    std::string api_token_id;
    bool authenticated{true};
    std::optional<std::string> denied_op; // perm_fn refuses this operation
    bool step_up_ok{true};
    bool ready{true};
    bool wire_auth{true};
    std::vector<std::string> perm_calls;
    std::vector<std::string> step_up_labels;
    std::vector<AuditRow> audit;

    // The service.
    std::vector<CancelCall> cancels;
    std::vector<std::pair<Actor, ResolveCommand>> resolves;
    std::vector<std::pair<Actor, ReplayCommand>> replays;
    std::vector<std::pair<Actor, std::string>> previews;
    std::vector<RequestReadScope> preview_scopes; ///< the scope of each preview call
    ResolutionService::Result<ResolutionResult> cancel_answer{
        ResolutionResult{kId, RequestState::Cancelled, 1, false, true}};
    ResolutionService::Result<ResolutionResult> resolve_answer{
        ResolutionResult{kId, RequestState::Delivered, 1, false, true}};
    ResolutionService::Result<ResolutionResult> replay_answer{
        ResolutionResult{kId, RequestState::Pending, 2, false, true}};
    ResolutionService::Result<ReplayPreview> preview_answer{make_preview()};
    bool wire_replay{true};
    bool wire_preview{true};

    // The read scope of the preview.
    bool wire_scope{true};
    bool scope_all{false};                   ///< the resolver answers every submitter's requests
    std::string scope_name;                  ///< the resolver answers own(this); "": the user
    std::optional<RequestError> scope_error; ///< the resolver cannot decide
    std::vector<std::string> scope_users;    ///< the username each resolver call was given
    std::vector<std::string> scope_events;   ///< "scope" and "preview", in call order
    /// Ids that belong to another submitter: a preview of one under an own scope answers as an
    /// unknown id does.
    std::vector<std::string> foreign_ids;
    /// Ids no request has: a preview of one answers NotFound under every scope.
    std::vector<std::string> unknown_ids;

    OutboundResolutionRoutes routes;
    TestRouteSink sink; // after the route owner

    void start() {
        OutboundResolutionRoutes::Deps deps;
        if (wire_auth) {
            deps.auth_fn = [this](const httplib::Request&,
                                  httplib::Response& res) -> std::optional<auth::Session> {
                if (!authenticated) {
                    res.status = 401;
                    return std::nullopt;
                }
                return session();
            };
            deps.perm_fn = [this](const httplib::Request&, httplib::Response& res,
                                  const std::string& type, const std::string& op) {
                perm_calls.push_back(type + ":" + op);
                if (denied_op && *denied_op == op) {
                    res.status = 403;
                    res.set_content(R"({"error":{"code":403,"message":"no"}})", "application/json");
                    return false;
                }
                return true;
            };
        }
        deps.audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string& type,
                               const std::string& id, const std::string& detail) {
            audit.push_back({action, result, type, id, detail});
            return true;
        };
        deps.write_gate = WriteGate{
            [this](const httplib::Request&) -> std::optional<auth::Session> { return session(); },
            {}};
        deps.step_up_fn = [this](const httplib::Request&, httplib::Response& res,
                                 const auth::Session&, const std::string& label) {
            step_up_labels.push_back(label);
            if (!step_up_ok) {
                res.status = 401;
                return false;
            }
            return true;
        };
        deps.attribution_fn = [](const httplib::Request&) {
            return SubmitAttribution{"agent", "203.0.113.9", "test-agent", "sess-digest", "admin"};
        };
        deps.cancel_fn = [this](const Actor& actor, std::string_view id,
                                const std::optional<std::string>& note) {
            cancels.push_back({actor, std::string{id}, note});
            return cancel_answer;
        };
        deps.resolve_fn = [this](const Actor& actor, const ResolveCommand& command) {
            resolves.emplace_back(actor, command);
            return resolve_answer;
        };
        if (wire_replay)
            deps.replay_fn = [this](const Actor& actor, const ReplayCommand& command) {
                replays.emplace_back(actor, command);
                return replay_answer;
            };
        if (wire_preview)
            deps.preview_fn = [this](const Actor& actor, std::string_view id,
                                     const RequestReadScope& scope)
                -> ResolutionService::Result<ReplayPreview> {
                previews.emplace_back(actor, std::string{id});
                preview_scopes.push_back(scope);
                scope_events.push_back("preview");
                const bool foreign = std::find(foreign_ids.begin(), foreign_ids.end(), id) !=
                                     foreign_ids.end();
                const bool unknown = std::find(unknown_ids.begin(), unknown_ids.end(), id) !=
                                     unknown_ids.end();
                if (unknown || (foreign && scope.submitter()))
                    return std::unexpected(
                        ResolutionFailure{ResolutionError::NotFound, std::nullopt});
                return preview_answer;
            };
        if (wire_scope)
            deps.read_scope_fn = [this](const httplib::Request&, const std::string& user)
                -> std::expected<RequestReadScope, RequestError> {
                scope_users.push_back(user);
                scope_events.push_back("scope");
                if (scope_error)
                    return std::unexpected(*scope_error);
                if (scope_all)
                    return RequestReadScope::all();
                return RequestReadScope::own(scope_name.empty() ? user : scope_name);
            };
        deps.ready_fn = [this] {
            return ready;
        };
        routes.register_routes(sink, std::move(deps));
    }

    [[nodiscard]] auth::Session session() const {
        auth::Session s;
        s.username = username;
        s.role = auth::Role::admin;
        s.auth_source = auth_source;
        s.principal_kind = principal_kind;
        s.api_token_id = api_token_id;
        return s;
    }

    std::unique_ptr<httplib::Response> post(const std::string& path, const std::string& body = {}) {
        auto res = sink.dispatch("POST", path, body);
        REQUIRE(res);
        return res;
    }
    std::unique_ptr<httplib::Response> cancel(const std::string& body = {}) {
        return post(path_of("/cancel"), body);
    }
    std::unique_ptr<httplib::Response> resolve(const std::string& body) {
        return post(path_of("/resolve"), body);
    }
    std::unique_ptr<httplib::Response> replay(const std::string& body) {
        return post(path_of("/replay"), body);
    }
    std::unique_ptr<httplib::Response> preview(std::string_view id = kId) {
        auto res = sink.dispatch("GET", path_of("/preview", id), {});
        REQUIRE(res);
        return res;
    }
    [[nodiscard]] std::size_t service_calls() const {
        return cancels.size() + resolves.size() + replays.size() + previews.size();
    }
};

json replay_body() {
    return {{"expected_attempt_no", 2}, {"preview_token", kToken}};
}

json abandon_body() {
    return {{"action", "abandon"}, {"expected_attempt_no", 2}};
}
json delivered_body() {
    return {{"action", "delivered"}, {"expected_attempt_no", 2}, {"external_ref", kRefMarker}};
}
json send_again_body() {
    return {{"action", "send_again"}, {"expected_attempt_no", 2}, {"confirm_duplicate_risk", true}};
}

json body_of(const httplib::Response& res) {
    return json::parse(res.body);
}
bool has(const std::string& text, std::string_view needle) {
    return text.find(needle) != std::string::npos;
}
std::string replace_all(std::string text, std::string_view from, std::string_view to) {
    if (from.empty())
        return text;
    for (std::size_t at = text.find(from); at != std::string::npos;
         at = text.find(from, at + to.size()))
        text.replace(at, from.size(), to);
    return text;
}

} // namespace

// --- the pinned limits and rows --------------------------------------------------------------

TEST_CASE(
    "the body cap of a cancel, resolve or replay is 4 KiB and holds the longest note and reference",
    "[outbound_resolution_routes][caps]") {
    CHECK(kResolutionBodyMaxBytes == 4096);
    CHECK(kResolutionBodyMaxBytes >= 6 * (kMaxNoteBytes + kMaxExternalRefBytes));
    // Both routes fall under the one request row of body_cap_policy.hpp, which is wider.
    for (const char* tail : {"/cancel", "/resolve", "/replay"}) {
        const auto cap = resolve_body_cap("POST", path_of(tail));
        INFO(tail);
        CHECK(cap.path_class == "outbound_requests");
        CHECK(cap.max_body_bytes >= kResolutionBodyMaxBytes);
        CHECK(cap.requires_measurable);
    }
}

TEST_CASE("the three POST routes have a kRequired step-up row with the label the handler passes",
          "[outbound_resolution_routes][stepup]") {
    for (const char* tail : {"cancel", "resolve", "replay"}) {
        const auto* row = step_up_policy_for(
            "POST", std::string{"/api/v1/outbound/requests/([0-9A-Za-z-]{1,64})/"} + tail);
        INFO(tail);
        REQUIRE(row != nullptr);
        CHECK(row->cls == StepUpClass::kRequired);
        CHECK(step_up_policy_for_label("POST /api/v1/outbound/requests/{id}/" + std::string{tail}) ==
              row);
    }
}

// --- the gate order ---------------------------------------------------------------------------

TEST_CASE("cancel and resolve: an unwired gate answers 503 and the service is not asked",
          "[outbound_resolution_routes][auth]") {
    Harness h;
    h.wire_auth = false;
    h.start();
    CHECK(h.cancel()->status == 503);
    CHECK(h.resolve(abandon_body().dump())->status == 503);
    CHECK(h.service_calls() == 0);
}

TEST_CASE("cancel and resolve: no session answers 401 and nothing else runs",
          "[outbound_resolution_routes][auth]") {
    Harness h;
    h.authenticated = false;
    h.start();
    CHECK(h.cancel()->status == 401);
    CHECK(h.resolve(abandon_body().dump())->status == 401);
    CHECK(h.service_calls() == 0);
    CHECK(h.perm_calls.empty());
    CHECK(h.step_up_labels.empty());
}

TEST_CASE("cancel and resolve ask OutboundRequest:Write and no other operation",
          "[outbound_resolution_routes][auth]") {
    Harness h;
    h.start();
    CHECK(h.cancel()->status == 200);
    CHECK(h.resolve(abandon_body().dump())->status == 200);
    REQUIRE(h.perm_calls.size() == 2);
    CHECK(h.perm_calls[0] == "OutboundRequest:Write");
    CHECK(h.perm_calls[1] == "OutboundRequest:Write");
}

TEST_CASE("cancel and resolve: a caller without Write (no grant, or Read and Execute only) is "
          "refused 403 before step-up and before the service",
          "[outbound_resolution_routes][auth]") {
    Harness h;
    h.denied_op = "Write";
    h.start();
    CHECK(h.cancel()->status == 403);
    CHECK(h.resolve(abandon_body().dump())->status == 403);
    CHECK(h.service_calls() == 0);
    CHECK(h.step_up_labels.empty());
}

TEST_CASE("cancel and resolve: an engine principal is refused 403 with one denied row each",
          "[outbound_resolution_routes][auth]") {
    Harness h;
    h.principal_kind = "engine";
    h.auth_source = "engine_token";
    h.start();
    CHECK(h.cancel()->status == 403);
    CHECK(h.resolve(abandon_body().dump())->status == 403);
    CHECK(h.service_calls() == 0);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].action == "outbound.request.cancel");
    CHECK(h.audit[1].action == "outbound.request.resolve");
    for (const auto& row : h.audit) {
        CHECK(row.result == "denied");
        CHECK(row.target_type == "OutboundRequest");
        CHECK(row.target_id == kId);
    }
}

TEST_CASE("cancel and resolve: step-up runs with the pinned labels and a stale proof stops the call",
          "[outbound_resolution_routes][stepup]") {
    Harness h;
    h.start();
    CHECK(h.cancel()->status == 200);
    CHECK(h.resolve(abandon_body().dump())->status == 200);
    REQUIRE(h.step_up_labels.size() == 2);
    CHECK(h.step_up_labels[0] == "POST /api/v1/outbound/requests/{id}/cancel");
    CHECK(h.step_up_labels[1] == "POST /api/v1/outbound/requests/{id}/resolve");

    Harness stale;
    stale.step_up_ok = false;
    stale.start();
    CHECK(stale.cancel()->status == 401);
    CHECK(stale.resolve(send_again_body().dump())->status == 401);
    CHECK(stale.service_calls() == 0);
}

TEST_CASE("cancel and resolve: a service that is not open answers 503 with the 5 second hint",
          "[outbound_resolution_routes][auth]") {
    Harness h;
    h.ready = false;
    h.start();
    const auto a = h.cancel();
    const auto b = h.resolve(abandon_body().dump());
    for (const auto* res : {a.get(), b.get()}) {
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Retry-After") == "5");
        CHECK(body_of(*res)["error"]["retry_after_ms"] == 5000);
    }
    CHECK(h.service_calls() == 0);
}

TEST_CASE("cancel and resolve: a body over 4 KiB is 413 and the service is not asked",
          "[outbound_resolution_routes][caps]") {
    Harness h;
    h.start();
    const std::string big(kResolutionBodyMaxBytes + 1, ' ');
    CHECK(h.cancel(big)->status == 413);
    CHECK(h.resolve(big)->status == 413);
    CHECK(h.service_calls() == 0);
}

// --- what the service is given ---------------------------------------------------------------

TEST_CASE("cancel: the actor and the note reach the service; the id is the one in the path",
          "[outbound_resolution_routes][cancel]") {
    Harness h;
    h.api_token_id = "tok-1";
    h.start();
    const auto res = h.cancel(json{{"note", kNoteMarker}}.dump());
    REQUIRE(res->status == 200);
    REQUIRE(h.cancels.size() == 1);
    const auto& call = h.cancels[0];
    CHECK(call.actor.principal == "alice");
    CHECK(call.actor.surface == SubmitSurface::Rest);
    CHECK_FALSE(call.actor.correlation_id.empty());
    CHECK(call.actor.token_id == "tok-1");
    CHECK_FALSE(call.actor.approval_id.has_value());
    CHECK(call.actor.attribution.principal_class == "agent");
    CHECK(call.actor.attribution.source_ip == "203.0.113.9");
    CHECK(call.actor.attribution.user_agent == "test-agent");
    CHECK(call.actor.attribution.session_id == "sess-digest");
    CHECK(call.actor.attribution.principal_role == "admin");
    CHECK(call.id == kId);
    CHECK(call.note == kNoteMarker);

    const auto j = body_of(*res)["data"];
    CHECK(j["request_id"] == kId);
    CHECK(j["state"] == "cancelled");
    CHECK(j["generation"] == 1);
    CHECK(j["repeat"] == false);
    CHECK_FALSE(j.contains("audit_persisted"));
    CHECK(res->get_header_value("Cache-Control") == "no-store, private");
}

TEST_CASE("cancel: no body and an empty object are both a cancel with no note",
          "[outbound_resolution_routes][cancel]") {
    Harness h;
    h.start();
    CHECK(h.cancel()->status == 200);
    CHECK(h.cancel("{}")->status == 200);
    REQUIRE(h.cancels.size() == 2);
    CHECK_FALSE(h.cancels[0].note.has_value());
    CHECK_FALSE(h.cancels[1].note.has_value());
}

TEST_CASE("an API token id past the column is not recorded in the actor",
          "[outbound_resolution_routes][cancel]") {
    Harness h;
    h.api_token_id = std::string(kMaxTokenIdBytes + 1, 't');
    h.start();
    CHECK(h.cancel()->status == 200);
    REQUIRE(h.cancels.size() == 1);
    CHECK_FALSE(h.cancels[0].actor.token_id.has_value());
}

TEST_CASE("resolve: each action's command reaches the service as read",
          "[outbound_resolution_routes][resolve]") {
    Harness h;
    h.start();
    auto with_note = delivered_body();
    with_note["note"] = kNoteMarker;
    REQUIRE(h.resolve(with_note.dump())->status == 200);
    REQUIRE(h.resolve(send_again_body().dump())->status == 200);
    REQUIRE(h.resolve(abandon_body().dump())->status == 200);
    REQUIRE(h.resolves.size() == 3);

    const auto& d = h.resolves[0].second;
    CHECK(d.id == kId);
    CHECK(d.action == ResolveAction::Delivered);
    CHECK(d.expected_attempt_no == 2);
    CHECK(d.external_ref == kRefMarker);
    CHECK_FALSE(d.confirm_duplicate_risk);
    CHECK(d.note == kNoteMarker);

    const auto& s = h.resolves[1].second;
    CHECK(s.action == ResolveAction::SendAgain);
    CHECK(s.confirm_duplicate_risk);
    CHECK_FALSE(s.external_ref.has_value());
    CHECK_FALSE(s.note.has_value());

    const auto& a = h.resolves[2].second;
    CHECK(a.action == ResolveAction::Abandon);
    CHECK_FALSE(a.confirm_duplicate_risk);
    CHECK(h.resolves[0].first.principal == "alice");
    CHECK(h.resolves[0].first.surface == SubmitSurface::Rest);
    CHECK(h.resolves[0].first.attribution.principal_class == "agent");
    CHECK(h.resolves[0].first.attribution.source_ip == "203.0.113.9");
    CHECK(h.resolves[0].first.attribution.principal_role == "admin");
}

TEST_CASE("resolve: send_again without confirm_duplicate_risk reaches the service as not "
          "confirmed and the service's 422 is the answer",
          "[outbound_resolution_routes][resolve]") {
    Harness h;
    h.resolve_answer =
        std::unexpected(ResolutionFailure{ResolutionError::DuplicateRiskUnconfirmed, {}});
    h.start();
    const auto res = h.resolve(json{{"action", "send_again"}, {"expected_attempt_no", 2}}.dump());
    CHECK(res->status == 422);
    REQUIRE(h.resolves.size() == 1);
    CHECK_FALSE(h.resolves[0].second.confirm_duplicate_risk);
    const auto j = body_of(*res);
    CHECK(j["error"]["reason"] == "duplicate_risk_unconfirmed");
    CHECK(has(j["error"]["remediation"].get<std::string>(), "confirm_duplicate_risk"));
}

// --- the parsers ------------------------------------------------------------------------------

TEST_CASE("parse_resolve_body: the happy paths", "[outbound_resolution_routes][parser]") {
    const auto d = parse_resolve_body(delivered_body().dump());
    REQUIRE(d.has_value());
    CHECK(d->action == ResolveAction::Delivered);
    CHECK(d->expected_attempt_no == 2);
    CHECK(d->external_ref == kRefMarker);

    const auto s = parse_resolve_body(send_again_body().dump());
    REQUIRE(s.has_value());
    CHECK(s->action == ResolveAction::SendAgain);
    CHECK(s->confirm_duplicate_risk);

    // `false` is allowed with any action; the reference is optional for delivered.
    const auto a = parse_resolve_body(
        json{{"action", "abandon"}, {"expected_attempt_no", 1}, {"confirm_duplicate_risk", false}}
            .dump());
    REQUIRE(a.has_value());
    CHECK_FALSE(a->confirm_duplicate_risk);
    const auto bare = parse_resolve_body(
        json{{"action", "delivered"}, {"expected_attempt_no", 2147483647}}.dump());
    REQUIRE(bare.has_value());
    CHECK(bare->expected_attempt_no == 2147483647);
    CHECK_FALSE(bare->external_ref.has_value());
}

TEST_CASE("parse_resolve_body: every shape fault is refused with fixed text that names no value",
          "[outbound_resolution_routes][parser]") {
    const auto with = [](json base, const char* key, json value) {
        base[key] = std::move(value);
        return base.dump();
    };
    const auto without = [](json base, const char* key) {
        base.erase(key);
        return base.dump();
    };
    const std::vector<std::string> bad = {
        "",
        "[]",
        "7",
        R"({"action":"abandon",)",
        // An unknown key, and a key of nobody's body.
        with(abandon_body(), "extra", 1),
        with(abandon_body(), "expected_state", "pending"),
        // Missing required keys.
        without(abandon_body(), "action"),
        without(abandon_body(), "expected_attempt_no"),
        // The action.
        with(abandon_body(), "action", "resend"),
        with(abandon_body(), "action", "ABANDON"),
        with(abandon_body(), "action", ""),
        with(abandon_body(), "action", 1),
        with(abandon_body(), "action", json::array({"abandon"})),
        // The attempt number.
        with(abandon_body(), "expected_attempt_no", 0),
        with(abandon_body(), "expected_attempt_no", -1),
        with(abandon_body(), "expected_attempt_no", 2147483648LL),
        with(abandon_body(), "expected_attempt_no", 1.5),
        with(abandon_body(), "expected_attempt_no", "2"),
        with(abandon_body(), "expected_attempt_no", nullptr),
        // The reference: wrong action, wrong type, empty, over the limit, control byte.
        with(abandon_body(), "external_ref", "R-1"),
        with(send_again_body(), "external_ref", "R-1"),
        with(delivered_body(), "external_ref", 5),
        with(delivered_body(), "external_ref", ""),
        with(delivered_body(), "external_ref", std::string(kMaxExternalRefBytes + 1, 'r')),
        with(delivered_body(), "external_ref", std::string("a\x01"
                                                           "b")),
        with(delivered_body(), "external_ref", std::string("a\nb")),
        // The duplicate-risk flag: wrong type, and true with another action.
        with(send_again_body(), "confirm_duplicate_risk", "true"),
        with(send_again_body(), "confirm_duplicate_risk", 1),
        with(abandon_body(), "confirm_duplicate_risk", true),
        with(delivered_body(), "confirm_duplicate_risk", true),
        // The note: wrong type, over the limit, control byte.
        with(abandon_body(), "note", 5),
        with(abandon_body(), "note", std::string(kMaxNoteBytes + 1, 'n')),
        with(abandon_body(), "note", std::string("a\x01"
                                                 "b")),
        // A raw NUL and an escaped NUL.
        std::string{"{\"action\":\"abandon\",\"expected_attempt_no\":2,\"note\":\"a"} + '\0' +
            "b\"}",
        R"({"action":"abandon","expected_attempt_no":2,"note":"a\u0000b"})",
        // Not UTF-8.
        std::string("{\"action\":\"abandon\",\"expected_attempt_no\":2,\"note\":\"\xff\"}"),
    };
    for (const auto& text : bad) {
        INFO(text);
        const auto r = parse_resolve_body(text);
        REQUIRE_FALSE(r.has_value());
        CHECK_FALSE(r.error().message.empty());
        CHECK_FALSE(has(std::string{r.error().message}, "R-1"));
        CHECK_FALSE(has(std::string{r.error().message}, kRefMarker));
    }
}

TEST_CASE("parse_resolve_body: a duplicate key is refused", "[outbound_resolution_routes][parser]") {
    CHECK_FALSE(parse_resolve_body(
                    R"({"action":"abandon","action":"send_again","expected_attempt_no":2})")
                    .has_value());
    CHECK_FALSE(parse_resolve_body(
                    R"({"action":"abandon","expected_attempt_no":2,"expected_attempt_no":3})")
                    .has_value());
}

TEST_CASE("the longest note and reference are accepted by both parsers",
          "[outbound_resolution_routes][parser]") {
    auto body = delivered_body();
    body["external_ref"] = std::string(kMaxExternalRefBytes, 'r');
    body["note"] = std::string(kMaxNoteBytes, 'n');
    const auto r = parse_resolve_body(body.dump());
    REQUIRE(r.has_value());
    CHECK(r->external_ref->size() == kMaxExternalRefBytes);
    CHECK(r->note->size() == kMaxNoteBytes);
    const auto c = parse_cancel_body(json{{"note", std::string(kMaxNoteBytes, 'n')}}.dump());
    REQUIRE(c.has_value());
    REQUIRE(c->has_value());
    CHECK((*c)->size() == kMaxNoteBytes);
}

TEST_CASE("parse_cancel_body: only a note, and nothing that is not one object",
          "[outbound_resolution_routes][parser]") {
    const auto none = parse_cancel_body("");
    REQUIRE(none.has_value());
    CHECK_FALSE(none->has_value());
    CHECK(parse_cancel_body("{}").has_value());
    const std::vector<std::string> bad = {
        "[]",
        "null",
        "7",
        R"({"note":)",
        R"({"expected_state":"pending"})",
        R"({"note":"x","extra":1})",
        R"({"note":5})",
        R"({"note":"a","note":"b"})",
        json{{"note", std::string(kMaxNoteBytes + 1, 'n')}}.dump(),
        R"({"note":"a\u0000b"})",
    };
    for (const auto& text : bad) {
        INFO(text);
        const auto r = parse_cancel_body(text);
        REQUIRE_FALSE(r.has_value());
        CHECK_FALSE(r.error().message.empty());
    }
}

TEST_CASE("a bad body is 400 bad_body with one denied row, and the service is not asked",
          "[outbound_resolution_routes][parser]") {
    Harness h;
    h.start();
    auto bad_resolve = abandon_body();
    bad_resolve["note"] = 5;
    const auto a = h.resolve(bad_resolve.dump());
    const auto b = h.cancel(R"({"expected_state":"pending"})");
    CHECK(a->status == 400);
    CHECK(b->status == 400);
    CHECK(body_of(*a)["error"]["reason"] == "bad_body");
    CHECK(h.service_calls() == 0);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].action == "outbound.request.resolve");
    CHECK(h.audit[1].action == "outbound.request.cancel");
    for (const auto& row : h.audit) {
        CHECK(row.result == "denied");
        CHECK(has(row.detail, "reason=bad_body"));
        CHECK(row.target_id == kId);
    }
    // A refused delivered body never echoes the reference it held.
    auto wrong_action = delivered_body();
    wrong_action["action"] = "abandon";
    const auto c = h.resolve(wrong_action.dump());
    CHECK(c->status == 400);
    CHECK_FALSE(has(c->body, kRefMarker));
    CHECK_FALSE(has(h.audit.back().detail, kRefMarker));
}

TEST_CASE("an id that is not 1 to 64 characters of letters, digits and hyphens is no route",
          "[outbound_resolution_routes][parser]") {
    Harness h;
    h.start();
    for (const auto* tail : {"/cancel", "/resolve"}) {
        INFO(tail);
        const auto too_long =
            h.sink.dispatch("POST", path_of(tail, std::string(65, 'a')), abandon_body().dump());
        CHECK((too_long == nullptr || too_long->status == 404));
        const auto odd = h.sink.dispatch("POST", path_of(tail, "abc;def"), abandon_body().dump());
        CHECK((odd == nullptr || odd->status == 404));
    }
    CHECK(h.service_calls() == 0);
}

// --- the answers ------------------------------------------------------------------------------

TEST_CASE("every refusal of the service has its fixed status, reason, text and hint",
          "[outbound_resolution_routes][errors]") {
    struct Row {
        ResolutionError error;
        int status;
        const char* reason;
        std::uint32_t hint;
    };
    const Row rows[] = {
        {ResolutionError::BadRequest, 400, "bad_request", 0},
        {ResolutionError::NotFound, 404, "not_found", 0},
        {ResolutionError::WrongState, 409, "wrong_state", 0},
        {ResolutionError::AttemptMismatch, 409, "attempt_mismatch", 0},
        {ResolutionError::InFlight, 409, "in_flight", 0},
        {ResolutionError::DuplicateRiskUnconfirmed, 422, "duplicate_risk_unconfirmed", 0},
        {ResolutionError::PayloadExpired, 409, "payload_expired", 0},
        {ResolutionError::PreviewStale, 409, "preview_stale", 0},
        {ResolutionError::NotReplayable, 422, "not_replayable", 0},
        {ResolutionError::QueueFull, 429, "queue_full", 30},
        {ResolutionError::EffectUnknown, 409, "effect_unknown", 0},
        {ResolutionError::Unavailable, 503, "unavailable", 5},
        {ResolutionError::OutcomeUnknown, 503, "outcome_unknown", 0},
        {ResolutionError::CheckOpen, 409, "check_open", 0},
        {ResolutionError::DuplicateFound, 409, "duplicate_found", 0},
    };
    // The table covers every code of the enum.
    CHECK(std::size(rows) == static_cast<std::size_t>(ResolutionError::kCount));
    for (const auto& row : rows) {
        const auto refusal = resolution_refusal_of(row.error);
        INFO(row.reason);
        CHECK(refusal.status == row.status);
        CHECK(refusal.reason == row.reason);
        CHECK(refusal.message == resolution_error_message(row.error));
        CHECK(refusal.retry_after_seconds == row.hint);
        CHECK(refusal.caller_fault == (row.error != ResolutionError::Unavailable &&
                                       row.error != ResolutionError::QueueFull &&
                                       row.error != ResolutionError::OutcomeUnknown));

        for (const bool is_cancel : {true, false}) {
            Harness h;
            auto& answer = is_cancel ? h.cancel_answer : h.resolve_answer;
            answer = std::unexpected(ResolutionFailure{row.error, std::nullopt});
            h.start();
            const auto res = is_cancel ? h.cancel() : h.resolve(abandon_body().dump());
            CHECK(res->status == row.status);
            const auto j = body_of(*res);
            CHECK(j["error"]["reason"] == row.reason);
            CHECK(j["error"]["message"] == std::string{resolution_error_message(row.error)});
            if (row.hint > 0) {
                CHECK(res->get_header_value("Retry-After") == std::to_string(row.hint));
                CHECK(j["error"]["retry_after_ms"] == row.hint * 1000);
            } else {
                CHECK(res->get_header_value("Retry-After").empty());
                CHECK(j["error"]["retry_after_ms"].is_null());
            }
            CHECK_FALSE(j.contains("data"));
        }
    }
}

TEST_CASE("every refusal that advises a new request asks for the vendor search first",
          "[outbound_resolution_routes][errors][replay]") {
    std::set<std::string> advising;
    for (std::size_t i = 0; i < static_cast<std::size_t>(ResolutionError::kCount); ++i) {
        const auto refusal = resolution_refusal_of(static_cast<ResolutionError>(i));
        const std::string text = std::string{refusal.message} + " | " +
                                 std::string{refusal.remediation};
        if (!has(text, "submit a new request") && !has(text, "Submit a new request"))
            continue;
        INFO(refusal.reason << ": " << text);
        advising.insert(std::string{refusal.reason});
        // An unknown outcome sends every caller to the vendor, whatever the request shows.
        if (refusal.reason == "effect_unknown") {
            CHECK(has(text, "check the vendor"));
            continue;
        }
        const std::string advice{refusal.remediation};
        CHECK(has(advice, "search the vendor for the record"));
        // The condition uses fields a cancel keeps, not the reason, which it replaces, and the
        // attempt number, because the outcome shows only the last settled attempt.
        CHECK(has(advice, "attempt_no is 0 or 1"));
        CHECK(has(advice, "outcome is absent or not_sent"));
        CHECK(has(advice, "generation is 1"));
        CHECK(has(advice, "state is not sending, needs_resolution, delivered or abandoned"));
        CHECK(has(advice, "If you cannot read it, search"));
        CHECK_FALSE(has(text, reason::kRejectedByVendor));
        CHECK_FALSE(has(text, reason::kThrottleBeyondHorizon));
        CHECK(has(advice, "Do not submit if state is delivered or the record is there"));
        CHECK(has(advice, "finds nothing is not proof"));
    }
    CHECK(advising == std::set<std::string>{"effect_unknown", "not_replayable", "payload_expired"});
    const std::string expired{resolution_refusal_of(ResolutionError::PayloadExpired).message};
    CHECK(has(expired, "search of the vendor for the record unless the request shows that "
                       "nothing was sent"));
    // The search comes after the step that ends the request.
    const std::string blocked{resolution_refusal_of(ResolutionError::NotReplayable).remediation};
    const auto ends = blocked.find("after cancelling this one");
    REQUIRE(ends != std::string::npos);
    CHECK(ends < blocked.find("search the vendor for the record"));
}

TEST_CASE("a refusal that found the request in a state names that state in the remediation",
          "[outbound_resolution_routes][errors]") {
    for (const auto error :
         {ResolutionError::WrongState, ResolutionError::AttemptMismatch, ResolutionError::InFlight,
          ResolutionError::CheckOpen, ResolutionError::DuplicateFound}) {
        Harness h;
        h.resolve_answer = std::unexpected(ResolutionFailure{error, RequestState::Delivered});
        h.start();
        const auto res = h.resolve(abandon_body().dump());
        CHECK(res->status == 409);
        const auto text = body_of(*res)["error"]["remediation"].get<std::string>();
        INFO(text);
        CHECK(has(text, "the request is now delivered"));
    }
    // Without a state the fixed remediation stands alone.
    Harness h;
    h.resolve_answer =
        std::unexpected(ResolutionFailure{ResolutionError::WrongState, std::nullopt});
    h.start();
    const auto text =
        body_of(*h.resolve(abandon_body().dump()))["error"]["remediation"].get<std::string>();
    CHECK_FALSE(has(text, "the request is now"));
    CHECK_FALSE(text.empty());
}

TEST_CASE("the wrong_state remediation of a cancel names a dead request that has an ordering key",
          "[outbound_resolution_routes][errors][outbound_ordering]") {
    const auto refusal = resolution_refusal_of(ResolutionError::WrongState);
    const std::string text{refusal.remediation};
    CHECK(has(text, "pending or retry_wait, or dead with an ordering key, can be cancelled"));
    // The name and the status are the ones every wrong state has.
    CHECK(refusal.reason == "wrong_state");
    CHECK(refusal.status == 409);
}

TEST_CASE("cancel: a cancel of a dead request that has an ordering key is the same route and "
          "answer",
          "[outbound_resolution_routes][cancel][outbound_ordering]") {
    Harness h;
    // The service decides the state rule; the route passes the id through and answers the result.
    h.cancel_answer = ResolutionResult{kId, RequestState::Cancelled, 1, false, true};
    h.start();
    const auto res = h.cancel();
    REQUIRE(res->status == 200);
    REQUIRE(h.cancels.size() == 1);
    CHECK(h.cancels[0].id == kId);
    CHECK(body_of(*res)["data"]["state"] == "cancelled");

    // A dead request with no key is the service's wrong_state, with the state named.
    Harness plain;
    plain.cancel_answer =
        std::unexpected(ResolutionFailure{ResolutionError::WrongState, RequestState::Dead});
    plain.start();
    const auto refused = plain.cancel();
    CHECK(refused->status == 409);
    const auto j = body_of(*refused);
    CHECK(j["error"]["reason"] == "wrong_state");
    CHECK(has(j["error"]["remediation"].get<std::string>(), "the request is now dead"));
}

TEST_CASE("a repeat of an applied action is 200 with repeat true, and the route writes no row",
          "[outbound_resolution_routes][repeat]") {
    Harness h;
    h.resolve_answer = ResolutionResult{kId, RequestState::Abandoned, 3, true, true};
    h.cancel_answer = ResolutionResult{kId, RequestState::Cancelled, 1, true, true};
    h.start();
    const auto a = h.resolve(abandon_body().dump());
    CHECK(a->status == 200);
    CHECK(body_of(*a)["data"]["repeat"] == true);
    CHECK(body_of(*a)["data"]["state"] == "abandoned");
    CHECK(body_of(*a)["data"]["generation"] == 3);
    const auto c = h.cancel();
    CHECK(c->status == 200);
    CHECK(body_of(*c)["data"]["repeat"] == true);
    // The audit rows of an action are the service's; the route wrote none.
    CHECK(h.audit.empty());
    CHECK(h.resolves.size() == 1);
    CHECK(h.cancels.size() == 1);
}

TEST_CASE("a lost outcome audit row keeps the 200 and says so",
          "[outbound_resolution_routes][audit]") {
    Harness h;
    h.resolve_answer = ResolutionResult{kId, RequestState::Delivered, 1, false, false};
    h.cancel_answer = ResolutionResult{kId, RequestState::Cancelled, 1, false, false};
    h.start();
    const auto a = h.cancel();
    const auto b = h.resolve(delivered_body().dump());
    for (const auto* res : {a.get(), b.get()}) {
        CHECK(res->status == 200);
        CHECK(body_of(*res)["data"]["audit_persisted"] == false);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    }
    // An action whose audit row persisted carries neither.
    Harness ok;
    ok.start();
    const auto res = ok.resolve(abandon_body().dump());
    CHECK_FALSE(body_of(*res)["data"].contains("audit_persisted"));
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());
}

TEST_CASE("the audit store down is the service's 503 with the hint and no data",
          "[outbound_resolution_routes][audit]") {
    Harness h;
    h.resolve_answer =
        std::unexpected(ResolutionFailure{ResolutionError::Unavailable, std::nullopt});
    h.start();
    const auto res = h.resolve(send_again_body().dump());
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "5");
    CHECK_FALSE(body_of(*res).contains("data"));
}

TEST_CASE("an unknown outcome is a 503 with no wait and the fixed text on every action route",
          "[outbound_resolution_routes][errors][outcome_unknown]") {
    // Not "nothing was changed", and no Retry-After and no retry_after_ms: the caller reads the
    // request first.
    const auto failure =
        std::unexpected(ResolutionFailure{ResolutionError::OutcomeUnknown, std::nullopt});
    for (const int route : {0, 1, 2}) {
        Harness h;
        h.cancel_answer = failure;
        h.resolve_answer = failure;
        h.replay_answer = failure;
        h.start();
        const auto res = route == 0   ? h.cancel()
                         : route == 1 ? h.resolve(abandon_body().dump())
                                      : h.replay(replay_body().dump());
        INFO(route);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Retry-After").empty());
        const auto j = body_of(*res);
        CHECK(j["error"]["reason"] == "outcome_unknown");
        CHECK(j["error"]["message"] == "it is not known whether the change was made");
        CHECK(j["error"]["remediation"] ==
              "read the request: its state, reason and generation show whether the change was "
              "made; the same call can then be made again (a supervised MCP token needs a new "
              "approval for it, because the first call used its ticket), and answers a repeat when "
              "the change was made and the request has not moved on");
        CHECK(j["error"]["retry_after_ms"].is_null());
        CHECK_FALSE(j.contains("data"));
    }
    // It is not the caller's fault (an audit result of failure, not denied) and it never promises
    // that nothing was changed; the plain unavailable answer still does.
    const auto unknown = resolution_refusal_of(ResolutionError::OutcomeUnknown);
    CHECK_FALSE(unknown.caller_fault);
    CHECK(unknown.retry_after_seconds == 0);
    CHECK_FALSE(has(std::string{unknown.message}, "nothing was changed"));
    CHECK_FALSE(has(std::string{unknown.remediation}, "nothing was changed"));
    CHECK(has(std::string{resolution_refusal_of(ResolutionError::Unavailable).remediation},
              "nothing was changed"));
}

// --- what never leaves the route -------------------------------------------------------------

TEST_CASE("a note and a reference are in no response and in no row the route writes",
          "[outbound_resolution_routes][negative]") {
    // Every answer the route can give, with a note and a reference in the request.
    std::vector<ResolutionService::Result<ResolutionResult>> answers = {
        ResolutionResult{kId, RequestState::Delivered, 1, false, true},
        ResolutionResult{kId, RequestState::Delivered, 1, true, false}};
    for (std::size_t i = 0; i < static_cast<std::size_t>(ResolutionError::kCount); ++i)
        answers.push_back(std::unexpected(
            ResolutionFailure{static_cast<ResolutionError>(i), RequestState::NeedsResolution}));

    auto request = delivered_body();
    request["note"] = kNoteMarker;
    for (const auto& answer : answers) {
        Harness h;
        h.resolve_answer = answer;
        h.start();
        const auto res = h.resolve(request.dump());
        CHECK_FALSE(has(res->body, kNoteMarker));
        CHECK_FALSE(has(res->body, kRefMarker));
        for (const auto& [name, value] : res->headers) {
            CHECK_FALSE(has(value, kNoteMarker));
            CHECK_FALSE(has(value, kRefMarker));
        }
        for (const auto& row : h.audit) {
            CHECK_FALSE(has(row.detail, kNoteMarker));
            CHECK_FALSE(has(row.detail, kRefMarker));
        }
    }
    // The same on cancel.
    Harness c;
    c.start();
    const auto res = c.cancel(json{{"note", kNoteMarker}}.dump());
    CHECK_FALSE(has(res->body, kNoteMarker));
    // And on a refused body.
    Harness bad;
    bad.start();
    auto wrong = request;
    wrong["expected_attempt_no"] = 0;
    const auto refused = bad.resolve(wrong.dump());
    CHECK(refused->status == 400);
    CHECK_FALSE(has(refused->body, kNoteMarker));
    CHECK_FALSE(has(refused->body, kRefMarker));
    for (const auto& row : bad.audit) {
        CHECK_FALSE(has(row.detail, kNoteMarker));
        CHECK_FALSE(has(row.detail, kRefMarker));
    }
}

TEST_CASE("every response is private and not cached, with a correlation id",
          "[outbound_resolution_routes][negative]") {
    Harness h;
    h.start();
    const auto a = h.cancel();
    const auto b = h.resolve(abandon_body().dump());
    const auto c = h.resolve("[]");
    for (const auto* res : {a.get(), b.get(), c.get()}) {
        CHECK(res->get_header_value("Cache-Control") == "no-store, private");
        CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
    }
}

TEST_CASE("resolution_refusal_of: a hint only on a 503, fixed names, and no state sentence "
          "without a state",
          "[outbound_resolution_routes][errors]") {
    for (std::size_t i = 0; i < static_cast<std::size_t>(ResolutionError::kCount); ++i) {
        const auto error = static_cast<ResolutionError>(i);
        const auto r = resolution_refusal_of(error);
        INFO(resolution_error_name(error));
        CHECK(r.status >= 400);
        CHECK(r.status < 600);
        CHECK(r.reason == resolution_error_name(error));
        if (r.retry_after_seconds > 0)
            CHECK((r.status == 503 || r.status == 429));
        if (r.caller_fault)
            CHECK(r.retry_after_seconds == 0);
    }
    CHECK(state_remediation(ResolutionFailure{ResolutionError::NotFound, std::nullopt}).empty());
}

// --- replay and preview (PR 2.4) --------------------------------------------------------------

TEST_CASE("replay: the command reaches the service as read, with the actor and the path id",
          "[outbound_resolution_routes][replay]") {
    Harness h;
    h.api_token_id = "tok-2";
    h.start();
    auto body = replay_body();
    body["note"] = kNoteMarker;
    const auto res = h.replay(body.dump());
    REQUIRE(res->status == 200);
    REQUIRE(h.replays.size() == 1);
    const auto& [actor, command] = h.replays[0];
    CHECK(actor.principal == "alice");
    CHECK(actor.surface == SubmitSurface::Rest);
    CHECK(actor.token_id == "tok-2");
    CHECK(actor.attribution.principal_class == "agent");
    CHECK(command.id == kId);
    CHECK(command.expected_attempt_no == 2);
    CHECK(command.preview_token == kToken);
    CHECK(command.note == kNoteMarker);

    const auto j = body_of(*res)["data"];
    CHECK(j["request_id"] == kId);
    CHECK(j["state"] == "pending");
    CHECK(j["generation"] == 2);
    CHECK(j["repeat"] == false);
    CHECK(res->get_header_value("Cache-Control") == "no-store, private");
    // The route wrote no audit row of its own: the service owns them.
    CHECK(h.audit.empty());
}

TEST_CASE("replay and preview ask OutboundRequest:Write and no other operation",
          "[outbound_resolution_routes][replay][auth]") {
    Harness h;
    h.start();
    CHECK(h.replay(replay_body().dump())->status == 200);
    CHECK(h.preview()->status == 200);
    REQUIRE(h.perm_calls.size() == 2);
    CHECK(h.perm_calls[0] == "OutboundRequest:Write");
    CHECK(h.perm_calls[1] == "OutboundRequest:Write");
}

TEST_CASE("replay and preview: a caller the permission gate refuses gets its 403 before step-up "
          "and before the service (the gate decides who is refused, here a missing Write grant)",
          "[outbound_resolution_routes][replay][auth]") {
    Harness h;
    h.denied_op = "Write";
    h.start();
    CHECK(h.replay(replay_body().dump())->status == 403);
    CHECK(h.preview()->status == 403);
    CHECK(h.service_calls() == 0);
    CHECK(h.step_up_labels.empty());
}

TEST_CASE("replay and preview: an unwired gate answers 503 and the service is not asked",
          "[outbound_resolution_routes][replay][auth]") {
    Harness h;
    h.wire_auth = false;
    h.start();
    CHECK(h.replay(replay_body().dump())->status == 503);
    CHECK(h.preview()->status == 503);
    CHECK(h.service_calls() == 0);
}

TEST_CASE("replay and preview: no session answers 401 and nothing else runs",
          "[outbound_resolution_routes][replay][auth]") {
    Harness h;
    h.authenticated = false;
    h.start();
    CHECK(h.replay(replay_body().dump())->status == 401);
    CHECK(h.preview()->status == 401);
    CHECK(h.service_calls() == 0);
    CHECK(h.perm_calls.empty());
}

TEST_CASE("replay and preview: an engine principal is refused 403, one denied row each",
          "[outbound_resolution_routes][replay][auth]") {
    Harness h;
    h.principal_kind = "engine";
    h.auth_source = "engine_token";
    h.start();
    CHECK(h.replay(replay_body().dump())->status == 403);
    CHECK(h.preview()->status == 403);
    CHECK(h.service_calls() == 0);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].action == "outbound.request.replay");
    CHECK(h.audit[1].action == "outbound.request.preview");
    for (const auto& row : h.audit) {
        CHECK(row.result == "denied");
        CHECK(row.target_id == kId);
    }
}

TEST_CASE("replay: step-up runs with the pinned label and a stale proof stops the call; the "
          "preview, a read, runs no step-up",
          "[outbound_resolution_routes][replay][stepup]") {
    Harness h;
    h.start();
    CHECK(h.replay(replay_body().dump())->status == 200);
    CHECK(h.preview()->status == 200);
    REQUIRE(h.step_up_labels.size() == 1);
    CHECK(h.step_up_labels[0] == "POST /api/v1/outbound/requests/{id}/replay");

    Harness stale;
    stale.step_up_ok = false;
    stale.start();
    CHECK(stale.replay(replay_body().dump())->status == 401);
    CHECK(stale.service_calls() == 0);
    // A stale proof does not matter to the preview.
    CHECK(stale.preview()->status == 200);
}

TEST_CASE("replay and preview: a store that is not open answers 503 with the 5 second hint",
          "[outbound_resolution_routes][replay]") {
    Harness h;
    h.ready = false;
    h.start();
    const auto a = h.replay(replay_body().dump());
    const auto b = h.preview();
    for (const auto* res : {a.get(), b.get()}) {
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Retry-After") == "5");
        CHECK(body_of(*res)["error"]["retry_after_ms"] == 5000);
    }
    CHECK(h.service_calls() == 0);
}

TEST_CASE("replay: a body over 4 KiB is 413 and the service is not asked",
          "[outbound_resolution_routes][replay][caps]") {
    Harness h;
    h.start();
    CHECK(h.replay(std::string(kResolutionBodyMaxBytes + 1, ' '))->status == 413);
    CHECK(h.service_calls() == 0);
}

TEST_CASE("parse_replay_body: the happy paths and the longest note",
          "[outbound_resolution_routes][replay][parser]") {
    const auto ok = parse_replay_body(replay_body().dump());
    REQUIRE(ok.has_value());
    CHECK(ok->expected_attempt_no == 2);
    CHECK(ok->preview_token == kToken);
    CHECK_FALSE(ok->note.has_value());

    auto longest = replay_body();
    longest["note"] = std::string(kMaxNoteBytes, 'n');
    longest["expected_attempt_no"] = 2147483647;
    longest["preview_token"] = std::string(kPreviewTokenBytes, 'f');
    const auto big = parse_replay_body(longest.dump());
    REQUIRE(big.has_value());
    CHECK(big->note->size() == kMaxNoteBytes);
    CHECK(big->expected_attempt_no == 2147483647);
    CHECK(big->preview_token.size() == kPreviewTokenBytes);
}

TEST_CASE("parse_replay_body: every shape fault is refused with fixed text that names no value",
          "[outbound_resolution_routes][replay][parser]") {
    const auto with = [](json base, const char* key, json value) {
        base[key] = std::move(value);
        return base.dump();
    };
    const auto without = [](json base, const char* key) {
        base.erase(key);
        return base.dump();
    };
    const std::vector<std::string> bad = {
        "",
        "[]",
        "7",
        R"({"expected_attempt_no":2,)",
        // Unknown keys: the resolve body's keys are not a replay's.
        with(replay_body(), "extra", 1),
        with(replay_body(), "action", "send_again"),
        with(replay_body(), "confirm_duplicate_risk", true),
        with(replay_body(), "external_ref", "R-1"),
        // Missing required keys: the token is required, the attempt number too.
        without(replay_body(), "preview_token"),
        without(replay_body(), "expected_attempt_no"),
        // The attempt number.
        with(replay_body(), "expected_attempt_no", 0),
        with(replay_body(), "expected_attempt_no", -1),
        with(replay_body(), "expected_attempt_no", 2147483648LL),
        with(replay_body(), "expected_attempt_no", 1.5),
        with(replay_body(), "expected_attempt_no", "2"),
        with(replay_body(), "expected_attempt_no", nullptr),
        // The token: wrong type, empty, not hex, upper case, and not exactly 32 digits.
        with(replay_body(), "preview_token", 5),
        with(replay_body(), "preview_token", nullptr),
        with(replay_body(), "preview_token", ""),
        with(replay_body(), "preview_token", "not-hex-token"),
        with(replay_body(), "preview_token", "0123456789abcdeg"),
        with(replay_body(), "preview_token", "0123456789abcdef0123456789abcdeg"),
        with(replay_body(), "preview_token", "0123456789ABCDEF0123456789ABCDEF"),
        with(replay_body(), "preview_token", std::string(kPreviewTokenBytes - 1, 'a')),
        with(replay_body(), "preview_token", std::string(kPreviewTokenBytes + 1, 'a')),
        // The note: wrong type, over the limit, control byte.
        with(replay_body(), "note", 5),
        with(replay_body(), "note", std::string(kMaxNoteBytes + 1, 'n')),
        with(replay_body(), "note",
             std::string("a\x01"
                         "b")),
        R"({"expected_attempt_no":2,"preview_token":"abcd","preview_token":"abce"})",
    };
    for (const auto& text : bad) {
        INFO(text);
        const auto r = parse_replay_body(text);
        REQUIRE_FALSE(r.has_value());
        CHECK_FALSE(r.error().message.empty());
        CHECK_FALSE(has(std::string{r.error().message}, "not-hex-token"));
    }
}

TEST_CASE("valid_preview_token: exactly 32 lower-case hexadecimal digits and nothing else",
          "[outbound_resolution_routes][replay][parser]") {
    CHECK(valid_preview_token(kToken));
    CHECK(valid_preview_token(std::string(kPreviewTokenBytes, 'f')));
    CHECK_FALSE(valid_preview_token(""));
    CHECK_FALSE(valid_preview_token("A"));
    CHECK_FALSE(valid_preview_token("abcd"));
    CHECK_FALSE(valid_preview_token(std::string(kPreviewTokenBytes - 1, 'f')));
    CHECK_FALSE(valid_preview_token(std::string(kPreviewTokenBytes + 1, 'f')));
    CHECK_FALSE(valid_preview_token(std::string(kPreviewTokenBytes, 'F')));
    CHECK_FALSE(valid_preview_token("0x23456789abcdef0123456789abcdef01"));
    CHECK_FALSE(valid_preview_token("0123456789abcdef0123456789abcde "));
    CHECK_FALSE(valid_preview_token("0123456789abcdef0123456789abcde\n"));
    CHECK_FALSE(valid_preview_token(std::string("0123456789abcdef0123456789abcd\0e", 32)));
}

TEST_CASE("a bad replay body is 400 bad_body with one denied row, and the service is not asked",
          "[outbound_resolution_routes][replay][parser]") {
    Harness h;
    h.start();
    auto missing = replay_body();
    missing.erase("preview_token");
    const auto res = h.replay(missing.dump());
    CHECK(res->status == 400);
    CHECK(body_of(*res)["error"]["reason"] == "bad_body");
    CHECK(h.service_calls() == 0);
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].action == "outbound.request.replay");
    CHECK(h.audit[0].result == "denied");
    CHECK(has(h.audit[0].detail, "reason=bad_body"));
    CHECK(h.audit[0].target_id == kId);
}

TEST_CASE("replay: a replay is 200 with the new generation, and a repeat says so",
          "[outbound_resolution_routes][replay]") {
    Harness h;
    h.replay_answer = ResolutionResult{kId, RequestState::Pending, 3, true, true};
    h.start();
    const auto res = h.replay(replay_body().dump());
    CHECK(res->status == 200);
    CHECK(body_of(*res)["data"]["repeat"] == true);
    CHECK(body_of(*res)["data"]["generation"] == 3);

    Harness lost;
    lost.replay_answer = ResolutionResult{kId, RequestState::Pending, 2, false, false};
    lost.start();
    const auto l = lost.replay(replay_body().dump());
    CHECK(l->status == 200);
    CHECK(body_of(*l)["data"]["audit_persisted"] == false);
    CHECK(l->get_header_value("Sec-Audit-Failed") == "true");
}

TEST_CASE("replay and preview: every refusal of the service has the status of the map",
          "[outbound_resolution_routes][replay][errors]") {
    struct Row {
        ResolutionError error;
        int status;
        const char* reason;
        std::uint32_t hint;
    };
    const Row rows[] = {
        {ResolutionError::NotFound, 404, "not_found", 0},
        {ResolutionError::WrongState, 409, "wrong_state", 0},
        {ResolutionError::AttemptMismatch, 409, "attempt_mismatch", 0},
        {ResolutionError::PreviewStale, 409, "preview_stale", 0},
        {ResolutionError::PayloadExpired, 409, "payload_expired", 0},
        {ResolutionError::EffectUnknown, 409, "effect_unknown", 0},
        {ResolutionError::NotReplayable, 422, "not_replayable", 0},
        // The submit route's answer for a full queue: 429 and its 30 second wait.
        {ResolutionError::QueueFull, 429, "queue_full", 30},
        {ResolutionError::Unavailable, 503, "unavailable", 5},
        {ResolutionError::OutcomeUnknown, 503, "outcome_unknown", 0},
        // The preview of a request whose check is open, or found more than one row.
        {ResolutionError::CheckOpen, 409, "check_open", 0},
        {ResolutionError::DuplicateFound, 409, "duplicate_found", 0},
    };
    for (const auto& row : rows) {
        INFO(row.reason);
        for (const bool is_replay : {true, false}) {
            Harness h;
            const auto failure = std::unexpected(ResolutionFailure{row.error, std::nullopt});
            if (is_replay)
                h.replay_answer = failure;
            else
                h.preview_answer = failure;
            h.start();
            const auto res = is_replay ? h.replay(replay_body().dump()) : h.preview();
            CHECK(res->status == row.status);
            const auto j = body_of(*res);
            CHECK(j["error"]["reason"] == row.reason);
            CHECK_FALSE(j.contains("data"));
            if (row.hint > 0) {
                CHECK(res->get_header_value("Retry-After") == std::to_string(row.hint));
                CHECK(j["error"]["retry_after_ms"] == row.hint * 1000);
            } else {
                CHECK(res->get_header_value("Retry-After").empty());
            }
            CHECK_FALSE(has(res->body, kToken));
        }
    }
}

TEST_CASE(
    "replay: a not_replayable refusal names the refusal token and the state in the remediation",
    "[outbound_resolution_routes][replay][errors]") {
    for (std::size_t i = 0; i < static_cast<std::size_t>(PreviewRefusal::kCount); ++i) {
        const auto refusal = static_cast<PreviewRefusal>(i);
        Harness h;
        ResolutionFailure failure{ResolutionError::NotReplayable, RequestState::Dead};
        failure.refusal = refusal;
        h.replay_answer = std::unexpected(failure);
        h.start();
        const auto res = h.replay(replay_body().dump());
        CHECK(res->status == 422);
        const auto text = body_of(*res)["error"]["remediation"].get<std::string>();
        INFO(text);
        CHECK(has(text, preview_refusal_name(refusal)));
        CHECK(has(text, "the request is now dead"));
    }
    // A refusal token is only named for a not_replayable answer.
    ResolutionFailure other{ResolutionError::WrongState, std::nullopt};
    other.refusal = PreviewRefusal::PackChanged;
    CHECK(state_remediation(other).empty());
    // Without a refusal the remediation is the fixed one.
    CHECK(
        state_remediation(ResolutionFailure{ResolutionError::NotReplayable, std::nullopt}).empty());
}

TEST_CASE("replay: the audit rows, the token and the note stay out of every answer",
          "[outbound_resolution_routes][replay][negative]") {
    std::vector<ResolutionService::Result<ResolutionResult>> answers = {
        ResolutionResult{kId, RequestState::Pending, 2, false, true},
        ResolutionResult{kId, RequestState::Pending, 2, true, false}};
    for (std::size_t i = 0; i < static_cast<std::size_t>(ResolutionError::kCount); ++i)
        answers.push_back(std::unexpected(
            ResolutionFailure{static_cast<ResolutionError>(i), RequestState::Dead}));
    auto request = replay_body();
    request["note"] = kNoteMarker;
    for (const auto& answer : answers) {
        Harness h;
        h.replay_answer = answer;
        h.start();
        const auto res = h.replay(request.dump());
        CHECK_FALSE(has(res->body, kNoteMarker));
        CHECK_FALSE(has(res->body, kToken));
        for (const auto& [name, value] : res->headers) {
            CHECK_FALSE(has(value, kNoteMarker));
            CHECK_FALSE(has(value, kToken));
        }
        for (const auto& row : h.audit) {
            CHECK_FALSE(has(row.detail, kNoteMarker));
            CHECK_FALSE(has(row.detail, kToken));
        }
    }
    // A refused body names neither.
    Harness bad;
    bad.start();
    auto wrong = request;
    wrong["expected_attempt_no"] = 0;
    const auto refused = bad.replay(wrong.dump());
    CHECK(refused->status == 400);
    CHECK_FALSE(has(refused->body, kNoteMarker));
    CHECK_FALSE(has(refused->body, kToken));
    for (const auto& row : bad.audit) {
        CHECK_FALSE(has(row.detail, kNoteMarker));
        CHECK_FALSE(has(row.detail, kToken));
    }
}

TEST_CASE("resolve: an optional preview_token goes with send_again only and reaches the service",
          "[outbound_resolution_routes][resolve][replay]") {
    Harness h;
    h.start();
    auto with_token = send_again_body();
    with_token["preview_token"] = kToken;
    REQUIRE(h.resolve(with_token.dump())->status == 200);
    REQUIRE(h.resolve(send_again_body().dump())->status == 200);
    REQUIRE(h.resolves.size() == 2);
    CHECK(h.resolves[0].second.preview_token == kToken);
    CHECK_FALSE(h.resolves[1].second.preview_token.has_value());

    const auto parsed = parse_resolve_body(with_token.dump());
    REQUIRE(parsed.has_value());
    CHECK(parsed->preview_token == kToken);

    // Any other action, a wrong type and a malformed token are 400 and the service is not asked.
    const std::size_t calls = h.resolves.size();
    for (const auto* action : {"delivered", "abandon"}) {
        json body = std::string{action} == "delivered" ? delivered_body() : abandon_body();
        body["preview_token"] = kToken;
        INFO(action);
        CHECK_FALSE(parse_resolve_body(body.dump()).has_value());
        CHECK(h.resolve(body.dump())->status == 400);
    }
    for (const json& value :
         {json(5), json(""), json("zz"), json(nullptr), json("0123456789ABCDEF0123456789ABCDEF"),
          json("0123456789abcdef"), json(std::string(kPreviewTokenBytes + 1, 'a'))}) {
        auto body = send_again_body();
        body["preview_token"] = value;
        INFO(body.dump());
        CHECK_FALSE(parse_resolve_body(body.dump()).has_value());
        CHECK(h.resolve(body.dump())->status == 400);
    }
    CHECK(h.resolves.size() == calls);
}

TEST_CASE("preview: the service is asked for the path id as the actor, and nothing is audited",
          "[outbound_resolution_routes][preview]") {
    Harness h;
    h.api_token_id = "tok-3";
    h.start();
    const auto res = h.preview();
    REQUIRE(res->status == 200);
    REQUIRE(h.previews.size() == 1);
    CHECK(h.previews[0].first.principal == "alice");
    CHECK(h.previews[0].first.surface == SubmitSurface::Rest);
    CHECK(h.previews[0].first.token_id == "tok-3");
    CHECK(h.previews[0].second == kId);
    CHECK(h.audit.empty());
    CHECK(res->get_header_value("Cache-Control") == "no-store, private");
    CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
}

TEST_CASE("preview: the scope the service is given is the resolver's, asked with the session's "
          "username",
          "[outbound_resolution_routes][preview][outbound_read_scope]") {
    Harness own;
    own.username = "carol";
    own.scope_name = "resolved-name"; // not the session's: the route must not build a scope itself
    own.start();
    REQUIRE(own.preview()->status == 200);
    CHECK(own.scope_users == std::vector<std::string>{"carol"});
    REQUIRE(own.preview_scopes.size() == 1);
    REQUIRE(own.preview_scopes[0].submitter().has_value());
    CHECK(*own.preview_scopes[0].submitter() == "resolved-name");
    // The scope is decided first, then the service is asked, once each.
    CHECK(own.scope_events == std::vector<std::string>{"scope", "preview"});

    Harness all;
    all.scope_all = true;
    all.start();
    REQUIRE(all.preview()->status == 200);
    REQUIRE(all.preview_scopes.size() == 1);
    CHECK_FALSE(all.preview_scopes[0].submitter().has_value());
}

TEST_CASE("preview: a scope that cannot be decided is the 503 of a store that is down and the "
          "service is not asked",
          "[outbound_resolution_routes][preview][outbound_read_scope]") {
    Harness h;
    h.scope_error = RequestError::Unavailable;
    h.start();
    const auto res = h.preview();
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "5");
    const auto j = body_of(*res);
    CHECK(j["error"]["reason"] == "unavailable");
    CHECK(j["error"]["retry_after_ms"] == 5000);
    CHECK_FALSE(j.contains("data"));
    CHECK(h.scope_users.size() == 1);
    CHECK(h.previews.empty());
    CHECK(h.service_calls() == 0);
    CHECK(h.audit.empty());

    // The same call with a decided scope reaches the service: the refusal is the scope's.
    Harness decided;
    decided.start();
    CHECK(decided.preview()->status == 200);
    CHECK(decided.previews.size() == 1);
}

TEST_CASE("preview: an unwired scope closure answers a plain 503 and the service is not asked",
          "[outbound_resolution_routes][preview][outbound_read_scope]") {
    Harness h;
    h.wire_scope = false;
    h.start();
    const auto res = h.preview();
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After").empty());
    CHECK(body_of(*res)["error"]["message"] == "service unavailable");
    CHECK(h.previews.empty());
    CHECK(h.service_calls() == 0);

    // The replay does not read through the scope: it is unaffected by the missing closure.
    CHECK(h.replay(replay_body().dump())->status == 200);
}

TEST_CASE("preview: the scope is decided only after the gates, and the service only after the "
          "scope",
          "[outbound_resolution_routes][preview][outbound_read_scope]") {
    SECTION("a refused permission") {
        Harness h;
        h.denied_op = "Write";
        h.start();
        CHECK(h.preview()->status == 403);
        CHECK(h.scope_users.empty());
    }
    SECTION("no session") {
        Harness h;
        h.authenticated = false;
        h.start();
        CHECK(h.preview()->status == 401);
        CHECK(h.scope_users.empty());
    }
    SECTION("an engine principal") {
        Harness h;
        h.principal_kind = "engine";
        h.auth_source = "engine_token";
        h.start();
        CHECK(h.preview()->status == 403);
        CHECK(h.scope_users.empty());
    }
    SECTION("a store that is not open") {
        Harness h;
        h.ready = false;
        h.start();
        CHECK(h.preview()->status == 503);
        CHECK(h.scope_users.empty());
    }
    SECTION("an unwired preview closure") {
        Harness h;
        h.wire_preview = false;
        h.start();
        CHECK(h.preview()->status == 503);
        CHECK(h.scope_users.empty());
    }
}

TEST_CASE("preview: another submitter's id answers the status, headers and body of an unknown id, "
          "apart from the id and the correlation id",
          "[outbound_resolution_routes][preview][outbound_read_scope]") {
    constexpr const char* kForeign = "0b9b1f0e-6f0a-4c36-9f55-0f2f6f3a2222";
    constexpr const char* kUnknown = "0b9b1f0e-6f0a-4c36-9f55-0f2f6f3a3333";
    Harness h;
    h.foreign_ids = {kForeign};
    h.unknown_ids = {kUnknown};
    h.start();
    const auto foreign = h.preview(kForeign);
    const auto unknown = h.preview(kUnknown);
    CHECK(foreign->status == 404);
    CHECK(body_of(*foreign)["error"]["reason"] == "not_found");

    const auto shape = [](const httplib::Response& res, std::string_view id) {
        std::string out = std::to_string(res.status) + "\n";
        for (const char* name : {"Content-Type", "Cache-Control", "Vary", "Retry-After"})
            out += std::string{name} + ": " + res.get_header_value(name) + "\n";
        auto body = replace_all(res.body, id, "<id>");
        return out + replace_all(std::move(body), res.get_header_value("X-Correlation-Id"),
                                 "<correlation-id>");
    };
    CHECK(shape(*foreign, kForeign) == shape(*unknown, kUnknown));
    // The two answers carry their own correlation ids, so the comparison above is not vacuous.
    CHECK(foreign->get_header_value("X-Correlation-Id") !=
          unknown->get_header_value("X-Correlation-Id"));
    CHECK(h.audit.empty());

    // Controls: a holder of the wider read previews the same id, and the caller's own id is shown.
    Harness all;
    all.scope_all = true;
    all.foreign_ids = {kForeign};
    all.start();
    CHECK(all.preview(kForeign)->status == 200);
    CHECK(h.preview(kId)->status == 200);
}

TEST_CASE("preview: the answer holds exactly the pinned fields in the pinned shapes",
          "[outbound_resolution_routes][preview]") {
    Harness h;
    h.start();
    const auto res = h.preview();
    REQUIRE(res->status == 200);
    const auto body = body_of(*res);
    CHECK(body["meta"]["api_version"] == "v1");
    const auto& j = body["data"];
    std::vector<std::string> keys;
    for (const auto& item : j.items())
        keys.push_back(item.key());
    std::sort(keys.begin(), keys.end());
    CHECK(keys == std::vector<std::string>{"body", "body_shown", "content_type", "guarantee",
                                           "headers", "masked", "method", "next_generation",
                                           "paused", "preview_token", "request_id", "state",
                                           "url"});
    CHECK(j["request_id"] == kId);
    CHECK(j["state"] == "dead");
    CHECK(j["next_generation"] == 2);
    CHECK(j["guarantee"] == "receiver_dedup");
    CHECK(j["method"] == "POST");
    CHECK(j["url"] == "https://vendor.example.com/api/tickets");
    CHECK(j["content_type"] == "application/json");
    CHECK(j["body"] == R"({"summary":"[personal]"})");
    CHECK(j["body_shown"] == true);
    CHECK(j["masked"] == json::array({"caller"}));
    CHECK(j["paused"] == false);
    CHECK(j["preview_token"] == kToken);
    REQUIRE(j["headers"].size() == 2);
    for (const auto& header : j["headers"]) {
        CHECK(header.size() == 3);
        CHECK(header["name"].is_string());
        CHECK(header["value"].is_string());
        CHECK(header["credential"].is_boolean());
    }
    CHECK(j["headers"][0] ==
          json{{"name", "Accept"}, {"value", "application/json"}, {"credential", false}});
    CHECK(j["headers"][1] ==
          json{{"name", "X-Api-Key"}, {"value", "[credential]"}, {"credential", true}});
}

TEST_CASE("preview_view: a credential header never shows a value, whatever the preview held",
          "[outbound_resolution_routes][preview][negative]") {
    auto p = make_preview();
    p.headers = {{"Authorization", kCredentialMarker, true}, {"X-Trace", "t-1", false}};
    p.paused = true;
    p.body_shown = false;
    p.body.clear();
    const auto j = preview_view(p);
    CHECK_FALSE(has(j.dump(), kCredentialMarker));
    CHECK(j["headers"][0]["value"] == "[credential]");
    CHECK(j["headers"][0]["credential"] == true);
    CHECK(j["headers"][1]["value"] == "t-1");
    CHECK(j["paused"] == true);
    CHECK(j["body_shown"] == false);
    CHECK(j["body"] == "");
    // A guarantee class with no receiver dedup reads "none".
    p.guarantee = GuaranteeClass::None;
    CHECK(preview_view(p)["guarantee"] == "none");
}

TEST_CASE("preview: a refusal answers no preview fields and the route does not echo the token",
          "[outbound_resolution_routes][preview][negative]") {
    Harness h;
    ResolutionFailure failure{ResolutionError::NotReplayable, RequestState::Dead};
    failure.refusal = PreviewRefusal::ConnectionRemoved;
    h.preview_answer = std::unexpected(failure);
    h.start();
    const auto res = h.preview();
    CHECK(res->status == 422);
    const auto j = body_of(*res);
    CHECK_FALSE(j.contains("data"));
    CHECK(has(j["error"]["remediation"].get<std::string>(), "connection_removed"));
    CHECK_FALSE(has(res->body, "https://"));
}

TEST_CASE("an unwired replay or preview closure answers 503 after the gates",
          "[outbound_resolution_routes][replay]") {
    Harness h;
    h.wire_replay = false;
    h.wire_preview = false;
    h.start();
    CHECK(h.replay(replay_body().dump())->status == 503);
    CHECK(h.preview()->status == 503);
    CHECK(h.service_calls() == 0);
}

TEST_CASE("replay and preview: an id that is not 1 to 64 characters of letters, digits and "
          "hyphens is no route",
          "[outbound_resolution_routes][replay][parser]") {
    Harness h;
    h.start();
    const auto long_post =
        h.sink.dispatch("POST", path_of("/replay", std::string(65, 'a')), replay_body().dump());
    CHECK((long_post == nullptr || long_post->status == 404));
    const auto odd_post =
        h.sink.dispatch("POST", path_of("/replay", "abc;def"), replay_body().dump());
    CHECK((odd_post == nullptr || odd_post->status == 404));
    const auto long_get = h.sink.dispatch("GET", path_of("/preview", std::string(65, 'a')), {});
    CHECK((long_get == nullptr || long_get->status == 404));
    CHECK(h.service_calls() == 0);
}
