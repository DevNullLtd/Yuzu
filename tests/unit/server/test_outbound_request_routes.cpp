/**
 * test_outbound_request_routes.cpp -- PR 1.8: /api/v1/outbound/requests over an in-process
 * TestRouteSink (no socket, no database): the gate order, the strict body parser, the answer of
 * each refusal, the views and the shared refusal table (outbound_submit_common.hpp). The service
 * and the stores are fakes behind the routes' closures; the service itself is tested in
 * test_outbound_enqueue_service.cpp.
 */
#include "outbound_request_routes.hpp"

#include "body_cap_policy.hpp"
#include "json_value_budget.hpp"
#include "outbound_enqueue_service.hpp"
#include "outbound_request_read_scope.hpp"
#include "outbound_request_support.hpp"
#include "outbound_request_visibility.hpp"
#include "outbound_submit_batch.hpp"
#include "step_up_policy.hpp"
#include "test_route_sink.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>
#include <yuzu/metrics.hpp>

#include <cstdio>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

using namespace yuzu::server;
using namespace yuzu::server::outbound;
using yuzu::server::test::TestRouteSink;
using json = nlohmann::json;

namespace {

constexpr const char* kBase = "/api/v1/outbound/requests";
constexpr const char* kBatchPath = "/api/v1/outbound/requests/batch";
constexpr const char* kBatchVerb = "outbound.request.submit_batch";

struct AuditRow {
    std::string action, result, target_type, target_id, detail;
};

[[nodiscard]] RequestRecord sample_record() {
    RequestRecord r;
    r.id = "0b9b1f0e-6f0a-4c36-9f55-0f2f6f3a1111";
    r.connection_id = 7;
    r.pack = "example_api";
    r.pack_version = 3;
    r.definition_id = "create_record";
    r.submitter = "alice";
    r.namespace_key_hex = "NSKEYHEXMARKER";
    r.caller_key = "CALLERKEYMARKER";
    r.payload_digest_hex = "0123456789abcdef0123456789abcdef0123456789abcdef";
    r.variables = "VARIABLESMARKER";
    r.state = RequestState::Dead;
    r.generation = 2;
    r.attempt_no = 4;
    r.attempt_token = "ATTEMPTTOKENMARKER";
    r.claim_expires_at_ms = 7351946280;
    r.next_attempt_at_ms = 1700000003000;
    r.expires_at_ms = 1700000009000;
    r.created_at_ms = 1700000001000;
    r.updated_at_ms = 1700000002000;
    r.outcome = "rejected";
    r.outcome_reason = "rejected_by_vendor";
    r.external_ref = "REF-123";
    r.audit_owed = true;
    r.token_id = "TOKENIDMARKER";
    return r;
}

/// A request the fake store holds, with the submitter it belongs to. `unreadable` makes the checked
/// read of it fail with a store fault, as a row the parser refuses does.
struct StoredRow {
    RequestRecord record;
    bool unreadable{false};
};

/// An outcome that queued `n` items, in order.
[[nodiscard]] BatchOutcome all_queued(std::size_t n) {
    BatchOutcome outcome;
    for (std::size_t i = 0; i < n; ++i) {
        BatchEntry entry;
        entry.result = BatchResult::Queued;
        entry.request_id = "req-" + std::to_string(i + 1);
        entry.state = RequestState::Pending;
        outcome.entries.push_back(std::move(entry));
    }
    return outcome;
}

struct Harness {
    // The session and the gates.
    std::string username{"alice"};
    std::string auth_source{"api_token"}; // a token write needs no same-site Origin
    std::string principal_kind{"human"};
    std::string mcp_tier;
    std::string api_token_id;
    bool authenticated{true};
    std::optional<std::string> denied_op; // perm_fn refuses this operation
    bool step_up_ok{true};
    bool ready{true};
    bool wire_auth{true};
    std::vector<std::string> perm_calls;
    std::vector<std::string> step_up_labels;
    std::vector<AuditRow> audit;

    // The batch runner. A batch goes to `batch_override` when it is set, else to `batch_answer`,
    // else every item is answered queued.
    bool wire_batch{true};
    std::vector<BatchArguments> batches;
    std::vector<std::chrono::seconds> batch_ttls;
    std::vector<BatchCaller> batch_callers;
    std::function<BatchOutcome(const BatchArguments&)> batch_override;
    std::optional<BatchOutcome> batch_answer;

    // The service and the stores.
    std::vector<SubmitRequest> submitted;
    /// When set, a submit goes to it and `submit_answer` is not used.
    std::function<std::expected<Accepted, RequestError>(const SubmitRequest&)> submit_override;
    std::expected<Accepted, RequestError> submit_answer{
        Accepted{"11111111-2222-3333-4444-555555555555", RequestState::Pending, false, true}};
    std::expected<RequestRecord, RequestError> get_answer{sample_record()};
    std::expected<ListPage, RequestError> list_answer{ListPage{}};
    std::optional<ListFilter> last_filter;
    std::optional<ListCursor> last_after;
    std::size_t last_limit{0};
    int list_calls{0};
    std::map<std::int64_t, std::string> slugs{{7, "records"}};
    // PR 1.9: the attempt evidence of a needs_resolution request, and the classifying columns of a
    // request the checked read refuses (by default they do not read either).
    std::expected<std::vector<AttemptEvidence>, RequestError> attempts_answer{
        std::vector<AttemptEvidence>{}};
    std::expected<RequestHead, RequestError> head_answer{std::unexpected(RequestError::DbError)};
    int attempts_calls{0};
    /// The submitter filter (nullopt = all) of each attempts read, in order.
    std::vector<std::optional<std::string>> attempt_scopes;
    int head_calls{0};
    // Read scope. The closure is wired by default and answers `scope_answer`; each call records the
    // username it was given. `get_calls` counts the reads of one request, `seen_submitters` holds
    // the submitter filter (nullopt = all) of every get, list and head read, in order.
    bool wire_scope{true};
    std::expected<RequestReadScope, RequestError> scope_answer{RequestReadScope::all()};
    std::vector<std::string> scope_usernames;
    std::vector<std::optional<std::string>> seen_submitters;
    int get_calls{0};
    /// The gates and the store reads in the order they ran: auth, perm, scope, get, list, head.
    std::vector<std::string> events;
    // When `rows` is not empty, get, list and head read it through the scope, as the store does: a
    // row of another submitter is NotFound, an unreadable row is a store fault only when visible.
    std::vector<StoredRow> rows;

    yuzu::MetricsRegistry metrics;
    OutboundRequestRoutes routes;
    TestRouteSink sink; // after the route owner

    void start() {
        OutboundRequestRoutes::Deps deps;
        if (wire_auth) {
            deps.auth_fn = [this](const httplib::Request&,
                                  httplib::Response& res) -> std::optional<auth::Session> {
                if (!authenticated) {
                    res.status = 401;
                    return std::nullopt;
                }
                events.push_back("auth");
                return session();
            };
            deps.perm_fn = [this](const httplib::Request&, httplib::Response& res,
                                  const std::string& type, const std::string& op) {
                perm_calls.push_back(type + ":" + op);
                events.push_back("perm");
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
            events.push_back("step_up");
            if (!step_up_ok) {
                res.status = 401;
                return false;
            }
            return true;
        };
        deps.attribution_fn = [](const httplib::Request&) {
            return SubmitAttribution{"agent", "203.0.113.9", "test-agent", "sess-digest", "admin"};
        };
        deps.submit_fn = [this](const SubmitRequest& request) {
            submitted.push_back(request);
            if (submit_override)
                return submit_override(request);
            return submit_answer;
        };
        if (wire_batch) {
            deps.batch_fn = [this](const BatchArguments& batch, std::chrono::seconds ttl,
                                   const BatchCaller& caller) {
                events.push_back("batch");
                batches.push_back(batch);
                batch_ttls.push_back(ttl);
                batch_callers.push_back(caller);
                if (batch_override)
                    return batch_override(batch);
                if (batch_answer)
                    return *batch_answer;
                return all_queued(batch.items.size());
            };
        }
        deps.get_fn =
            [this](std::string_view id,
                   const RequestReadScope& scope) -> std::expected<RequestRecord, RequestError> {
            ++get_calls;
            events.push_back("get");
            seen_submitters.push_back(scope.submitter());
            if (rows.empty())
                return get_answer;
            const auto* row = find_visible(id, scope);
            if (row == nullptr)
                return std::unexpected(RequestError::NotFound);
            if (row->unreadable)
                return std::unexpected(RequestError::UnreadableRow);
            return row->record;
        };
        deps.list_fn = [this](const RequestReadScope& scope, const ListFilter& filter,
                              const std::optional<ListCursor>& after, std::size_t limit) {
            ++list_calls;
            events.push_back("list");
            seen_submitters.push_back(scope.submitter());
            last_filter = filter;
            last_after = after;
            last_limit = limit;
            if (rows.empty())
                return list_answer;
            ListPage page;
            for (const auto& row : rows) {
                if (visible(row.record, scope))
                    page.rows.push_back(row.record);
            }
            return std::expected<ListPage, RequestError>{std::move(page)};
        };
        if (wire_scope) {
            deps.read_scope_fn = [this](const httplib::Request&, const std::string& user) {
                scope_usernames.push_back(user);
                events.push_back("scope");
                return scope_answer;
            };
        }
        deps.slug_fn = [this](std::int64_t id) -> std::optional<std::string> {
            const auto it = slugs.find(id);
            if (it == slugs.end())
                return std::nullopt;
            return it->second;
        };
        deps.ready_fn = [this] {
            return ready;
        };
        deps.attempts_fn = [this](std::string_view, const RequestReadScope& scope) {
            ++attempts_calls;
            attempt_scopes.push_back(scope.submitter());
            return attempts_answer;
        };
        deps.head_fn =
            [this](std::string_view id,
                   const RequestReadScope& scope) -> std::expected<RequestHead, RequestError> {
            ++head_calls;
            events.push_back("head");
            seen_submitters.push_back(scope.submitter());
            if (!rows.empty() && find_visible(id, scope) == nullptr)
                return std::unexpected(RequestError::NotFound);
            return head_answer;
        };
        deps.metrics = &metrics;
        routes.register_routes(sink, std::move(deps));
    }

    [[nodiscard]] static bool visible(const RequestRecord& record, const RequestReadScope& scope) {
        return !scope.submitter().has_value() || *scope.submitter() == record.submitter;
    }
    [[nodiscard]] const StoredRow* find_visible(std::string_view id,
                                                const RequestReadScope& scope) const {
        for (const auto& row : rows) {
            if (row.record.id == id && visible(row.record, scope))
                return &row;
        }
        return nullptr;
    }

    [[nodiscard]] auth::Session session() const {
        auth::Session s;
        s.username = username;
        s.role = auth::Role::admin;
        s.auth_source = auth_source;
        s.principal_kind = principal_kind;
        s.mcp_tier = mcp_tier;
        s.api_token_id = api_token_id;
        return s;
    }

    std::unique_ptr<httplib::Response> call(const std::string& method, const std::string& path,
                                            const std::string& body = {}) {
        auto res = sink.dispatch(method, path, body);
        REQUIRE(res);
        return res;
    }
    std::unique_ptr<httplib::Response> post(const std::string& body) {
        return call("POST", kBase, body);
    }
    std::unique_ptr<httplib::Response> post_batch(const std::string& body) {
        return call("POST", kBatchPath, body);
    }
    [[nodiscard]] std::string counters() { return metrics.serialize(); }
};

json valid_body() {
    return {{"connection_id", 7},
            {"pack", "example_api"},
            {"definition_id", "create_record"},
            {"variables", {{"title", "hello"}}},
            {"caller_key", "key-1"},
            {"ttl_seconds", 600}};
}

json body_of(const httplib::Response& res) {
    return json::parse(res.body);
}

bool has(const std::string& text, std::string_view needle) {
    return text.find(needle) != std::string::npos;
}

/// A class ProbeReconcile mutation and the read that finds its record: the read is a check
/// request, which no submitter queues.
const char* const kCheckRequestPack =
    R"({"pack_format":1,"registry_version":6,"name":"example_api","version":1,"definitions":[)"
    R"({"id":"create_ticket","effect":"mutation","method":"post","path_segments":["records"],)"
    R"("variables":[{"name":"title","type":"string","data_class":"operational","max_len":64}],)"
    R"("body_template":{"ref":{"$wire_key":true},"title":{"$var":"title"}},)"
    R"("guarantee":{"class":"probe_reconcile","body_pointer":"/ref","probe":"find_record",)"
    R"("settle_delay_seconds":30,"on_absent":"hold"}},)"
    R"({"id":"find_record","effect":"read","method":"get","path_segments":["records"],)"
    R"("query":[{"name":"filter","value":{"$key_filter":"ref"}},{"name":"limit","value":"2"}],)"
    R"("matches":{"result_pointer":"/result","key_pointer":"/ref","reference_pointer":"/id"}}]})";

/// The store seam of the real enqueue service with nothing behind it: it holds a connection that
/// allows both definitions of the pack above and counts what the service asks of it.
class CountingBackend final : public SubmitBackend {
public:
    Connection conn = yuzu::test::request_connection();
    mutable int connection_reads = 0;
    int enqueues = 0;

    CountingBackend() {
        conn.spec.allowed = {{"example_api", "create_ticket"}, {"example_api", "find_record"}};
    }

    bool open() const override { return true; }
    std::expected<Connection, ConnectionError> connection(std::int64_t) const override {
        ++connection_reads;
        return conn;
    }
    std::expected<EnqueueOutcome, RequestError> enqueue(const NewRequest&) override {
        ++enqueues;
        return std::unexpected(RequestError::Unavailable);
    }
};

} // namespace

// --- the shared predicate and refusal table ---------------------------------------------------

TEST_CASE("is_federated_principal: an id with a colon is federated, a local login is not",
          "[outbound_request_routes][common]") {
    CHECK(is_federated_principal("oidc:https://idp.example#sub-1"));
    CHECK(is_federated_principal("saml:alice@example.com"));
    CHECK(is_federated_principal("ad:CORP\\alice"));
    CHECK(is_federated_principal(":"));
    CHECK_FALSE(is_federated_principal("alice"));
    CHECK_FALSE(is_federated_principal("a.b-c_d"));
    CHECK_FALSE(is_federated_principal(""));
}

TEST_CASE("submit_refusal_of: every error has a fixed answer and the hints are the named ones",
          "[outbound_request_routes][common]") {
    for (std::size_t i = 0; i < static_cast<std::size_t>(RequestError::kCount); ++i) {
        const auto error = static_cast<RequestError>(i);
        INFO(request_error_name(error));
        const auto r = submit_refusal_of(error);
        CHECK(r.reason == request_error_name(error));
        CHECK(r.message == request_error_message(error));
        CHECK(r.retry_after_seconds == retry_after_seconds(error));
        CHECK(r.status >= 400);
        CHECK(r.status < 600);
        // A caller fault is a 4xx with no hint; a hint is only ever on a 429 or 503.
        if (r.retry_after_seconds > 0)
            CHECK((r.status == 429 || r.status == 503));
        if (r.caller_fault)
            CHECK(r.retry_after_seconds == 0);
    }
    CHECK(submit_refusal_of(RequestError::QueueFull).status == 429);
    CHECK(submit_refusal_of(RequestError::QueueFull).retry_after_seconds == 30);
    for (const auto e : {RequestError::AuditUnavailable, RequestError::Unavailable,
                         RequestError::Busy, RequestError::DbError, RequestError::UnreadableRow}) {
        CHECK(submit_refusal_of(e).status == 503);
        CHECK(submit_refusal_of(e).retry_after_seconds == 5);
    }
    // An unreadable stored row is answered, named and retried exactly as a failed query.
    const auto unreadable = submit_refusal_of(RequestError::UnreadableRow);
    const auto failed = submit_refusal_of(RequestError::DbError);
    CHECK(unreadable.status == failed.status);
    CHECK(unreadable.reason == failed.reason);
    CHECK(unreadable.message == failed.message);
    CHECK(unreadable.remediation == failed.remediation);
    CHECK(unreadable.retry_after_seconds == failed.retry_after_seconds);
    // A lost commit: 503 with no hint, whose remediation names the key.
    const auto lost = submit_refusal_of(RequestError::OutcomeUnknown);
    CHECK(lost.status == 503);
    CHECK(lost.retry_after_seconds == 0);
    CHECK(has(std::string{lost.remediation}, "caller key"));
    CHECK(submit_refusal_of(RequestError::KeyConflict).status == 409);
    // A stored request whose pack changed answers this too: a new key could send it twice.
    CHECK(submit_refusal_of(RequestError::KeyConflict).remediation.find(
              "read the stored request first") != std::string_view::npos);
    CHECK(submit_refusal_of(RequestError::ConnectionPaused).status == 409);
    CHECK(submit_refusal_of(RequestError::DefinitionNotAllowed).status == 409);
    // Its remediation names the connection's allowed definitions and says a check request and a job
    // poll cannot be submitted.
    const auto not_allowed =
        std::string{submit_refusal_of(RequestError::DefinitionNotAllowed).remediation};
    CHECK(has(not_allowed, "allowed definitions"));
    CHECK(has(not_allowed,
              "a check request (a read with `matches`) or a job poll (a read that holds a job "
              "reference) cannot be submitted"));
    for (const auto e :
         {RequestError::BadSubmitter, RequestError::BadCallerKey, RequestError::BadOrderingKey,
          RequestError::BadTtl, RequestError::UnknownDefinition, RequestError::UnknownConnection,
          RequestError::BadVariables, RequestError::BodyTooLarge})
        CHECK(submit_refusal_of(e).status == 400);
    CHECK(submit_refusal_of(RequestError::BadOrderingKey).caller_fault);
    CHECK(submit_refusal_of(RequestError::BadOrderingKey).retry_after_seconds == 0);
}

TEST_CASE("neutral_outcome_reason: the three credential reasons become one, others stay",
          "[outbound_request_routes][common]") {
    for (const auto* r : {"credential_unavailable", "credential_mismatch", "credential_missing"})
        CHECK(neutral_outcome_reason(r) == kNeutralCredentialReason);
    CHECK(neutral_outcome_reason("rejected_by_vendor") == "rejected_by_vendor");
    CHECK(neutral_outcome_reason("connection_paused") == "connection_paused");
}

TEST_CASE("neutral_outcome_reason: the three credential reasons of a check become one, others stay",
          "[outbound_request_routes][common][outbound_probe]") {
    for (const auto* r :
         {"probe_credential_unavailable", "probe_credential_mismatch", "probe_credential_missing"})
        CHECK(neutral_outcome_reason(r) == kNeutralProbeCredentialReason);
    CHECK(kNeutralProbeCredentialReason == "probe_credential_problem");
    // The neutral reason of a check still starts with the check prefix, so its operator text is
    // the one for a check that ended before it was sent.
    CHECK(kNeutralProbeCredentialReason.starts_with(reason::kProbePrefix));
    CHECK(check_reason_text(kNeutralProbeCredentialReason) == "the check ended before it was sent");
    // The reasons of a check that name no credential fault are shown as stored.
    CHECK(neutral_outcome_reason("probe_retry") == "probe_retry");
    CHECK(neutral_outcome_reason("probe_rejected_by_vendor") == "probe_rejected_by_vendor");
    CHECK(neutral_outcome_reason("probe_credential_other") == "probe_credential_other");
}

// --- the pinned limits ------------------------------------------------------------------------

TEST_CASE("the submit body cap is 1 MiB, derived from the variable limits, and in both tables",
          "[outbound_request_routes][caps]") {
    CHECK(kSubmitBodyMaxBytes == 1024u * 1024);
    CHECK(kSubmitBodyMaxBytes >=
          kSubmitEnvelopeBytes + kMaxVariablesPerDefinition * kSubmitVariableWorstBytes);
    for (const char* method : {"POST", "GET"}) {
        for (const char* path : {"/api/v1/outbound/requests", "/api/v1/outbound/requests/abc"}) {
            const auto cap = resolve_body_cap(method, path);
            INFO(method << " " << path);
            CHECK(cap.max_body_bytes == kSubmitBodyMaxBytes);
            CHECK(cap.max_json_values == kSubmitBodyMaxJsonValues);
            CHECK(cap.requires_measurable);
            CHECK(cap.path_class == "outbound_requests");
        }
    }
    CHECK(resolve_body_cap("POST", "/api/v1/outbound/requestsevil").path_class == "default");
    // The connection routes keep their own, smaller row.
    CHECK(resolve_body_cap("POST", "/api/v1/outbound/connections").max_body_bytes == 96u * 1024);
}

TEST_CASE("the submit route has a kRequired step-up row and no read has one",
          "[outbound_request_routes][stepup]") {
    const auto* row = step_up_policy_for("POST", R"(/api/v1/outbound/requests)");
    REQUIRE(row != nullptr);
    CHECK(row->cls == StepUpClass::kRequired);
    CHECK(step_up_policy_for_label("POST /api/v1/outbound/requests") == row);
}

TEST_CASE("the cancel and resolve routes have kRequired step-up rows and fall under the request "
          "body-cap row",
          "[outbound_request_routes][stepup][resolution]") {
    const auto* cancel = step_up_policy_for(
        "POST", R"(/api/v1/outbound/requests/([0-9A-Za-z-]{1,64})/cancel)");
    const auto* resolve = step_up_policy_for(
        "POST", R"(/api/v1/outbound/requests/([0-9A-Za-z-]{1,64})/resolve)");
    REQUIRE(cancel != nullptr);
    REQUIRE(resolve != nullptr);
    CHECK(cancel->cls == StepUpClass::kRequired);
    CHECK(resolve->cls == StepUpClass::kRequired);
    CHECK(step_up_policy_for_label("POST /api/v1/outbound/requests/{id}/cancel") == cancel);
    CHECK(step_up_policy_for_label("POST /api/v1/outbound/requests/{id}/resolve") == resolve);
    for (const char* tail : {"/cancel", "/resolve"}) {
        const auto cap = resolve_body_cap(
            "POST", std::string{"/api/v1/outbound/requests/0b9b1f0e-6f0a"} + tail);
        INFO(tail);
        CHECK(cap.path_class == "outbound_requests");
        CHECK(cap.requires_measurable);
    }
}

// --- the gate order ---------------------------------------------------------------------------

TEST_CASE("submit: an unwired gate answers 503 and nothing is submitted",
          "[outbound_request_routes][auth]") {
    Harness h;
    h.wire_auth = false;
    h.start();
    CHECK(h.post(valid_body().dump())->status == 503);
    CHECK(h.call("GET", kBase)->status == 503);
    CHECK(h.submitted.empty());
}

TEST_CASE("submit: no session answers 401 and the service is not asked",
          "[outbound_request_routes][auth]") {
    Harness h;
    h.authenticated = false;
    h.start();
    CHECK(h.post(valid_body().dump())->status == 401);
    CHECK(h.call("GET", kBase)->status == 401);
    CHECK(h.submitted.empty());
    CHECK(h.perm_calls.empty());
}

TEST_CASE("submit asks OutboundRequest:Execute and a read asks OutboundRequest:Read",
          "[outbound_request_routes][auth]") {
    Harness h;
    h.start();
    CHECK(h.post(valid_body().dump())->status == 202);
    (void)h.call("GET", kBase);
    (void)h.call("GET", std::string{kBase} + "/abc");
    REQUIRE(h.perm_calls.size() == 3);
    CHECK(h.perm_calls[0] == "OutboundRequest:Execute");
    CHECK(h.perm_calls[1] == "OutboundRequest:Read");
    CHECK(h.perm_calls[2] == "OutboundRequest:Read");
}

TEST_CASE("submit: a caller holding Read only is refused 403 and nothing is submitted",
          "[outbound_request_routes][auth]") {
    Harness h;
    h.denied_op = "Execute";
    h.start();
    CHECK(h.post(valid_body().dump())->status == 403);
    CHECK(h.submitted.empty());
    CHECK(h.step_up_labels.empty());
    // The read still passes.
    CHECK(h.call("GET", kBase)->status == 200);
    CHECK(has(h.counters(), "yuzu_server_outbound_submit_refused_total{reason=\"forbidden\"} 1"));
}

TEST_CASE("submit: a caller holding Execute only cannot read", "[outbound_request_routes][auth]") {
    Harness h;
    h.denied_op = "Read";
    h.start();
    CHECK(h.call("GET", kBase)->status == 403);
    CHECK(h.call("GET", std::string{kBase} + "/abc")->status == 403);
    CHECK(h.list_calls == 0);
    CHECK(h.post(valid_body().dump())->status == 202);
}

TEST_CASE("submit: an engine principal is refused 403 with one denied row",
          "[outbound_request_routes][auth]") {
    Harness h;
    h.principal_kind = "engine";
    h.auth_source = "engine_token";
    h.start();
    const auto res = h.post(valid_body().dump());
    CHECK(res->status == 403);
    CHECK(h.submitted.empty());
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].action == "outbound.request.submit");
    CHECK(h.audit[0].result == "denied");
}

TEST_CASE("submit: a federated principal is refused 403, once audited, never submitted",
          "[outbound_request_routes][auth]") {
    for (const char* who : {"oidc:https://idp.example#sub-1", "saml:alice@example.com"}) {
        Harness h;
        h.username = who;
        h.auth_source = "api_token"; // a token owned by a federated user is refused too
        h.start();
        const auto res = h.post(valid_body().dump());
        INFO(who);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.submitted.empty());
        CHECK(h.step_up_labels.empty());
        const auto j = body_of(*res);
        REQUIRE(j.contains("error"));
        REQUIRE(j["error"].contains("reason"));
        REQUIRE(j["error"].contains("remediation"));
        CHECK(j["error"]["reason"] == "federated_principal");
        CHECK(has(j["error"]["remediation"].get<std::string>(), "local administrator"));
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.audit[0].target_type == "OutboundRequest");
        // The audit detail names the reason, never the principal's id or any body value.
        CHECK(has(h.audit[0].detail, "reason=federated_principal"));
        CHECK_FALSE(has(h.audit[0].detail, "idp.example"));
        CHECK(
            has(h.counters(), "yuzu_server_outbound_submit_refused_total{reason=\"forbidden\"} 1"));
    }
}

TEST_CASE("submit: step-up runs with the pinned label and a stale proof stops the submit",
          "[outbound_request_routes][stepup]") {
    Harness h;
    h.start();
    CHECK(h.post(valid_body().dump())->status == 202);
    REQUIRE(h.step_up_labels.size() == 1);
    CHECK(h.step_up_labels[0] == "POST /api/v1/outbound/requests");

    Harness stale;
    stale.step_up_ok = false;
    stale.start();
    CHECK(stale.post(valid_body().dump())->status == 401);
    CHECK(stale.submitted.empty());
    // Reads need no step-up.
    CHECK(stale.call("GET", kBase)->status == 200);
    CHECK(stale.step_up_labels.size() == 1);
}

TEST_CASE("submit: a service that is not open answers 503 with the 5 second hint",
          "[outbound_request_routes][auth]") {
    Harness h;
    h.ready = false;
    h.start();
    const auto res = h.post(valid_body().dump());
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "5");
    CHECK(body_of(*res)["error"]["retry_after_ms"] == 5000);
    CHECK(h.submitted.empty());
    // A read that is not served is not a refused submit: only the submit above counts.
    CHECK(h.call("GET", kBase)->status == 503);
    CHECK(has(h.counters(), "yuzu_server_outbound_submit_refused_total{reason=\"unavailable\"} 1"));
}

// --- the strict parser ------------------------------------------------------------------------

TEST_CASE("parse_submit_body: the happy path", "[outbound_request_routes][parser]") {
    const auto body = parse_submit_body(valid_body().dump());
    REQUIRE(body.has_value());
    CHECK(body->connection_id == 7);
    CHECK(body->pack == "example_api");
    CHECK(body->definition_id == "create_record");
    CHECK(body->variables.at("title") == "hello");
    CHECK(body->caller_key == "key-1");
    CHECK_FALSE(body->ordering_key.has_value());
    CHECK(body->ttl_seconds == 600);

    auto ordered = valid_body();
    ordered["ordering_key"] = "record:42";
    const auto o = parse_submit_body(ordered.dump());
    REQUIRE(o.has_value());
    CHECK(o->ordering_key == "record:42");
    // The charset and the length are the service's to judge, not the parser's.
    ordered["ordering_key"] = "not a valid key";
    const auto odd = parse_submit_body(ordered.dump());
    REQUIRE(odd.has_value());
    CHECK(odd->ordering_key == "not a valid key");

    auto minimal = valid_body();
    minimal.erase("caller_key");
    minimal.erase("ttl_seconds");
    const auto m = parse_submit_body(minimal.dump());
    REQUIRE(m.has_value());
    CHECK_FALSE(m->caller_key.has_value());
    CHECK_FALSE(m->ttl_seconds.has_value());
}

TEST_CASE("parse_submit_body: every shape fault is refused with fixed text",
          "[outbound_request_routes][parser]") {
    const auto with = [](const char* key, json value) {
        auto b = valid_body();
        b[key] = std::move(value);
        return b.dump();
    };
    const auto without = [](const char* key) {
        auto b = valid_body();
        b.erase(key);
        return b.dump();
    };
    const std::vector<std::string> bad = {
        "",
        "[]",
        "7",
        R"({"connection_id":7,)",
        // An unknown key.
        with("extra", 1),
        // Missing required keys.
        without("connection_id"),
        without("pack"),
        without("definition_id"),
        without("variables"),
        // Wrong types.
        with("connection_id", "7"),
        with("connection_id", 0),
        with("connection_id", -1),
        with("connection_id", 7.5),
        with("pack", 1),
        with("definition_id", json::array()),
        with("variables", json::array()),
        with("variables", "x"),
        with("variables", json{{"title", 1}}),
        with("variables", json{{"title", true}}),
        with("variables", json{{"title", nullptr}}),
        with("variables", json{{"title", json::object()}}),
        with("caller_key", 5),
        with("ordering_key", 5),
        with("ordering_key", json::array()),
        with("ordering_key", nullptr),
        with("ttl_seconds", "600"),
        with("ttl_seconds", 1.5),
        // A raw NUL and an escaped NUL.
        std::string{"{\"connection_id\":7,\"pack\":\"a"} + '\0' + "b\"}",
        R"({"connection_id":7,"pack":"a","definition_id":"b","variables":{"t":"a\u0000b"}})",
        // Not UTF-8.
        std::string("{\"connection_id\":7,\"pack\":\"\xff\"}"),
    };
    for (const auto& text : bad) {
        INFO(text);
        const auto r = parse_submit_body(text);
        REQUIRE_FALSE(r.has_value());
        CHECK_FALSE(r.error().message.empty());
        // The text names a field at most, never a value.
        CHECK_FALSE(has(std::string{r.error().message}, "hello"));
    }
}

TEST_CASE("parse_submit_body: an ordering key that is not a string answers bad_ordering_key, "
          "any other fault bad_body",
          "[outbound_request_routes][parser][outbound_ordering]") {
    auto b = valid_body();
    b["ordering_key"] = 5;
    const auto bad_key = parse_submit_body(b.dump());
    REQUIRE_FALSE(bad_key.has_value());
    CHECK(bad_key.error().reason == "bad_ordering_key");
    CHECK(bad_key.error().message == "ordering_key must be a string");
    b = valid_body();
    b["extra"] = 1;
    const auto other = parse_submit_body(b.dump());
    REQUIRE_FALSE(other.has_value());
    CHECK(other.error().reason == "bad_body");
}

TEST_CASE("parse_submit_body: an ordering key without a caller key answers "
          "ordering_key_needs_caller_key",
          "[outbound_request_routes][parser][outbound_ordering]") {
    auto b = valid_body();
    b["ordering_key"] = "record:42";
    b.erase("caller_key");
    const auto refused = parse_submit_body(b.dump());
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().reason == "ordering_key_needs_caller_key");
    // The text names the field, never the key's value.
    CHECK_FALSE(has(std::string{refused.error().message}, "record:42"));
    // With a caller key, or with neither key, the body is read.
    b["caller_key"] = "key-1";
    CHECK(parse_submit_body(b.dump()).has_value());
    b.erase("ordering_key");
    CHECK(parse_submit_body(b.dump()).has_value());
    b.erase("caller_key");
    CHECK(parse_submit_body(b.dump()).has_value());
}

TEST_CASE("parse_submit_body: a duplicate key is refused at any depth",
          "[outbound_request_routes][parser]") {
    CHECK_FALSE(
        parse_submit_body(
            R"({"connection_id":7,"connection_id":8,"pack":"p","definition_id":"d","variables":{}})")
            .has_value());
    CHECK_FALSE(
        parse_submit_body(
            R"({"connection_id":7,"pack":"p","definition_id":"d","variables":{"a":"1","a":"2"}})")
            .has_value());
}

TEST_CASE("parse_submit_body: more variables than a definition can declare is refused",
          "[outbound_request_routes][parser]") {
    json vars = json::object();
    for (std::size_t i = 0; i <= kMaxVariablesPerDefinition; ++i)
        vars["v" + std::to_string(i)] = "x";
    auto b = valid_body();
    b["variables"] = vars;
    CHECK_FALSE(parse_submit_body(b.dump()).has_value());
    json at_limit = json::object();
    for (std::size_t i = 0; i < kMaxVariablesPerDefinition; ++i)
        at_limit["v" + std::to_string(i)] = "x";
    b["variables"] = at_limit;
    CHECK(parse_submit_body(b.dump()).has_value());
}

TEST_CASE("parse_submit_body: a body of exactly the cap parses its shape, one more is refused",
          "[outbound_request_routes][parser]") {
    auto b = valid_body();
    b["caller_key"] = "";
    const std::string base = b.dump();
    // Pad the pack so the document is exactly kSubmitBodyMaxBytes (the shape check passes; the
    // service judges the values).
    std::string text = base;
    const std::size_t pad = kSubmitBodyMaxBytes - text.size();
    b["pack"] = std::string(std::string{"example_api"}.size() + pad, 'p');
    text = b.dump();
    REQUIRE(text.size() == kSubmitBodyMaxBytes);
    CHECK(parse_submit_body(text).has_value());
    b["pack"] = b["pack"].get<std::string>() + "p";
    CHECK_FALSE(parse_submit_body(b.dump()).has_value());
}

TEST_CASE("submit: a bad body is refused 400 with one denied row and nothing is submitted",
          "[outbound_request_routes][parser]") {
    Harness h;
    h.start();
    auto b = valid_body();
    b["extra"] = "SECRETVALUE";
    const auto res = h.post(b.dump());
    CHECK(res->status == 400);
    CHECK(body_of(*res)["error"]["reason"] == "bad_body");
    CHECK_FALSE(has(res->body, "SECRETVALUE"));
    CHECK(h.submitted.empty());
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].result == "denied");
    CHECK_FALSE(has(h.audit[0].detail, "SECRETVALUE"));
    CHECK(has(h.counters(), "yuzu_server_outbound_submit_refused_total{reason=\"bad_request\"} 1"));
}

TEST_CASE("submit: a body over the cap is 413 and is not parsed",
          "[outbound_request_routes][parser]") {
    Harness h;
    h.start();
    const auto res = h.post(std::string(kSubmitBodyMaxBytes + 1, 'a'));
    CHECK(res->status == 413);
    CHECK(h.submitted.empty());
    CHECK(has(h.counters(), "yuzu_server_outbound_submit_refused_total{reason=\"bad_request\"} 1"));
}

// --- the answers of a submit ------------------------------------------------------------------

TEST_CASE("submit: a new request is 202 with its id, state and Location",
          "[outbound_request_routes][submit]") {
    Harness h;
    h.api_token_id = "tok-abc";
    h.start();
    const auto res = h.post(valid_body().dump());
    REQUIRE(res->status == 202);
    const auto j = body_of(*res);
    CHECK(j["data"]["request_id"] == "11111111-2222-3333-4444-555555555555");
    CHECK(j["data"]["state"] == "pending");
    CHECK(j["data"]["existing"] == false);
    CHECK_FALSE(j["data"].contains("audit_persisted"));
    CHECK(res->get_header_value("Location") ==
          "/api/v1/outbound/requests/11111111-2222-3333-4444-555555555555");
    CHECK(res->get_header_value("Cache-Control") == "no-store, private");

    REQUIRE(h.submitted.size() == 1);
    const auto& s = h.submitted[0];
    CHECK(s.submitter == "alice");
    CHECK(s.audit_principal == "alice");
    // The request attribution the service puts on every submit audit row.
    CHECK(s.attribution.principal_class == "agent");
    CHECK(s.attribution.source_ip == "203.0.113.9");
    CHECK(s.attribution.user_agent == "test-agent");
    CHECK(s.attribution.session_id == "sess-digest");
    CHECK(s.attribution.principal_role == "admin");
    CHECK_FALSE(s.correlation_id.empty());
    CHECK(s.connection_id == 7);
    CHECK(s.pack == "example_api");
    CHECK(s.definition_id == "create_record");
    CHECK(s.variables.at("title") == "hello");
    CHECK(s.caller_key == "key-1");
    REQUIRE(s.ttl.has_value());
    CHECK(s.ttl->count() == 600);
    CHECK(s.surface == SubmitSurface::Rest);
    CHECK(s.token_id == "tok-abc");
    CHECK_FALSE(s.approval_id.has_value());
}

TEST_CASE("submit: without a key, a lifetime or a token id none is passed",
          "[outbound_request_routes][submit]") {
    Harness h;
    h.start();
    auto b = valid_body();
    b.erase("caller_key");
    b.erase("ttl_seconds");
    REQUIRE(h.post(b.dump())->status == 202);
    REQUIRE(h.submitted.size() == 1);
    CHECK_FALSE(h.submitted[0].caller_key.has_value());
    CHECK_FALSE(h.submitted[0].ttl.has_value());
    CHECK_FALSE(h.submitted[0].token_id.has_value());
}

TEST_CASE("submit: an ordering key reaches the service; none is passed when none is given",
          "[outbound_request_routes][submit][outbound_ordering]") {
    Harness h;
    h.start();
    auto b = valid_body();
    b["ordering_key"] = "record:42";
    REQUIRE(h.post(b.dump())->status == 202);
    REQUIRE(h.post(valid_body().dump())->status == 202);
    REQUIRE(h.submitted.size() == 2);
    CHECK(h.submitted[0].ordering_key == "record:42");
    CHECK_FALSE(h.submitted[1].ordering_key.has_value());
}

TEST_CASE("submit: an ordering key that is not a string is 400 bad_ordering_key, audited once, "
          "never submitted",
          "[outbound_request_routes][submit][outbound_ordering]") {
    Harness h;
    h.start();
    auto b = valid_body();
    b["ordering_key"] = 12345;
    const auto res = h.post(b.dump());
    CHECK(res->status == 400);
    CHECK(body_of(*res)["error"]["reason"] == "bad_ordering_key");
    CHECK(h.submitted.empty());
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].result == "denied");
    CHECK(has(h.audit[0].detail, "reason=bad_ordering_key"));
    CHECK(has(h.counters(), "yuzu_server_outbound_submit_refused_total{reason=\"bad_request\"} 1"));
}

TEST_CASE("submit: an ordering key without a caller key is 400 ordering_key_needs_caller_key, "
          "audited once, never submitted",
          "[outbound_request_routes][submit][outbound_ordering]") {
    Harness h;
    h.start();
    auto b = valid_body();
    b["ordering_key"] = "record:42";
    b.erase("caller_key");
    const auto res = h.post(b.dump());
    CHECK(res->status == 400);
    CHECK(body_of(*res)["error"]["reason"] == "ordering_key_needs_caller_key");
    CHECK_FALSE(has(res->body, "record:42"));
    CHECK(h.submitted.empty());
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].result == "denied");
    CHECK(has(h.audit[0].detail, "reason=ordering_key_needs_caller_key"));
    CHECK(has(h.counters(), "yuzu_server_outbound_submit_refused_total{reason=\"bad_request\"} 1"));
    // The same body with a caller key is queued.
    b["caller_key"] = "key-1";
    CHECK(h.post(b.dump())->status == 202);
    REQUIRE(h.submitted.size() == 1);
    CHECK(h.submitted[0].ordering_key == "record:42");
    CHECK(h.submitted[0].caller_key == "key-1");
}

TEST_CASE("submit: the same key and payload again is 200 with existing true",
          "[outbound_request_routes][submit]") {
    Harness h;
    h.submit_answer = Accepted{"first-id", RequestState::Delivered, true, true};
    h.start();
    const auto res = h.post(valid_body().dump());
    CHECK(res->status == 200);
    const auto j = body_of(*res);
    CHECK(j["data"]["existing"] == true);
    CHECK(j["data"]["request_id"] == "first-id");
    CHECK(j["data"]["state"] == "delivered");
}

TEST_CASE("submit: a key answered from a dedup record of a deleted request is 200 with the old "
          "id, and a read of that id is 404",
          "[outbound_request_routes][submit][outbound_retention]") {
    const std::string old_id = "0b9b1f0e-6f0a-4c36-9f55-0f2f6f3a2222";
    for (const auto state : {RequestState::Delivered, RequestState::Dead, RequestState::Cancelled,
                             RequestState::Expired, RequestState::Abandoned}) {
        INFO(state_name(state));
        Harness h;
        h.submit_answer = Accepted{old_id, state, true, true};
        h.get_answer = std::unexpected(RequestError::NotFound);
        h.start();
        const auto res = h.post(valid_body().dump());
        REQUIRE(res->status == 200);
        const auto j = body_of(*res);
        CHECK(j["data"]["existing"] == true);
        CHECK(j["data"]["request_id"] == old_id);
        CHECK(j["data"]["state"] == std::string{state_name(state)});
        CHECK(res->get_header_value("Location") == "/api/v1/outbound/requests/" + old_id);
        CHECK(h.call("GET", std::string{kBase} + "/" + old_id)->status == 404);
    }
}

TEST_CASE("submit: a lost success audit row keeps the 2xx and says so",
          "[outbound_request_routes][submit]") {
    Harness h;
    h.submit_answer = Accepted{"id-9", RequestState::Pending, false, false};
    h.start();
    const auto res = h.post(valid_body().dump());
    CHECK(res->status == 202);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(body_of(*res)["data"]["audit_persisted"] == false);
}

TEST_CASE("submit: each refusal of the service answers its status, reason and hint",
          "[outbound_request_routes][submit]") {
    for (std::size_t i = 0; i < static_cast<std::size_t>(RequestError::kCount); ++i) {
        const auto error = static_cast<RequestError>(i);
        // A read of a missing request is a 404 elsewhere; for a submit every code has its row.
        Harness h;
        h.submit_answer = std::unexpected(error);
        h.start();
        const auto res = h.post(valid_body().dump());
        const auto expected = submit_refusal_of(error);
        INFO(request_error_name(error));
        CHECK(res->status == expected.status);
        const auto j = body_of(*res);
        REQUIRE(j.contains("error"));
        REQUIRE(j["error"].contains("reason"));
        REQUIRE(j["error"].contains("message"));
        REQUIRE(j["error"].contains("retry_after_ms"));
        CHECK(j["error"]["reason"] == std::string{request_error_name(error)});
        CHECK(j["error"]["message"] == std::string{request_error_message(error)});
        if (expected.retry_after_seconds > 0) {
            CHECK(res->get_header_value("Retry-After") ==
                  std::to_string(expected.retry_after_seconds));
            CHECK(j["error"]["retry_after_ms"] ==
                  static_cast<std::int64_t>(expected.retry_after_seconds) * 1000);
        } else {
            CHECK_FALSE(res->has_header("Retry-After"));
            CHECK(j["error"]["retry_after_ms"].is_null());
        }
    }
}

TEST_CASE("submit: the named statuses of the answers", "[outbound_request_routes][submit]") {
    const std::vector<std::pair<RequestError, int>> expected = {
        {RequestError::KeyConflict, 409},
        {RequestError::ConnectionPaused, 409},
        {RequestError::DefinitionNotAllowed, 409},
        {RequestError::QueueFull, 429},
        {RequestError::AuditUnavailable, 503},
        {RequestError::Unavailable, 503},
        {RequestError::Busy, 503},
        {RequestError::OutcomeUnknown, 503},
        {RequestError::UnknownDefinition, 400},
        {RequestError::UnknownConnection, 400},
        {RequestError::BadVariables, 400},
        {RequestError::BadCallerKey, 400},
        {RequestError::BadOrderingKey, 400},
        {RequestError::BadTtl, 400},
        {RequestError::BodyTooLarge, 400},
        {RequestError::BadSubmitter, 400},
    };
    for (const auto& [error, status] : expected) {
        Harness h;
        h.submit_answer = std::unexpected(error);
        h.start();
        INFO(request_error_name(error));
        CHECK(h.post(valid_body().dump())->status == status);
    }
    Harness lost;
    lost.submit_answer = std::unexpected(RequestError::OutcomeUnknown);
    lost.start();
    const auto res = lost.post(valid_body().dump());
    CHECK_FALSE(res->has_header("Retry-After"));
    CHECK(has(body_of(*res)["error"]["remediation"].get<std::string>(), "same caller key"));
}

TEST_CASE("submit: a check request is 409 definition_not_allowed through the real service, and "
          "nothing is read or stored",
          "[outbound_request_routes][submit]") {
    Harness h;
    CountingBackend backend;
    const auto catalogue = yuzu::test::request_catalogue(kCheckRequestPack);
    std::vector<SubmitAuditRow> audit_rows;
    OutboundEnqueueService service{backend, catalogue, [&audit_rows](const SubmitAuditRow& row) {
                                       audit_rows.push_back(row);
                                       return true;
                                   }};
    service.set_metrics(&h.metrics);
    h.submit_override = [&service](const SubmitRequest& request) {
        return service.submit(request);
    };
    h.start();

    auto body = valid_body();
    body["definition_id"] = "find_record";
    body["variables"] = json::object();
    const auto res = h.post(body.dump());

    CHECK(res->status == 409);
    const auto j = body_of(*res);
    REQUIRE(j.contains("error"));
    CHECK(j["error"]["reason"] == "definition_not_allowed");
    CHECK(j["error"]["message"] ==
          std::string{request_error_message(RequestError::DefinitionNotAllowed)});
    REQUIRE(j["error"].contains("remediation"));
    const auto remediation = j["error"]["remediation"].get<std::string>();
    CHECK(has(remediation,
              "a check request (a read with `matches`) or a job poll (a read that holds a job "
              "reference) cannot be submitted"));
    CHECK(has(remediation, "allowed definitions"));
    CHECK_FALSE(res->has_header("Retry-After"));

    // The service refused it before it read the connection, queued it or wrote an audit row.
    REQUIRE(h.submitted.size() == 1);
    CHECK(h.submitted[0].definition_id == "find_record");
    CHECK(backend.connection_reads == 0);
    CHECK(backend.enqueues == 0);
    CHECK(audit_rows.empty());
    CHECK(has(h.counters(),
              "yuzu_server_outbound_submit_refused_total{reason=\"definition_not_allowed\"} 1"));

    // The mutation that names the check is submittable on the same rig: the refusal is the
    // definition's own, not the pack's or the connection's.
    body["definition_id"] = "create_ticket";
    body["variables"] = {{"title", "hello"}};
    const auto other = h.post(body.dump());
    CHECK(other->status != 409);
    CHECK(backend.connection_reads > 0);
    CHECK(backend.enqueues == 1);
}

// --- the reads --------------------------------------------------------------------------------

TEST_CASE("list: filters, cursor and limit reach the store; a page names its next cursor",
          "[outbound_request_routes][list]") {
    Harness h;
    ListPage page;
    page.rows.push_back(sample_record());
    page.next = ListCursor{1700000001000, "0b9b1f0e-6f0a-4c36-9f55-0f2f6f3a1111"};
    h.list_answer = page;
    h.start();
    const auto res =
        h.call("GET", std::string{kBase} + "?state=dead&connection_id=7&limit=5&cursor=" +
                          encode_list_cursor(*page.next));
    REQUIRE(res->status == 200);
    REQUIRE(h.last_filter.has_value());
    CHECK(h.last_filter->state == RequestState::Dead);
    CHECK(h.last_filter->connection_id == 7);
    CHECK(h.last_limit == 5);
    REQUIRE(h.last_after.has_value());
    CHECK(h.last_after->created_at_ms == 1700000001000);
    const auto j = body_of(*res);
    CHECK(j["data"]["requests"].size() == 1);
    CHECK(j["data"]["next_cursor"] == encode_list_cursor(*page.next));
    CHECK(res->get_header_value("Cache-Control") == "no-store, private");
}

TEST_CASE("list: no parameters is the first page of the default size; the last page has no cursor",
          "[outbound_request_routes][list]") {
    Harness h;
    h.start();
    const auto res = h.call("GET", kBase);
    REQUIRE(res->status == 200);
    CHECK(h.last_limit == 50);
    CHECK_FALSE(h.last_filter->state.has_value());
    CHECK_FALSE(h.last_filter->connection_id.has_value());
    CHECK_FALSE(h.last_after.has_value());
    const auto j = body_of(*res);
    CHECK(j["data"]["requests"].empty());
    CHECK(j["data"]["next_cursor"].is_null());
}

TEST_CASE("list: a bad query is 400 and never reaches the store, never the first page",
          "[outbound_request_routes][list]") {
    // httplib drops an exactly repeated name=value pair while parsing the query, so the route
    // sees one parameter for ?state=dead&state=dead; a repeat with another value is the case.
    Harness h;
    h.start();
    for (const char* q : {"?state=bogus", "?state=", "?connection_id=0", "?connection_id=x",
                          "?connection_id=-1", "?limit=0", "?limit=101", "?limit=x",
                          "?cursor=garbage", "?cursor=", "?cursor=01.0b9b1f0e", "?unknown=1",
                          "?limit=1&limit=2", "?state=dead&state=pending"}) {
        INFO(q);
        CHECK(h.call("GET", std::string{kBase} + q)->status == 400);
    }
    CHECK(h.list_calls == 0);
    // A list is not a submit: the bad queries are not counted as refused submits.
    CHECK(has(h.counters(), "yuzu_server_outbound_submit_refused_total{reason=\"bad_request\"} 0"));
    // The page cap is 100.
    CHECK(h.call("GET", std::string{kBase} + "?limit=100")->status == 200);
    CHECK(h.last_limit == 100);
}

TEST_CASE("list: a store fault is 503 with the 5 second hint", "[outbound_request_routes][list]") {
    Harness h;
    h.list_answer = std::unexpected(RequestError::DbError);
    h.start();
    const auto res = h.call("GET", kBase);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "5");
    CHECK(body_of(*res)["error"]["retry_after_ms"] == 5000);
}

TEST_CASE("get: an unknown or malformed id is the same 404; a store fault is 503",
          "[outbound_request_routes][get]") {
    Harness h;
    h.get_answer = std::unexpected(RequestError::NotFound);
    h.start();
    const auto a = h.call("GET", std::string{kBase} + "/0b9b1f0e-6f0a-4c36-9f55-0f2f6f3a1111");
    CHECK(a->status == 404);
    h.get_answer = std::unexpected(RequestError::BadId);
    const auto b = h.call("GET", std::string{kBase} + "/not-an-id");
    CHECK(b->status == 404);
    CHECK(body_of(*a)["error"]["message"] == body_of(*b)["error"]["message"]);
    CHECK(body_of(*a)["error"]["reason"] == body_of(*b)["error"]["reason"]);
    h.get_answer = std::unexpected(RequestError::DbError);
    CHECK(h.call("GET", std::string{kBase} + "/abc")->status == 503);
}

TEST_CASE("views: no variable, token, claim, namespace key or caller key ever; the vendor ref on "
          "get only",
          "[outbound_request_routes][views]") {
    Harness h;
    ListPage page;
    page.rows.push_back(sample_record());
    h.list_answer = page;
    h.start();

    const auto list = h.call("GET", kBase);
    const auto one = h.call("GET", std::string{kBase} + "/0b9b1f0e-6f0a-4c36-9f55-0f2f6f3a1111");
    REQUIRE(list->status == 200);
    REQUIRE(one->status == 200);
    for (const auto* res : {list.get(), one.get()}) {
        for (const char* marker : {"VARIABLESMARKER", "ATTEMPTTOKENMARKER", "NSKEYHEXMARKER",
                                   "CALLERKEYMARKER", "TOKENIDMARKER", "7351946280"}) {
            INFO(marker);
            CHECK_FALSE(has(res->body, marker));
        }
        for (const char* key : {"\"variables\"", "\"attempt_token\"", "\"claim_expires_at",
                                "\"namespace", "\"caller_key\"", "\"token_id\"", "\"pack_digest\""})
            CHECK_FALSE(has(res->body, key));
    }
    // external_ref: get only; the list says only that one exists.
    CHECK_FALSE(has(list->body, "REF-123"));
    CHECK_FALSE(has(list->body, "external_ref"));
    CHECK(has(one->body, "REF-123"));
    const auto item = body_of(*list)["data"]["requests"][0];
    CHECK(item["has_ref"] == true);
    CHECK_FALSE(item.contains("submitter"));
    CHECK_FALSE(item.contains("audit_pending"));
}

TEST_CASE("views: the fields, in milliseconds, with the slug and the advisory audit flag",
          "[outbound_request_routes][views]") {
    Harness h;
    h.start();
    const auto j = body_of(*h.call("GET", std::string{kBase} + "/abc"))["data"];
    CHECK(j["id"] == "0b9b1f0e-6f0a-4c36-9f55-0f2f6f3a1111");
    CHECK(j["connection_id"] == 7);
    CHECK(j["connection_slug"] == "records");
    CHECK(j["pack"] == "example_api");
    CHECK(j["pack_version"] == 3);
    CHECK(j["definition_id"] == "create_record");
    CHECK(j["state"] == "dead");
    CHECK(j["outcome"] == "rejected");
    CHECK(j["outcome_reason"] == "rejected_by_vendor");
    CHECK(j["attempt_no"] == 4);
    CHECK(j["generation"] == 2);
    CHECK(j["submitter"] == "alice");
    CHECK(j["has_caller_key"] == true);
    CHECK(j["payload_digest"] == "0123456789abcdef");
    CHECK(j["audit_pending"] == true);
    CHECK(j["created_at_ms"] == 1700000001000);
    CHECK(j["updated_at_ms"] == 1700000002000);
    CHECK(j["expires_at_ms"] == 1700000009000);
    CHECK(j["next_attempt_at_ms"] == 1700000003000);
    CHECK(j["external_ref"] == "REF-123");

    // audit_pending mirrors the flag; a request with no key, no outcome and no ref omits them.
    auto bare = sample_record();
    bare.audit_owed = false;
    bare.caller_key.reset();
    bare.outcome.reset();
    bare.outcome_reason.reset();
    bare.external_ref.reset();
    h.get_answer = bare;
    const auto k = body_of(*h.call("GET", std::string{kBase} + "/abc"))["data"];
    CHECK(k["audit_pending"] == false);
    CHECK(k["has_caller_key"] == false);
    CHECK(k["has_ref"] == false);
    CHECK_FALSE(k.contains("external_ref"));
    CHECK_FALSE(k.contains("outcome"));
    CHECK_FALSE(k.contains("outcome_reason"));

    // A connection that is gone has no slug field, not a made-up one.
    h.slugs.clear();
    CHECK_FALSE(
        body_of(*h.call("GET", std::string{kBase} + "/abc"))["data"].contains("connection_slug"));
}

TEST_CASE("get: an unreadable stored row whose columns read is 422 unreadable_row",
          "[outbound_request_routes][get][resolution]") {
    Harness h;
    h.get_answer = std::unexpected(RequestError::UnreadableRow);
    h.head_answer = RequestHead{};
    h.start();
    const auto res = h.call("GET", std::string{kBase} + "/0b9b1f0e-6f0a-4c36-9f55-0f2f6f3a1111");
    CHECK(res->status == 422);
    CHECK(h.head_calls == 1);
    const auto j = body_of(*res);
    CHECK(j["error"]["reason"] == std::string{kUnreadableRowReason});
    CHECK(j["error"]["message"] == std::string{kUnreadableRowMessage});
    CHECK(j["error"]["retry_after_ms"].is_null());
    CHECK(res->get_header_value("Retry-After").empty());
    // Only the fixed text: no row value of any kind.
    CHECK_FALSE(has(res->body, "VARIABLESMARKER"));
    CHECK_FALSE(has(res->body, "CALLERKEYMARKER"));
}

TEST_CASE("get: a failed query is 503 with the retry hint and never asks for the columns",
          "[outbound_request_routes][get][resolution]") {
    Harness h;
    h.get_answer = std::unexpected(RequestError::DbError);
    h.head_answer = RequestHead{}; // the columns would read, so only the error code keeps it a 503
    h.start();
    const auto res = h.call("GET", std::string{kBase} + "/0b9b1f0e-6f0a-4c36-9f55-0f2f6f3a1111");
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "5");
    CHECK(body_of(*res)["error"]["retry_after_ms"] == 5000);
    CHECK(h.head_calls == 0);
    CHECK(body_of(*res)["error"]["reason"] == "db_error");
    CHECK_FALSE(has(res->body, "unreadable"));
    CHECK_FALSE(has(res->body, "cancel"));
    CHECK_FALSE(has(res->body, "abandon"));
}

TEST_CASE("get: an unreadable stored row whose columns do not read either is a 503; other faults "
          "do not ask for the columns",
          "[outbound_request_routes][get][resolution]") {
    Harness h;
    h.get_answer = std::unexpected(RequestError::UnreadableRow);
    h.head_answer = std::unexpected(RequestError::DbError);
    h.start();
    const auto a = h.call("GET", std::string{kBase} + "/abc");
    CHECK(a->status == 503);
    CHECK(a->get_header_value("Retry-After") == "5");
    CHECK(body_of(*a)["error"]["retry_after_ms"] == 5000);
    CHECK(h.head_calls == 1);
    CHECK_FALSE(has(a->body, "cancel"));
    CHECK_FALSE(has(a->body, "abandon"));
    for (const auto e : {RequestError::NotFound, RequestError::Unavailable, RequestError::Busy,
                         RequestError::DbError}) {
        h.get_answer = std::unexpected(e);
        (void)h.call("GET", std::string{kBase} + "/abc");
    }
    CHECK(h.head_calls == 1);
}

TEST_CASE("views: has_ordering_key always, blocked_by only when the store read one, never the key",
          "[outbound_request_routes][views][outbound_ordering]") {
    Harness h;
    h.start();
    const auto path = std::string{kBase} + "/abc";

    // An unkeyed request: has_ordering_key false and no blocked_by.
    auto j = body_of(*h.call("GET", path))["data"];
    CHECK(j["has_ordering_key"] == false);
    CHECK_FALSE(j.contains("blocked_by"));

    // A keyed request that is not held back.
    auto r = sample_record();
    r.ordering_key = "ORDERINGKEYMARKER";
    r.ordering_seq = 41;
    h.get_answer = r;
    const auto head = h.call("GET", path);
    j = body_of(*head)["data"];
    CHECK(j["has_ordering_key"] == true);
    CHECK_FALSE(j.contains("blocked_by"));

    // A keyed request held back by another: the id of the blocker, and still never the key.
    r.state = RequestState::Pending;
    r.blocked_by = "99999999-2222-3333-4444-555555555555";
    h.get_answer = r;
    const auto waiting = h.call("GET", path);
    j = body_of(*waiting)["data"];
    CHECK(j["blocked_by"] == "99999999-2222-3333-4444-555555555555");
    for (const auto* res : {head.get(), waiting.get()}) {
        CHECK_FALSE(has(res->body, "ORDERINGKEYMARKER"));
        CHECK_FALSE(has(res->body, "\"ordering_key\""));
        CHECK_FALSE(has(res->body, "ordering_seq"));
    }

    // The list item carries neither field (the store fills blocked_by on a single read only).
    const auto item = request_item_view(r, "records");
    CHECK_FALSE(item.contains("has_ordering_key"));
    CHECK_FALSE(item.contains("blocked_by"));
}

TEST_CASE("views: a dead request accepts replay, and cancel as well when it has an ordering key",
          "[outbound_request_routes][views][outbound_ordering][replay]") {
    using std::string_view;
    // A keyed dead request lists the release of its key first, then the replay.
    CHECK(accepted_actions(RequestState::Dead, true) ==
          std::vector<string_view>{"cancel", "replay"});
    CHECK(accepted_actions(RequestState::Dead, false) == std::vector<string_view>{"replay"});
    CHECK(accepted_actions(RequestState::Dead) == std::vector<string_view>{"replay"});
    // The flag changes nothing for any other state.
    for (const auto s : {RequestState::Sending, RequestState::Delivered, RequestState::Cancelled,
                         RequestState::Expired, RequestState::Abandoned})
        CHECK(accepted_actions(s, true).empty());
    CHECK(accepted_actions(RequestState::Pending, true) == std::vector<string_view>{"cancel"});

    Harness h;
    h.start();
    auto r = sample_record();
    r.state = RequestState::Dead;
    r.ordering_key = "k";
    r.ordering_seq = 1;
    h.get_answer = r;
    auto j = body_of(*h.call("GET", std::string{kBase} + "/abc"))["data"];
    CHECK(j["accepted_actions"] == json::array({"cancel", "replay"}));
    r.ordering_key.reset();
    r.ordering_seq.reset();
    h.get_answer = r;
    j = body_of(*h.call("GET", std::string{kBase} + "/abc"))["data"];
    CHECK(j["accepted_actions"] == json::array({"replay"}));
}

TEST_CASE("views: a dead request on which a check found more than one row offers no replay, and "
          "keeps cancel only when it holds an ordering key",
          "[outbound_request_routes][views][resolution][outbound_probe]") {
    Harness h;
    h.start();
    auto r = sample_record();
    r.state = RequestState::Dead;
    r.outcome_reason = "rejected_by_vendor";
    // Without the finding: replay.
    h.get_answer = r;
    auto j = body_of(*h.call("GET", std::string{kBase} + "/abc"))["data"];
    CHECK(j["accepted_actions"] == json::array({"replay"}));
    CHECK_FALSE(j.contains("check"));

    // The finding arrived after the resend ended dead: unkeyed, nothing; keyed, cancel only.
    r.duplicate_found = true;
    h.get_answer = r;
    j = body_of(*h.call("GET", std::string{kBase} + "/abc"))["data"];
    CHECK(j["accepted_actions"] == json::array());
    REQUIRE(j.contains("check"));
    CHECK(j["check"] == json{{"open", false}, {"duplicate_found", true}});
    r.ordering_key = "k";
    r.ordering_seq = 1;
    h.get_answer = r;
    j = body_of(*h.call("GET", std::string{kBase} + "/abc"))["data"];
    CHECK(j["accepted_actions"] == json::array({"cancel"}));
}

TEST_CASE("views: accepted actions follow the state, and an operator's reason is marked",
          "[outbound_request_routes][views][resolution]") {
    using std::string_view;
    CHECK(accepted_actions(RequestState::Pending) == std::vector<string_view>{"cancel"});
    CHECK(accepted_actions(RequestState::RetryWait) == std::vector<string_view>{"cancel"});
    CHECK(accepted_actions(RequestState::NeedsResolution) ==
          std::vector<string_view>{"delivered", "send_again", "abandon"});
    CHECK(accepted_actions(RequestState::Dead) == std::vector<string_view>{"replay"});
    for (const auto s : {RequestState::Sending, RequestState::Delivered, RequestState::Cancelled,
                         RequestState::Expired, RequestState::Abandoned})
        CHECK(accepted_actions(s).empty());

    Harness h;
    h.start();
    auto r = sample_record();
    r.state = RequestState::NeedsResolution;
    r.outcome_reason = "ambiguous_send";
    h.get_answer = r;
    auto j = body_of(*h.call("GET", std::string{kBase} + "/abc"))["data"];
    CHECK(j["accepted_actions"] == json::array({"delivered", "send_again", "abandon"}));
    CHECK(j["resolved_by_operator"] == false);

    for (const auto* reason : {"operator_delivered", "operator_cancelled", "operator_abandoned",
                               "operator_resend", "operator_replayed"}) {
        r.state = RequestState::Delivered;
        r.outcome_reason = reason;
        h.get_answer = r;
        j = body_of(*h.call("GET", std::string{kBase} + "/abc"))["data"];
        INFO(reason);
        CHECK(j["resolved_by_operator"] == true);
        CHECK(j["accepted_actions"].empty());
        CHECK(j["outcome_reason"] == reason);
    }
    // The list view carries neither marker.
    CHECK_FALSE(request_item_view(r, "records").contains("accepted_actions"));
    CHECK_FALSE(request_item_view(r, "records").contains("resolved_by_operator"));
}

TEST_CASE("views: the check is shown only while it is open or found more than one row, and then "
          "send_again is not an action",
          "[outbound_request_routes][views][resolution][outbound_probe]") {
    using std::string_view;
    CHECK(accepted_actions(RequestState::NeedsResolution, false, true) ==
          std::vector<string_view>{"delivered", "abandon"});
    CHECK(accepted_actions(RequestState::NeedsResolution, false, false) ==
          std::vector<string_view>{"delivered", "send_again", "abandon"});
    // The flag changes nothing for another state, except that a dead request is not replayed
    // (it can still release its key).
    CHECK(accepted_actions(RequestState::Dead, false, true).empty());
    CHECK(accepted_actions(RequestState::Dead, true, true) == std::vector<string_view>{"cancel"});
    CHECK(accepted_actions(RequestState::Dead, false, false) == std::vector<string_view>{"replay"});
    CHECK(accepted_actions(RequestState::Pending, false, true) ==
          std::vector<string_view>{"cancel"});

    Harness h;
    h.start();
    auto r = sample_record();
    r.state = RequestState::NeedsResolution;
    r.outcome_reason = "ambiguous_send";
    h.get_answer = r;
    auto j = body_of(*h.call("GET", std::string{kBase} + "/abc"))["data"];
    CHECK_FALSE(j.contains("check"));

    r.probe_deadline_ms = 1'800'000'000'000;
    h.get_answer = r;
    j = body_of(*h.call("GET", std::string{kBase} + "/abc"))["data"];
    REQUIRE(j.contains("check"));
    CHECK(j["check"] ==
          json{{"open", true}, {"deadline_ms", 1'800'000'000'000}, {"duplicate_found", false}});
    CHECK(j["accepted_actions"] == json::array({"delivered", "abandon"}));

    // The check ended with more than one row: closed, no deadline.
    r.probe_deadline_ms.reset();
    r.duplicate_found = true;
    r.outcome_reason = "probe_found_many";
    h.get_answer = r;
    j = body_of(*h.call("GET", std::string{kBase} + "/abc"))["data"];
    REQUIRE(j.contains("check"));
    CHECK(j["check"] == json{{"open", false}, {"duplicate_found", true}});
    CHECK(j["accepted_actions"] == json::array({"delivered", "abandon"}));

    // A check that ended with none: nothing to show, and send_again is allowed.
    r.duplicate_found = false;
    r.outcome_reason = "probe_found_none";
    h.get_answer = r;
    j = body_of(*h.call("GET", std::string{kBase} + "/abc"))["data"];
    CHECK_FALSE(j.contains("check"));
    CHECK(j["accepted_actions"] == json::array({"delivered", "send_again", "abandon"}));

    // The list view carries no check.
    r.probe_deadline_ms = 1'800'000'000'000;
    CHECK_FALSE(request_item_view(r, "records").contains("check"));
}

TEST_CASE(
    "view: a delivered request flagged by the duplicate look shows the check and nothing else "
    "changes",
    "[outbound_request_routes][views][outbound_duplicate]") {
    Harness h;
    h.start();
    auto r = sample_record();
    r.state = RequestState::Delivered;
    r.outcome = "delivered";
    r.outcome_reason = "ok";
    r.audit_owed = false;

    // No finding: no check, and nothing to do.
    h.get_answer = r;
    auto plain = body_of(*h.call("GET", std::string{kBase} + "/abc"))["data"];
    CHECK_FALSE(plain.contains("check"));
    CHECK(plain["state"] == "delivered");
    CHECK(plain["accepted_actions"] == json::array());

    // A look found more than one record: the check shows a closed flag with no deadline. The state,
    // the reason, the reference flag and the actions are the ones of the request without it.
    r.duplicate_found = true;
    h.get_answer = r;
    const auto flagged = body_of(*h.call("GET", std::string{kBase} + "/abc"))["data"];
    REQUIRE(flagged.contains("check"));
    CHECK(flagged["check"] == json{{"open", false}, {"duplicate_found", true}});
    CHECK_FALSE(flagged["check"].contains("deadline_ms"));
    CHECK(flagged["state"] == plain["state"]);
    CHECK(flagged["outcome_reason"] == plain["outcome_reason"]);
    CHECK(flagged["has_ref"] == plain["has_ref"]);
    CHECK(flagged["external_ref"] == plain["external_ref"]);
    CHECK(flagged["updated_at_ms"] == plain["updated_at_ms"]);
    CHECK(flagged["accepted_actions"] == json::array());
    CHECK(flagged["accepted_actions"] == plain["accepted_actions"]);

    // The list view carries no check, flagged or not.
    CHECK_FALSE(request_item_view(r, "records").contains("check"));
}

TEST_CASE("check reasons: each has a sentence, none says the record does not exist, others have "
          "none",
          "[outbound_request_routes][views][outbound_probe]") {
    CHECK(check_reason_text(reason::kProbeFoundNone) ==
          "the check did not find a record this account can see");
    CHECK(check_reason_text(reason::kProbeFoundMany) == "the check found more than one row");
    // A check that ran out of time says where a late result is read, and that no check may have
    // been sent; it never says that no record exists.
    CHECK(check_reason_text(reason::kProbeTimedOut) ==
          "the check ended at its time limit without an answer: the attempts may hold a late "
          "result, and it can also mean that no check was sent");
    for (const auto token :
         {reason::kProbeFound, reason::kProbeFoundReferenceUnknown, reason::kProbeFoundNone,
          reason::kProbeFoundMany, reason::kProbeRetry, reason::kProbeTimedOut, reason::kProbeLost,
          std::string_view{"probe_not_permitted"}}) {
        INFO(token);
        const auto text = check_reason_text(token);
        CHECK_FALSE(text.empty());
        CHECK(text.find("does not exist") == std::string_view::npos);
        CHECK(text.find("no record") == std::string_view::npos);
    }
    // A reason of the engine that is not the check's has no check sentence.
    for (const auto token :
         {reason::kAmbiguousSend, reason::kClaimLostAfterIntent, reason::kOperatorDelivered,
          std::string_view{""}, std::string_view{"probe"}})
        CHECK(check_reason_text(token).empty());
}

TEST_CASE("get: a needs_resolution request lists its attempts as evidence, and no other state does",
          "[outbound_request_routes][views][resolution]") {
    Harness h;
    AttemptEvidence settled;
    settled.attempt_no = 1;
    settled.send_intent_at_ms = 1700000001500;
    settled.result = "timeout";
    settled.settled_at_ms = 1700000002500;
    AttemptEvidence open;
    open.attempt_no = 2;
    open.send_intent_at_ms = 1700000003500;
    open.late_result = true;
    h.attempts_answer = std::vector<AttemptEvidence>{settled, open};
    auto r = sample_record();
    r.state = RequestState::NeedsResolution;
    h.get_answer = r;
    h.start();

    const auto res = h.call("GET", std::string{kBase} + "/abc");
    REQUIRE(res->status == 200);
    CHECK(h.attempts_calls == 1);
    const auto attempts = body_of(*res)["data"]["attempts"];
    REQUIRE(attempts.size() == 2);
    CHECK(attempts[0]["attempt_no"] == 1);
    CHECK(attempts[0]["send_intent_at_ms"] == 1700000001500);
    CHECK(attempts[0]["result"] == "timeout");
    CHECK(attempts[0]["settled_at_ms"] == 1700000002500);
    CHECK(attempts[0]["late_result"] == false);
    CHECK(attempts[1]["attempt_no"] == 2);
    CHECK_FALSE(attempts[1].contains("result"));
    CHECK_FALSE(attempts[1].contains("settled_at_ms"));
    CHECK(attempts[1]["late_result"] == true);
    // Still no variable, token, claim or key.
    for (const char* marker : {"VARIABLESMARKER", "ATTEMPTTOKENMARKER", "NSKEYHEXMARKER",
                               "CALLERKEYMARKER", "TOKENIDMARKER"})
        CHECK_FALSE(has(res->body, marker));

    // Another state: the attempts are not read and the field is absent.
    h.get_answer = sample_record(); // dead
    const auto other = h.call("GET", std::string{kBase} + "/abc");
    CHECK(h.attempts_calls == 1);
    CHECK_FALSE(body_of(*other)["data"].contains("attempts"));
    // The list never carries them.
    ListPage page;
    page.rows.push_back(r);
    h.list_answer = page;
    CHECK_FALSE(has(h.call("GET", kBase)->body, "attempts"));
    CHECK(h.attempts_calls == 1);
}

TEST_CASE("get: when the attempts cannot be read the answer is the store fault, not a request "
          "that looks undecidable",
          "[outbound_request_routes][views][resolution]") {
    Harness h;
    auto r = sample_record();
    r.state = RequestState::NeedsResolution;
    h.get_answer = r;
    h.attempts_answer = std::unexpected(RequestError::DbError);
    h.start();
    const auto res = h.call("GET", std::string{kBase} + "/abc");
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "5");
}

TEST_CASE("views: the credential reasons are one neutral reason",
          "[outbound_request_routes][views]") {
    Harness h;
    h.start();
    for (const char* reason :
         {"credential_unavailable", "credential_mismatch", "credential_missing"}) {
        auto r = sample_record();
        r.outcome_reason = reason;
        h.get_answer = r;
        const auto res = h.call("GET", std::string{kBase} + "/abc");
        INFO(reason);
        CHECK(body_of(*res)["data"]["outcome_reason"] == std::string{kNeutralCredentialReason});
        CHECK_FALSE(has(res->body, reason));
    }
    // The same through the list view builder.
    auto r = sample_record();
    r.outcome_reason = "credential_mismatch";
    CHECK(request_item_view(r, "records")["outcome_reason"] ==
          std::string{kNeutralCredentialReason});
}

TEST_CASE("views: the credential reasons of a check are one neutral reason",
          "[outbound_request_routes][views][outbound_probe][security]") {
    Harness h;
    h.start();
    for (const char* reason : {"probe_credential_unavailable", "probe_credential_mismatch",
                               "probe_credential_missing"}) {
        auto r = sample_record();
        r.state = RequestState::NeedsResolution;
        r.outcome_reason = reason;
        h.get_answer = r;
        const auto res = h.call("GET", std::string{kBase} + "/abc");
        INFO(reason);
        const auto body = body_of(*res);
        REQUIRE(body.contains("data"));
        REQUIRE(body["data"].contains("outcome_reason"));
        CHECK(body["data"]["outcome_reason"] == std::string{kNeutralProbeCredentialReason});
        CHECK_FALSE(has(res->body, reason));
        // The list view builder is the one the single view builds on.
        CHECK(request_item_view(r, "records")["outcome_reason"] ==
              std::string{kNeutralProbeCredentialReason});
    }
}

TEST_CASE("views: a hostile vendor reference is data, escaped in the body",
          "[outbound_request_routes][views]") {
    Harness h;
    auto r = sample_record();
    r.external_ref = std::string("<script>\"x\"\n\xff");
    h.get_answer = r;
    h.start();
    const auto res = h.call("GET", std::string{kBase} + "/abc");
    REQUIRE(res->status == 200);
    const auto parsed = json::parse(res->body);
    CHECK(parsed["data"]["external_ref"].is_string());
}

TEST_CASE("the routes seed the three surface refusal reasons at zero",
          "[outbound_request_routes][metrics]") {
    Harness h;
    h.start();
    const auto text = h.counters();
    for (const char* reason : {"forbidden", "bad_request", "unavailable"}) {
        INFO(reason);
        CHECK(has(text, std::string{"yuzu_server_outbound_submit_refused_total{reason=\""} +
                            reason + "\"} 0"));
    }
}

// --- read scope: a caller reads the requests they submitted, or all of them ---------------------

namespace {

constexpr const char* kAliceId = "aaaaaaaa-0000-4000-8000-000000000001";
constexpr const char* kBobId = "bbbbbbbb-0000-4000-8000-000000000002";
constexpr const char* kUnknownId = "cccccccc-0000-4000-8000-000000000003";

[[nodiscard]] StoredRow stored_row(const char* id, const char* submitter, bool unreadable = false) {
    StoredRow row;
    row.record = sample_record();
    row.record.id = id;
    row.record.submitter = submitter;
    row.unreadable = unreadable;
    return row;
}

[[nodiscard]] std::string path_of(const char* id) {
    return std::string{kBase} + "/" + id;
}

/// The ids of the requests in a list answer, in order. Fails the case when the answer is not a
/// list.
[[nodiscard]] std::vector<std::string> listed_ids(const httplib::Response& res) {
    std::vector<std::string> ids;
    REQUIRE(res.status == 200);
    const auto j = json::parse(res.body);
    REQUIRE(j.contains("data"));
    REQUIRE(j["data"].contains("requests"));
    for (const auto& item : j["data"]["requests"]) {
        REQUIRE(item.contains("id"));
        ids.push_back(item["id"].get<std::string>());
    }
    return ids;
}

/// The body of an answer with the correlation id removed, so two answers compare on what they say.
[[nodiscard]] json without_correlation(const httplib::Response& res) {
    auto j = json::parse(res.body);
    if (j.contains("error") && j["error"].is_object())
        j["error"].erase("correlation_id");
    return j;
}

} // namespace

TEST_CASE("read scope: the gates run in order and the scope is asked the session's username",
          "[outbound_request_routes][scope]") {
    Harness h;
    h.username = "carol";
    h.rows = {stored_row(kAliceId, "alice")};
    h.start();
    CHECK(h.call("GET", kBase)->status == 200);
    CHECK(h.call("GET", path_of(kAliceId))->status == 200);
    CHECK(h.events == std::vector<std::string>{"auth", "perm", "scope", "list", "auth", "perm",
                                               "scope", "get"});
    CHECK(h.scope_usernames == std::vector<std::string>{"carol", "carol"});
    REQUIRE(h.perm_calls.size() == 2);
    CHECK(h.perm_calls[0] == "OutboundRequest:Read");
    CHECK(h.perm_calls[1] == "OutboundRequest:Read");
}

TEST_CASE("read scope: an own scope lists and reads only that submitter's requests",
          "[outbound_request_routes][scope]") {
    Harness h;
    h.scope_answer = RequestReadScope::own("alice");
    h.rows = {stored_row(kBobId, "bob"), stored_row(kAliceId, "alice")};
    h.start();
    CHECK(listed_ids(*h.call("GET", kBase)) == std::vector<std::string>{kAliceId});
    CHECK(h.call("GET", path_of(kAliceId))->status == 200);
    CHECK(h.call("GET", path_of(kBobId))->status == 404);
    REQUIRE(h.seen_submitters.size() == 3);
    for (const auto& seen : h.seen_submitters) {
        REQUIRE(seen.has_value());
        CHECK(*seen == "alice");
    }
}

TEST_CASE("read scope: an all scope lists and reads every submitter's requests",
          "[outbound_request_routes][scope]") {
    Harness h;
    h.scope_answer = RequestReadScope::all();
    h.rows = {stored_row(kBobId, "bob"), stored_row(kAliceId, "alice")};
    h.start();
    CHECK(listed_ids(*h.call("GET", kBase)) == std::vector<std::string>{kBobId, kAliceId});
    CHECK(h.call("GET", path_of(kBobId))->status == 200);
    CHECK(h.call("GET", path_of(kAliceId))->status == 200);
    REQUIRE(h.seen_submitters.size() == 3);
    for (const auto& seen : h.seen_submitters)
        CHECK_FALSE(seen.has_value());
}

TEST_CASE("read scope: a caller refused OutboundRequest:Read never reaches the scope or the store",
          "[outbound_request_routes][scope][auth]") {
    Harness h;
    h.denied_op = "Read";
    h.rows = {stored_row(kAliceId, "alice")};
    h.start();
    CHECK(h.call("GET", kBase)->status == 403);
    CHECK(h.call("GET", path_of(kAliceId))->status == 403);
    CHECK(h.scope_usernames.empty());
    CHECK(h.list_calls == 0);
    CHECK(h.get_calls == 0);
    CHECK(h.head_calls == 0);
}

TEST_CASE("read scope: an unauthenticated caller is refused before the scope is asked",
          "[outbound_request_routes][scope][auth]") {
    Harness h;
    h.authenticated = false;
    h.start();
    CHECK(h.call("GET", kBase)->status == 401);
    CHECK(h.call("GET", path_of(kAliceId))->status == 401);
    CHECK(h.scope_usernames.empty());
    CHECK(h.list_calls == 0);
    CHECK(h.get_calls == 0);
}

TEST_CASE("read scope: a store that is not ready answers before the scope is asked",
          "[outbound_request_routes][scope]") {
    Harness h;
    h.ready = false;
    h.start();
    CHECK(h.call("GET", kBase)->status == 503);
    CHECK(h.call("GET", path_of(kAliceId))->status == 503);
    CHECK(h.scope_usernames.empty());
    CHECK(h.list_calls == 0);
    CHECK(h.get_calls == 0);
}

TEST_CASE("read scope: a scope that cannot be decided answers the store-unavailable 503 and reads "
          "nothing",
          "[outbound_request_routes][scope]") {
    // The answer a store that is not open gives, as the reference.
    Harness reference;
    reference.ready = false;
    reference.start();
    const auto expected = reference.call("GET", kBase);
    REQUIRE(expected->status == 503);

    for (const auto error :
         {RequestError::Unavailable, RequestError::DbError, RequestError::Busy}) {
        Harness h;
        h.scope_answer = std::unexpected(error);
        h.rows = {stored_row(kAliceId, "alice")};
        h.start();
        for (const auto& path : {std::string{kBase}, path_of(kAliceId)}) {
            INFO(path);
            const auto res = h.call("GET", path);
            CHECK(res->status == 503);
            CHECK(res->get_header_value("Retry-After") ==
                  expected->get_header_value("Retry-After"));
            CHECK(res->get_header_value("Retry-After") == "5");
            CHECK(without_correlation(*res) == without_correlation(*expected));
            CHECK(res->get_header_value("Cache-Control") == "no-store, private");
        }
        CHECK(h.scope_usernames.size() == 2);
        CHECK(h.list_calls == 0);
        CHECK(h.get_calls == 0);
        CHECK(h.head_calls == 0);
    }
}

TEST_CASE("read scope: a read whose scope is undecided does not count as a refused submit",
          "[outbound_request_routes][scope][metrics]") {
    Harness h;
    h.scope_answer = std::unexpected(RequestError::Unavailable);
    h.start();
    CHECK(h.call("GET", kBase)->status == 503);
    CHECK(h.call("GET", path_of(kAliceId))->status == 503);
    const auto text = h.counters();
    CHECK(has(text, "yuzu_server_outbound_submit_refused_total{reason=\"unavailable\"} 0"));
    // A submit that is not served still counts.
    h.ready = false;
    CHECK(h.post(valid_body().dump())->status == 503);
    CHECK(has(h.counters(), "yuzu_server_outbound_submit_refused_total{reason=\"unavailable\"} 1"));
}

TEST_CASE("read scope: a route with no scope closure answers the store-unavailable 503 and reads "
          "nothing",
          "[outbound_request_routes][scope]") {
    Harness reference;
    reference.ready = false;
    reference.start();
    const auto expected = reference.call("GET", kBase);
    REQUIRE(expected->status == 503);

    Harness h;
    h.wire_scope = false;
    h.rows = {stored_row(kAliceId, "alice")};
    h.start();
    for (const auto& path : {std::string{kBase}, path_of(kAliceId)}) {
        INFO(path);
        const auto res = h.call("GET", path);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Retry-After") == "5");
        CHECK(without_correlation(*res) == without_correlation(*expected));
    }
    CHECK(h.list_calls == 0);
    CHECK(h.get_calls == 0);
    CHECK(h.head_calls == 0);
    // A caller the gates refuse still gets the gate's answer, not the wiring fault.
    h.denied_op = "Read";
    CHECK(h.call("GET", kBase)->status == 403);
}

TEST_CASE("read scope: another submitter's id answers exactly as an unknown id",
          "[outbound_request_routes][scope][get]") {
    Harness h;
    h.scope_answer = RequestReadScope::own("alice");
    h.rows = {stored_row(kAliceId, "alice"), stored_row(kBobId, "bob")};
    h.start();
    const auto others = h.call("GET", path_of(kBobId));
    const auto unknown = h.call("GET", path_of(kUnknownId));
    REQUIRE(others->status == 404);
    REQUIRE(unknown->status == 404);
    CHECK(others->status == unknown->status);
    CHECK(without_correlation(*others) == without_correlation(*unknown));
    CHECK(others->get_header_value("Cache-Control") == unknown->get_header_value("Cache-Control"));
    CHECK(others->get_header_value("Content-Type") == unknown->get_header_value("Content-Type"));
    CHECK(others->get_header_value("Retry-After") == unknown->get_header_value("Retry-After"));
    CHECK_FALSE(has(others->body, "bob"));
    CHECK_FALSE(has(others->body, kBobId));
    // The same id read by a caller who may see it is an answer.
    h.scope_answer = RequestReadScope::all();
    CHECK(h.call("GET", path_of(kBobId))->status == 200);
}

TEST_CASE("read scope: 422 unreadable_row answers only for a request the caller may see",
          "[outbound_request_routes][scope][get][resolution]") {
    Harness h;
    h.scope_answer = RequestReadScope::own("alice");
    h.head_answer = RequestHead{};
    h.rows = {stored_row(kAliceId, "alice", true), stored_row(kBobId, "bob", true)};
    h.start();
    const auto mine = h.call("GET", path_of(kAliceId));
    CHECK(mine->status == 422);
    CHECK(h.head_calls == 1);
    // Another submitter's unreadable row is the unknown-id answer, and its columns are not read.
    const auto theirs = h.call("GET", path_of(kBobId));
    const auto unknown = h.call("GET", path_of(kUnknownId));
    CHECK(theirs->status == 404);
    CHECK(without_correlation(*theirs) == without_correlation(*unknown));
    CHECK(h.head_calls == 1);
    // A scope that sees every row answers 422 for it.
    h.scope_answer = RequestReadScope::all();
    CHECK(h.call("GET", path_of(kBobId))->status == 422);
    CHECK(h.head_calls == 2);
}

TEST_CASE("read scope: the column read of an unreadable row carries the same scope as the read",
          "[outbound_request_routes][scope][get][resolution]") {
    Harness h;
    h.scope_answer = RequestReadScope::own("alice");
    h.head_answer = RequestHead{};
    h.rows = {stored_row(kAliceId, "alice", true)};
    h.start();
    REQUIRE(h.call("GET", path_of(kAliceId))->status == 422);
    REQUIRE(h.seen_submitters.size() == 2); // the get, then the head
    for (const auto& seen : h.seen_submitters) {
        REQUIRE(seen.has_value());
        CHECK(*seen == "alice");
    }
}

TEST_CASE("read scope: the attempts of a visible request are read only after the scoped read",
          "[outbound_request_routes][scope][get][resolution]") {
    Harness h;
    h.scope_answer = RequestReadScope::own("alice");
    auto mine = stored_row(kAliceId, "alice");
    mine.record.state = RequestState::NeedsResolution;
    auto theirs = stored_row(kBobId, "bob");
    theirs.record.state = RequestState::NeedsResolution;
    h.rows = {mine, theirs};
    h.start();
    CHECK(h.call("GET", path_of(kBobId))->status == 404);
    CHECK(h.attempts_calls == 0);
    CHECK(h.call("GET", path_of(kAliceId))->status == 200);
    CHECK(h.attempts_calls == 1);
}

TEST_CASE("read scope: the attempts are read with the scope the get resolved for itself",
          "[outbound_request_routes][scope][get][resolution]") {
    for (const bool all : {false, true}) {
        INFO((all ? "all" : "own"));
        Harness h;
        h.scope_answer = all ? RequestReadScope::all() : RequestReadScope::own("alice");
        auto mine = stored_row(kAliceId, "alice");
        mine.record.state = RequestState::NeedsResolution;
        h.rows = {mine};
        h.start();
        REQUIRE(h.call("GET", path_of(kAliceId))->status == 200);
        REQUIRE(h.attempts_calls == 1);
        REQUIRE(h.attempt_scopes.size() == 1);
        CHECK(h.attempt_scopes[0] == (all ? std::nullopt : std::optional<std::string>{"alice"}));
        // One resolver call serves the get and its attempts.
        REQUIRE(h.scope_usernames.size() == 1);
    }
}

TEST_CASE("read scope: list filters and the cursor reach the store together with the scope",
          "[outbound_request_routes][scope][list]") {
    Harness h;
    h.scope_answer = RequestReadScope::own("alice");
    h.start();
    const auto res =
        h.call("GET", std::string{kBase} + "?state=dead&connection_id=7&limit=5&cursor=" +
                          encode_list_cursor(ListCursor{1700000001000, kBobId}));
    REQUIRE(res->status == 200);
    REQUIRE(h.seen_submitters.size() == 1);
    REQUIRE(h.seen_submitters[0].has_value());
    CHECK(*h.seen_submitters[0] == "alice");
    REQUIRE(h.last_filter.has_value());
    CHECK(h.last_filter->state == RequestState::Dead);
    CHECK(h.last_filter->connection_id == 7);
    CHECK(h.last_limit == 5);
    REQUIRE(h.last_after.has_value());
    CHECK(h.last_after->id == kBobId);
}

// --- the batch submit: POST /api/v1/outbound/requests/batch
// ---------------------------------------

namespace {

/// One legal item. `variables` entries are named `v01`, `v02`, ... and hold short strings.
[[nodiscard]] json batch_item(int n, int variables = 1, bool ordering_key = false) {
    json vars = json::object();
    for (int i = 1; i <= variables; ++i) {
        char name[16];
        std::snprintf(name, sizeof name, "v%02d", i);
        vars[name] = "value-" + std::to_string(n);
    }
    json item{{"connection_id", 7},
              {"pack", "example_api"},
              {"definition_id", "create_record"},
              {"variables", std::move(vars)},
              {"caller_key", "batch-key-" + std::to_string(n)}};
    if (ordering_key)
        item["ordering_key"] = "order-" + std::to_string(n);
    return item;
}

[[nodiscard]] json batch_body(int items, int variables = 1, bool ordering_key = false) {
    json list = json::array();
    for (int n = 1; n <= items; ++n)
        list.push_back(batch_item(n, variables, ordering_key));
    return {{"items", std::move(list)}};
}

} // namespace

TEST_CASE(
    "batch: the body cap is its own row of 1 MiB and 5,000 values; the single row keeps 1,000",
    "[outbound_request_routes][batch][caps]") {
    CHECK(kBatchBodyMaxBytes == 1024u * 1024);
    const auto cap = resolve_body_cap("POST", kBatchPath);
    CHECK(cap.max_body_bytes == kBatchBodyMaxBytes);
    CHECK(cap.max_json_values == kBatchBodyMaxJsonValues);
    CHECK(kBatchBodyMaxJsonValues == 5'000);
    CHECK(cap.requires_measurable);
    CHECK(cap.path_class == "outbound_requests_batch");
    // The single submit, and every route under /requests/{id}/, keep the one row.
    for (const char* path :
         {"/api/v1/outbound/requests", "/api/v1/outbound/requests/0b9b1f0e-6f0a/cancel",
          "/api/v1/outbound/requests/batchevil"}) {
        const auto single = resolve_body_cap("POST", path);
        INFO(path);
        CHECK(single.max_json_values == kSubmitBodyMaxJsonValues);
        CHECK(single.path_class == "outbound_requests");
    }
    CHECK(kSubmitBodyMaxJsonValues == 1'000);
}

TEST_CASE(
    "batch: the largest legal body of 100 items of 32 variables fits the value budget, and the "
    "single row's budget would refuse it",
    "[outbound_request_routes][batch][caps]") {
    // The server counts `[`, `{` and `,` outside string literals (json_value_budget.hpp). Per item:
    // the item object (1), the variables object (1), five commas between six fields and 31 between
    // 32 variables; over the call: the outer object (1), the items array (1), 99 commas between
    // items and the one before ttl_seconds.
    const std::string body = [] {
        auto b = batch_body(static_cast<int>(kRestBatchMaxItems), 32, /*ordering_key=*/true);
        b["ttl_seconds"] = 600;
        return b.dump();
    }();
    constexpr std::size_t kExpectedValues = 100 * (1 + 1 + 5 + 31) + 1 + 1 + 99 + 1;
    CHECK(kExpectedValues == 3'902);
    CHECK_FALSE(json_exceeds_value_count(body, kExpectedValues));
    CHECK(json_exceeds_value_count(body, kExpectedValues - 1));
    CHECK_FALSE(json_exceeds_value_count(body, kBatchBodyMaxJsonValues));
    CHECK(json_exceeds_value_count(body, kSubmitBodyMaxJsonValues));
    CHECK(body.size() <= kBatchBodyMaxBytes);
    // And the route accepts it.
    Harness h;
    h.start();
    const auto res = h.post_batch(body);
    CHECK(res->status == 200);
    REQUIRE(h.batches.size() == 1);
    CHECK(h.batches[0].items.size() == kRestBatchMaxItems);
}

TEST_CASE("batch: the route has a kRequired step-up row under its own label",
          "[outbound_request_routes][batch][stepup]") {
    const auto* row = step_up_policy_for("POST", R"(/api/v1/outbound/requests/batch)");
    REQUIRE(row != nullptr);
    CHECK(row->cls == StepUpClass::kRequired);
    CHECK(step_up_policy_for_label("POST /api/v1/outbound/requests/batch") == row);
    // The single submit keeps its own row and label.
    CHECK(step_up_policy_for_label("POST /api/v1/outbound/requests") !=
          step_up_policy_for_label("POST /api/v1/outbound/requests/batch"));
}

TEST_CASE("batch: an unwired gate answers 503 and nothing runs",
          "[outbound_request_routes][batch][auth]") {
    Harness h;
    h.wire_auth = false;
    h.start();
    CHECK(h.post_batch(batch_body(1).dump())->status == 503);
    CHECK(h.batches.empty());
}

TEST_CASE("batch: no session answers 401 and nothing runs",
          "[outbound_request_routes][batch][auth]") {
    Harness h;
    h.authenticated = false;
    h.start();
    CHECK(h.post_batch(batch_body(1).dump())->status == 401);
    CHECK(h.batches.empty());
    CHECK(h.perm_calls.empty());
}

TEST_CASE(
    "batch: it asks OutboundRequest:Execute and a caller without it is refused before step-up",
    "[outbound_request_routes][batch][auth]") {
    Harness h;
    h.start();
    CHECK(h.post_batch(batch_body(1).dump())->status == 200);
    REQUIRE(h.perm_calls.size() == 1);
    CHECK(h.perm_calls[0] == "OutboundRequest:Execute");

    Harness denied;
    denied.denied_op = "Execute";
    denied.start();
    CHECK(denied.post_batch(batch_body(1).dump())->status == 403);
    CHECK(denied.batches.empty());
    CHECK(denied.step_up_labels.empty());
    CHECK(has(denied.counters(),
              "yuzu_server_outbound_submit_refused_total{reason=\"forbidden\"} 1"));
}

TEST_CASE("batch: the gates run in the single submit's order, then the runner",
          "[outbound_request_routes][batch][auth]") {
    Harness h;
    h.start();
    REQUIRE(h.post_batch(batch_body(2).dump())->status == 200);
    CHECK(h.events == std::vector<std::string>{"auth", "perm", "step_up", "batch"});
    Harness single;
    single.start();
    REQUIRE(single.post(valid_body().dump())->status == 202);
    CHECK(single.events == std::vector<std::string>{"auth", "perm", "step_up"});
}

TEST_CASE("batch: an engine principal is refused 403 with one denied row under the batch verb",
          "[outbound_request_routes][batch][auth]") {
    Harness h;
    h.principal_kind = "engine";
    h.auth_source = "engine_token";
    h.start();
    CHECK(h.post_batch(batch_body(1).dump())->status == 403);
    CHECK(h.batches.empty());
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].action == kBatchVerb);
    CHECK(h.audit[0].result == "denied");
}

TEST_CASE("batch: a federated principal is refused 403, once audited under the batch verb",
          "[outbound_request_routes][batch][auth]") {
    Harness h;
    h.username = "oidc:https://idp.example#sub-1";
    h.start();
    const auto res = h.post_batch(batch_body(1).dump());
    CHECK(res->status == 403);
    CHECK(h.batches.empty());
    CHECK(h.step_up_labels.empty());
    CHECK(body_of(*res)["error"]["reason"] == "federated_principal");
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].action == kBatchVerb);
    CHECK(h.audit[0].result == "denied");
    CHECK(h.audit[0].target_type == "OutboundRequest");
    CHECK(has(h.audit[0].detail, "reason=federated_principal"));
    CHECK_FALSE(has(h.audit[0].detail, "idp.example"));
    CHECK(has(h.counters(), "yuzu_server_outbound_submit_refused_total{reason=\"forbidden\"} 1"));
}

TEST_CASE("batch: a cross-site cookie write is refused 403 before step-up",
          "[outbound_request_routes][batch][auth]") {
    Harness h;
    h.auth_source = "local"; // a cookie session with no Origin or Referer
    h.start();
    CHECK(h.post_batch(batch_body(1).dump())->status == 403);
    CHECK(h.batches.empty());
    CHECK(h.step_up_labels.empty());
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].action == "csrf.denied");
    CHECK(h.audit[0].target_id == kBatchVerb);
}

TEST_CASE("batch: step-up runs with the batch label and a stale proof stops the batch",
          "[outbound_request_routes][batch][stepup]") {
    Harness h;
    h.start();
    CHECK(h.post_batch(batch_body(1).dump())->status == 200);
    REQUIRE(h.step_up_labels.size() == 1);
    CHECK(h.step_up_labels[0] == "POST /api/v1/outbound/requests/batch");

    Harness stale;
    stale.step_up_ok = false;
    stale.start();
    CHECK(stale.post_batch(batch_body(1).dump())->status == 401);
    CHECK(stale.batches.empty());
}

TEST_CASE("batch: a service that is not open, or a runner that is not wired, answers 503 with the "
          "5 second hint and counts one unavailable submit",
          "[outbound_request_routes][batch][auth]") {
    for (const bool wired : {false, true}) {
        Harness h;
        h.wire_batch = wired;
        h.ready = !wired;
        h.start();
        const auto res = h.post_batch(batch_body(1).dump());
        INFO("batch_fn wired: " << wired);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Retry-After") == "5");
        CHECK(body_of(*res)["error"]["retry_after_ms"] == 5000);
        CHECK(h.batches.empty());
        CHECK(has(h.counters(),
                  "yuzu_server_outbound_submit_refused_total{reason=\"unavailable\"} 1"));
    }
}

TEST_CASE("batch: a runner that is not wired does not stop the single submit",
          "[outbound_request_routes][batch]") {
    Harness h;
    h.wire_batch = false;
    h.start();
    CHECK(h.post(valid_body().dump())->status == 202);
}

TEST_CASE("batch and single submit: every shared gate answers the same, apart from the audit verb",
          "[outbound_request_routes][batch][auth]") {
    struct Scenario {
        const char* name;
        std::function<void(Harness&)> set;
    };
    const Scenario scenarios[] = {
        {"unwired",
         [](Harness& h) {
             h.wire_auth = false;
         }},
        {"no session",
         [](Harness& h) {
             h.authenticated = false;
         }},
        {"no Execute",
         [](Harness& h) {
             h.denied_op = "Execute";
         }},
        {"engine",
         [](Harness& h) {
             h.principal_kind = "engine";
             h.auth_source = "engine_token";
         }},
        {"federated",
         [](Harness& h) {
             h.username = "saml:alice@example.com";
         }},
        {"cross-site",
         [](Harness& h) {
             h.auth_source = "local";
         }},
        {"stale step-up",
         [](Harness& h) {
             h.step_up_ok = false;
         }},
        {"not ready",
         [](Harness& h) {
             h.ready = false;
         }},
    };
    for (const auto& scenario : scenarios) {
        Harness single;
        scenario.set(single);
        single.start();
        const auto a = single.post(valid_body().dump());
        Harness batch;
        scenario.set(batch);
        batch.start();
        const auto b = batch.post_batch(batch_body(1).dump());
        INFO(scenario.name);
        CHECK(a->status == b->status);
        CHECK(((a->body.empty() && b->body.empty()) ||
               without_correlation(*a) == without_correlation(*b)));
        CHECK(a->get_header_value("Retry-After") == b->get_header_value("Retry-After"));
        REQUIRE(single.audit.size() == batch.audit.size());
        // A row's detail may end in the correlation id of its own request, which differs.
        const auto without_cid = [](const std::string& detail) {
            return detail.substr(0, detail.find(" correlation_id="));
        };
        for (std::size_t i = 0; i < single.audit.size(); ++i) {
            CHECK(single.audit[i].result == batch.audit[i].result);
            CHECK(single.audit[i].target_type == batch.audit[i].target_type);
            CHECK(without_cid(single.audit[i].detail) == without_cid(batch.audit[i].detail));
        }
        CHECK(single.counters() == batch.counters());
    }
}

TEST_CASE("batch: a body over 1 MiB is 413 and is not parsed",
          "[outbound_request_routes][batch][parser]") {
    Harness h;
    h.start();
    const auto res = h.post_batch(std::string(kBatchBodyMaxBytes + 1, 'a'));
    CHECK(res->status == 413);
    CHECK(h.batches.empty());
    CHECK(has(h.counters(), "yuzu_server_outbound_submit_refused_total{reason=\"bad_request\"} 1"));
    // A body of exactly the cap is read, and fails as a shape fault, not as too large.
    Harness exact;
    exact.start();
    CHECK(exact.post_batch(std::string(kBatchBodyMaxBytes, 'a'))->status == 400);
}

TEST_CASE("batch: a body that is not one object with unique keys is 400 bad_body, audited once",
          "[outbound_request_routes][batch][parser]") {
    const std::string bodies[] = {
        "", "not json", "[]", R"({"items":[]} trailing)", R"({"items":[],"items":[]})",
    };
    for (const auto& body : bodies) {
        Harness h;
        h.start();
        const auto res = h.post_batch(body);
        INFO(body);
        CHECK(res->status == 400);
        CHECK(body_of(*res)["error"]["reason"] == "bad_body");
        CHECK(h.batches.empty());
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].action == kBatchVerb);
        CHECK(h.audit[0].result == "denied");
        CHECK(has(h.audit[0].detail, "reason=bad_body"));
        CHECK(has(h.counters(),
                  "yuzu_server_outbound_submit_refused_total{reason=\"bad_request\"} 1"));
    }
}

TEST_CASE("batch: every fault of the whole call answers 400 with its reason and fixed text, queues "
          "nothing, and names no value",
          "[outbound_request_routes][batch][parser]") {
    struct Case {
        const char* name;
        std::function<json()> make;
    };
    const Case cases[] = {
        {"no items",
         [] {
             return json{{"items", json::array()}};
         }},
        {"items missing",
         [] {
             return json::object();
         }},
        {"101 items",
         [] {
             return batch_body(101);
         }},
        {"unknown field",
         [] {
             auto b = batch_body(1);
             b["extra"] = "SECRETVALUE";
             return b;
         }},
        {"approval_id is unknown over REST",
         [] {
             auto b = batch_body(1);
             b["approval_id"] = "SECRETVALUE";
             return b;
         }},
        {"ttl over seven days",
         [] {
             auto b = batch_body(1);
             b["ttl_seconds"] = 7 * 24 * 60 * 60 + 1;
             return b;
         }},
        {"ttl zero",
         [] {
             auto b = batch_body(1);
             b["ttl_seconds"] = 0;
             return b;
         }},
        {"ttl in an item",
         [] {
             auto b = batch_body(2);
             b["items"][1]["ttl_seconds"] = 60;
             return b;
         }},
        {"approval_id in an item",
         [] {
             auto b = batch_body(2);
             b["items"][1]["approval_id"] = "SECRETVALUE";
             return b;
         }},
        {"caller_key missing",
         [] {
             auto b = batch_body(2);
             b["items"][0].erase("caller_key");
             return b;
         }},
        {"variable value not a string",
         [] {
             auto b = batch_body(2);
             b["items"][1]["variables"]["v01"] = 5;
             return b;
         }},
        {"same connection, definition and key twice",
         [] {
             auto b = batch_body(3);
             b["items"][2]["caller_key"] = b["items"][0]["caller_key"];
             return b;
         }},
    };
    for (const auto& c : cases) {
        Harness h;
        h.start();
        const auto body = c.make();
        const auto res = h.post_batch(body.dump());
        INFO(c.name);
        CHECK(res->status == 400);
        CHECK(h.batches.empty());
        CHECK_FALSE(has(res->body, "SECRETVALUE"));
        CHECK_FALSE(has(res->body, "batch-key-"));
        CHECK_FALSE(has(res->body, "value-"));
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].action == kBatchVerb);
        CHECK(h.audit[0].result == "denied");
        CHECK_FALSE(has(h.audit[0].detail, "SECRETVALUE"));
        CHECK_FALSE(has(h.audit[0].detail, "batch-key-"));
        CHECK_FALSE(has(h.audit[0].detail, "value-"));
        const auto j = body_of(*res);
        REQUIRE(j["error"].contains("reason"));
        // The answer says what parse_batch says.
        const auto parsed = parse_batch(body, kRestBatchLimits);
        REQUIRE_FALSE(parsed);
        CHECK(j["error"]["reason"] == std::string{parsed.error().reason});
        CHECK(j["error"]["message"] == batch_fault_text(parsed.error()));
    }
}

TEST_CASE("batch: 100 items are accepted, 101 are refused, with their own reason",
          "[outbound_request_routes][batch][parser]") {
    Harness h;
    h.start();
    CHECK(h.post_batch(batch_body(static_cast<int>(kRestBatchMaxItems)).dump())->status == 200);
    const auto res = h.post_batch(batch_body(static_cast<int>(kRestBatchMaxItems) + 1).dump());
    CHECK(res->status == 400);
    CHECK(body_of(*res)["error"]["reason"] == std::string{kBatchTooManyItemsReason});
    CHECK(body_of(*res)["error"]["message"] ==
          "the call holds more items than it may (100 over REST, 25 over MCP)");
    CHECK(h.batches.size() == 1);
    // An argument the call does not take says what it does take, and names no value.
    auto extra = batch_body(1);
    extra["approval_id"] = "SECRETVALUE";
    const auto unknown = h.post_batch(extra.dump());
    CHECK(unknown->status == 400);
    CHECK(body_of(*unknown)["error"]["message"] ==
          "the call takes only items, ttl_seconds and, over MCP, approval_id");
    CHECK_FALSE(has(unknown->body, "SECRETVALUE"));
    // A lifetime over the longest says both transports' limits.
    auto long_ttl = batch_body(1);
    long_ttl["ttl_seconds"] = 7 * 24 * 60 * 60 + 1;
    const auto ttl = h.post_batch(long_ttl.dump());
    CHECK(ttl->status == 400);
    CHECK(body_of(*ttl)["error"]["message"] ==
          "ttl_seconds is above the longest lifetime of this call "
          "(7 days over REST, 24 hours over MCP)");
}

TEST_CASE("batch: the same key on another connection or definition is not a repeat",
          "[outbound_request_routes][batch][parser]") {
    Harness h;
    h.start();
    auto b = batch_body(3);
    for (auto& item : b["items"])
        item["caller_key"] = "same";
    b["items"][1]["connection_id"] = 8;
    b["items"][2]["definition_id"] = "other_definition";
    CHECK(h.post_batch(b.dump())->status == 200);
    CHECK(h.batches.size() == 1);
}

TEST_CASE(
    "batch: the runner is given the items in order, the default lifetime or the asked one, and "
    "the caller",
    "[outbound_request_routes][batch][submit]") {
    Harness h;
    h.api_token_id = "tok-abc";
    h.start();
    auto b = batch_body(3, 2, /*ordering_key=*/true);
    const auto res = h.post_batch(b.dump());
    REQUIRE(res->status == 200);
    REQUIRE(h.batches.size() == 1);
    const auto& batch = h.batches[0];
    REQUIRE(batch.items.size() == 3);
    for (std::size_t i = 0; i < 3; ++i) {
        CHECK(batch.items[i].caller_key == "batch-key-" + std::to_string(i + 1));
        REQUIRE(batch.items[i].ordering_key.has_value());
        CHECK(*batch.items[i].ordering_key == "order-" + std::to_string(i + 1));
        CHECK(batch.items[i].connection_id == 7);
        CHECK(batch.items[i].variables.size() == 2);
    }
    CHECK_FALSE(batch.ttl.has_value());
    CHECK_FALSE(batch.approval_id.has_value());
    REQUIRE(h.batch_ttls.size() == 1);
    CHECK(h.batch_ttls[0] == kDefaultTtl);

    REQUIRE(h.batch_callers.size() == 1);
    const auto& caller = h.batch_callers[0];
    CHECK(caller.principal == "alice");
    CHECK(caller.surface == SubmitSurface::Rest);
    CHECK(caller.token_id == "tok-abc");
    CHECK(caller.correlation_id == res->get_header_value("X-Correlation-Id"));
    CHECK_FALSE(caller.correlation_id.empty());
    CHECK(caller.attribution.principal_class == "agent");
    CHECK(caller.attribution.source_ip == "203.0.113.9");
    CHECK(caller.attribution.user_agent == "test-agent");
    CHECK(caller.attribution.session_id == "sess-digest");
    CHECK(caller.attribution.principal_role == "admin");
}

TEST_CASE(
    "batch: an asked lifetime reaches the runner; no token id is passed when there is none or "
    "it is past the column",
    "[outbound_request_routes][batch][submit]") {
    Harness h;
    h.start();
    auto b = batch_body(1);
    b["ttl_seconds"] = 600;
    REQUIRE(h.post_batch(b.dump())->status == 200);
    REQUIRE(h.batch_ttls.size() == 1);
    CHECK(h.batch_ttls[0] == std::chrono::seconds{600});
    CHECK(h.batches[0].ttl == std::chrono::seconds{600});
    CHECK(h.batch_callers[0].token_id.empty());

    Harness longer;
    longer.api_token_id = std::string(kMaxTokenIdBytes + 1, 't');
    longer.start();
    REQUIRE(longer.post_batch(batch_body(1).dump())->status == 200);
    CHECK(longer.batch_callers[0].token_id.empty());

    Harness seven_days;
    seven_days.start();
    auto max = batch_body(1);
    max["ttl_seconds"] = 7 * 24 * 60 * 60;
    REQUIRE(seven_days.post_batch(max.dump())->status == 200);
    CHECK(seven_days.batch_ttls[0] == kMaxTtl);
}

TEST_CASE("batch: the answer is 200 with the batch view, however the items ended, and no Location",
          "[outbound_request_routes][batch][submit]") {
    BatchOutcome outcome;
    {
        BatchEntry queued;
        queued.result = BatchResult::Queued;
        queued.request_id = "req-1";
        outcome.entries.push_back(queued);
        BatchEntry existing;
        existing.result = BatchResult::Existing;
        existing.request_id = "req-2";
        existing.state = RequestState::Delivered;
        outcome.entries.push_back(existing);
        BatchEntry refused;
        refused.result = BatchResult::Refused;
        refused.reason = "key_conflict";
        refused.message = "the caller key was used for another request";
        outcome.entries.push_back(refused);
        BatchEntry rest;
        rest.result = BatchResult::NotAttempted;
        rest.reason = kBatchTimeLimitReason;
        outcome.entries.push_back(rest);
    }
    Harness h;
    h.batch_answer = outcome;
    h.start();
    const auto res = h.post_batch(batch_body(4).dump());
    REQUIRE(res->status == 200);
    const auto j = body_of(*res);
    CHECK(j["data"] == batch_view(outcome));
    CHECK(j["meta"]["api_version"] == "v1");
    CHECK(res->get_header_value("Location").empty());
    CHECK(res->get_header_value("Cache-Control") == "no-store, private");
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    CHECK(j["data"]["queued"] == 1);
    CHECK(j["data"]["existing"] == 1);
    CHECK(j["data"]["refused"] == 1);
    CHECK(j["data"]["not_attempted"] == 1);
    CHECK(j["data"]["unknown"] == 0);
    CHECK(j["data"]["items"].size() == 4);
}

TEST_CASE("batch: a batch whose items were all refused for their own faults still answers 200",
          "[outbound_request_routes][batch][submit]") {
    BatchOutcome outcome;
    for (int i = 0; i < 2; ++i) {
        BatchEntry refused;
        refused.result = BatchResult::Refused;
        refused.reason = "bad_variables";
        refused.message = "the variables were refused";
        outcome.entries.push_back(refused);
    }
    Harness h;
    h.batch_answer = outcome;
    h.start();
    const auto res = h.post_batch(batch_body(2).dump());
    CHECK(res->status == 200);
    CHECK(body_of(*res)["data"]["refused"] == 2);
}

TEST_CASE("batch: a closing audit row that was not stored keeps the 200 and says so",
          "[outbound_request_routes][batch][submit]") {
    BatchOutcome outcome = all_queued(2);
    outcome.audit_persisted = false;
    Harness h;
    h.batch_answer = outcome;
    h.start();
    const auto res = h.post_batch(batch_body(2).dump());
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(body_of(*res)["data"]["audit_persisted"] == false);
    CHECK(body_of(*res)["data"] == batch_view(outcome));
}

TEST_CASE("batch: an error that stopped the first item answers exactly as the single submit does",
          "[outbound_request_routes][batch][submit]") {
    for (std::size_t i = 0; i < static_cast<std::size_t>(RequestError::kCount); ++i) {
        const auto error = static_cast<RequestError>(i);
        BatchOutcome outcome = all_queued(1);
        outcome.call_error = error;
        Harness h;
        h.batch_answer = outcome;
        h.start();
        const auto res = h.post_batch(batch_body(1).dump());

        Harness single;
        single.submit_answer = std::unexpected(error);
        single.start();
        const auto expected = single.post(valid_body().dump());

        INFO(request_error_name(error));
        CHECK(res->status == expected->status);
        CHECK(without_correlation(*res) == without_correlation(*expected));
        CHECK(res->get_header_value("Retry-After") == expected->get_header_value("Retry-After"));
        CHECK_FALSE(res->has_header("Location"));
        // The entries are not shown.
        CHECK_FALSE(has(res->body, "\"items\""));
    }
}

TEST_CASE("batch: an error that stopped the first item says when an audit row of the call was "
          "lost",
          "[outbound_request_routes][batch][submit][audit_flag]") {
    struct Row {
        RequestError error;
        int status;
        const char* retry_after; // "": none
    };
    const Row rows[] = {
        {RequestError::QueueFull, 429, "30"},
        {RequestError::Busy, 503, "5"},
        {RequestError::AuditUnavailable, 503, "5"},
        {RequestError::OutcomeUnknown, 503, ""},
    };
    for (const auto& row : rows) {
        INFO(request_error_name(row.error));
        // A row of the call was not stored: the status and the wait are the single submit's, and
        // the header says the trail has a gap.
        BatchOutcome lost = all_queued(2);
        lost.call_error = row.error;
        lost.audit_persisted = false;
        Harness h;
        h.batch_answer = lost;
        h.start();
        const auto res = h.post_batch(batch_body(2).dump());
        CHECK(res->status == row.status);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        CHECK(res->get_header_value("Retry-After") == row.retry_after);
        CHECK_FALSE(has(res->body, "\"items\""));

        // Every row stored: the same answer, with no such header.
        BatchOutcome whole = all_queued(2);
        whole.call_error = row.error;
        Harness g;
        g.batch_answer = whole;
        g.start();
        const auto ok = g.post_batch(batch_body(2).dump());
        CHECK(ok->status == row.status);
        CHECK_FALSE(ok->has_header("Sec-Audit-Failed"));
        CHECK(ok->get_header_value("Retry-After") == row.retry_after);
    }
}

TEST_CASE("batch: a repeat of the same body gives the runner the same items",
          "[outbound_request_routes][batch][submit]") {
    Harness h;
    h.start();
    const auto body = batch_body(5, 3, true).dump();
    REQUIRE(h.post_batch(body)->status == 200);
    REQUIRE(h.post_batch(body)->status == 200);
    REQUIRE(h.batches.size() == 2);
    for (std::size_t i = 0; i < 5; ++i) {
        CHECK(h.batches[0].items[i].caller_key == h.batches[1].items[i].caller_key);
        CHECK(h.batches[0].items[i].variables == h.batches[1].items[i].variables);
    }
}
