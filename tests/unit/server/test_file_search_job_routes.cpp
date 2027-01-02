// The file search job REST routes: the pure request parse and bounds, the refusal table and the
// status body (file_search_job_api.hpp). No database, no socket and no real process.

#include "file_search_job_api.hpp"
#include "file_search_job_routes.hpp"
#include "request_credential_pin.hpp"
#include "instruction_execute.hpp"
#include "service_scope_policy.hpp"
#include "test_route_sink.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <nlohmann/json.hpp>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <cstddef>
#include <expected>
#include <filesystem>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace api = yuzu::server::file_search_job_api;
namespace routes = yuzu::server::file_search_job_routes;
namespace authz = yuzu::server::authz;
namespace keyset = yuzu::server::keyset;
namespace model_detail = yuzu::server::model_detail;
namespace fsj = yuzu::server::file_search_job;
namespace ie = yuzu::server::instruction_execute;
namespace auth = yuzu::server::auth;
namespace software_sync = yuzu::server::software_sync;
using yuzu::server::Approval;
using yuzu::server::AuditEvent;
using yuzu::server::ConsumeError;
using yuzu::server::ConsumeFailure;
using yuzu::server::ConsumePrecondition;
using yuzu::server::DispatchArm;
using yuzu::server::FileSearchJobRunner;
using yuzu::server::FileSearchJobStore;
using yuzu::server::ResultsRequest;
using yuzu::server::results_fit;
using yuzu::server::StoreReadError;
using yuzu::server::SubmitError;
using yuzu::server::SubmitFailure;
using yuzu::server::test::TestRouteSink;
using nlohmann::json;

namespace {

json valid_body() {
    return json{{"root", "/srv"}, {"pattern", "*.log"}, {"agent_ids", json::array({"a1", "a2"})}};
}

std::string refusal_of(const json& body) {
    const auto parsed = api::parse_create_request(body);
    return parsed ? std::string("(parsed)") : parsed.error();
}

bool is_valid_utf8_json(const std::string& text) {
    try {
        static_cast<void>(json(text).dump());
        return true;
    } catch (const json::exception&) {
        return false;
    }
}

} // namespace

// ── the request parse ───────────────────────────────────────────────────────

TEST_CASE("file search job routes: a valid body parses to its spec, ids, confirm and approval id",
          "[file_search_job][routes]") {
    auto body = valid_body();
    body["kinds"] = "both";
    body["confirm"] = true;
    body["approval_id"] = "ticket-1";
    const auto parsed = api::parse_create_request(body);
    REQUIRE(parsed.has_value());
    CHECK(parsed->spec.root == "/srv");
    CHECK(parsed->spec.pattern == "*.log");
    CHECK(parsed->spec.kinds == "both");
    CHECK(parsed->agent_ids == std::vector<std::string>{"a1", "a2"});
    CHECK(parsed->confirm);
    CHECK(parsed->approval_id == "ticket-1");

    const auto minimal = api::parse_create_request(valid_body());
    REQUIRE(minimal.has_value());
    CHECK(minimal->spec.kinds.empty());
    CHECK_FALSE(minimal->confirm);
    CHECK(minimal->approval_id.empty());

    // An empty id list is the runner's refusal (`empty_targets`, with its audit row), not the parse's.
    auto none = valid_body();
    none["agent_ids"] = json::array();
    CHECK(api::parse_create_request(none).has_value());
}

TEST_CASE("file search job routes: a body that is not an object with the three required keys is refused",
          "[file_search_job][routes]") {
    CHECK(refusal_of(json::array()) == "request body must be a JSON object");
    CHECK(refusal_of(json("text")) == "request body must be a JSON object");
    CHECK(refusal_of(json(nullptr)) == "request body must be a JSON object");

    for (const char* missing : {"root", "pattern", "agent_ids"}) { // agent_ids: the one target key
        auto body = valid_body();
        body.erase(missing);
        INFO(missing);
        CHECK(refusal_of(body) != "(parsed)");
    }
    auto wrong = valid_body();
    wrong["root"] = 5;
    CHECK(refusal_of(wrong) == "root is required and must be a string");
    wrong = valid_body();
    wrong["pattern"] = json::array();
    CHECK(refusal_of(wrong) == "pattern is required and must be a string");
    wrong = valid_body();
    wrong["kinds"] = 5;
    CHECK(refusal_of(wrong) == "kinds must be a string");
    wrong = valid_body();
    wrong["agent_ids"] = "a1";
    CHECK(refusal_of(wrong) == "agent_ids must be an array of strings");
    wrong = valid_body();
    wrong["agent_ids"] = json::array({"a1", 2});
    CHECK(refusal_of(wrong) == "agent_ids must contain only strings");
}

TEST_CASE("file search job routes: a body names its targets exactly one way",
          "[file_search_job][routes]") {
    const auto with = [](const json& targets) {
        json body{{"root", "/srv"}, {"pattern", "*.log"}};
        body.update(targets);
        return body;
    };
    struct Row {
        json targets;
        DispatchArm arm;
        std::string expr;
    };
    const std::vector<Row> rows{
        {{{"scope", "__all__"}}, DispatchArm::Broadcast, "__all__"},
        {{{"scope", "group:g1"}}, DispatchArm::Group, "group:g1"},
        {{{"scope", "a1"}}, DispatchArm::Ids, "a1"},
        {{{"scope_expression", R"(ostype == "linux")"}}, DispatchArm::Scope,
         R"(ostype == "linux")"},
    };
    for (const auto& r : rows) {
        INFO(r.targets.dump());
        const auto parsed = api::parse_create_request(with(r.targets));
        REQUIRE(parsed.has_value());
        REQUIRE(parsed->selector.has_value());
        CHECK(parsed->selector->arm == r.arm);
        CHECK(parsed->selector->expr == r.expr);
        CHECK(parsed->agent_ids.empty());
    }
    const auto ids = api::parse_create_request(valid_body());
    REQUIRE(ids.has_value());
    CHECK_FALSE(ids->selector.has_value());

    // None, or two, is refused before any field is read as a target.
    for (const json& targets : {json::object(), json{{"scope", "a1"}, {"agent_ids", json::array()}},
                                json{{"scope", "a1"}, {"scope_expression", "x"}},
                                json{{"agent_ids", json::array()}, {"scope_expression", "x"}}}) {
        INFO(targets.dump());
        CHECK(refusal_of(with(targets)) ==
              "supply exactly one of agent_ids, scope or scope_expression");
    }
    // A selector is held to the Software page's rules, with its messages.
    for (const json& targets : {json{{"scope", ""}}, json{{"scope", "group:"}}, json{{"scope", 5}},
                                json{{"scope_expression", std::string(1025, 'a')}}}) {
        INFO(targets.dump().substr(0, 80));
        const auto whole = software_sync::parse_selector(targets);
        REQUIRE_FALSE(whole.has_value());
        CHECK(refusal_of(with(targets)) == whole.error());
    }
}

TEST_CASE("file search job routes: an unknown key is refused by name and no other value is echoed",
          "[file_search_job][routes]") {
    for (const char* key : {"group", "agents", "kind"}) {
        auto body = valid_body();
        body[key] = "x";
        INFO(key);
        CHECK(refusal_of(body) == std::string("unknown request field ") + key);
    }

    // No other value of the request reaches a message: a field that is refused is refused with its
    // fixed text, never with the value it held.
    const auto secret_body = [] {
        return json{{"root", "SECRET-VALUE"},
                    {"pattern", "SECRET-VALUE"},
                    {"kinds", "SECRET-VALUE"},
                    {"agent_ids", json::array({"SECRET-VALUE"})},
                    {"confirm", true},
                    {"approval_id", "SECRET-VALUE"}};
    };
    const auto refused_with = [&](const char* field, const json& wrong) {
        auto body = secret_body();
        body[field] = wrong;
        const auto message = refusal_of(body);
        INFO(field);
        CHECK(message != "(parsed)");
        CHECK(message.find("SECRET") == std::string::npos);
    };
    refused_with("root", json::array({"SECRET-VALUE"}));
    refused_with("pattern", json::array({"SECRET-VALUE"}));
    refused_with("kinds", json::array({"SECRET-VALUE"}));
    refused_with("agent_ids", json("SECRET-VALUE"));
    refused_with("agent_ids", json::array({"SECRET-VALUE", 7}));
    refused_with("confirm", json("SECRET-VALUE"));
    refused_with("approval_id", json("SECRET VALUE")); // a space is outside the token bytes
    refused_with("approval_id", json::array({"SECRET-VALUE"}));
}

TEST_CASE("file search job routes: an unknown key is echoed cut to 64 bytes, as valid UTF-8",
          "[file_search_job][routes]") {
    CHECK(api::kMaxEchoedKeyBytes == 64);

    auto huge = valid_body();
    huge[std::string(1024 * 1024, 'k')] = 1;
    const auto message = refusal_of(huge);
    CHECK(message.size() < 200);
    CHECK(message == "unknown request field " + std::string(64, 'k'));

    // A cut inside a multi-byte sequence: 63 ASCII bytes, then U+00E9 (two bytes) cut after its
    // lead byte. The lead byte maps to one '_', so the message is still valid UTF-8.
    auto cut = valid_body();
    cut[std::string(63, 'a') + "\xC3\xA9"] = 1;
    const auto cut_message = refusal_of(cut);
    CHECK(cut_message == "unknown request field " + std::string(63, 'a') + "_");
    CHECK(is_valid_utf8_json(cut_message));

    // A key that fits, with a multi-byte character, is echoed whole.
    auto fits = valid_body();
    fits["caf\xC3\xA9"] = 1;
    const auto fits_message = refusal_of(fits);
    CHECK(fits_message == "unknown request field caf\xC3\xA9");
    CHECK(is_valid_utf8_json(fits_message));

    // Characters that structure an audit or log line are neutralised.
    auto structural = valid_body();
    structural["a b=c,d"] = 1;
    CHECK(refusal_of(structural) == "unknown request field a_b_c_d");
}

TEST_CASE("file search job routes: confirm is a JSON boolean and an approval id is a bounded token",
          "[file_search_job][routes]") {
    for (const json& bad : {json("true"), json(1), json(0), json(nullptr), json::array()}) {
        auto body = valid_body();
        body["confirm"] = bad;
        INFO(bad.dump());
        CHECK(refusal_of(body) == "confirm must be a JSON boolean");
    }
    auto off = valid_body();
    off["confirm"] = false;
    const auto parsed = api::parse_create_request(off);
    REQUIRE(parsed.has_value());
    CHECK_FALSE(parsed->confirm);

    const auto approval_message = refusal_of([] {
        auto body = valid_body();
        body["approval_id"] = "";
        return body;
    }());
    CHECK(approval_message == "approval_id must be 1 to 128 printable characters");
    for (const json& bad : {json(""), json(5), json(nullptr), json(std::string(129, 'a')),
                            json("has space"), json("tab\t"), json("\x7F"), json("caf\xC3\xA9"),
                            json("line\n")}) {
        auto body = valid_body();
        body["approval_id"] = bad;
        INFO(bad.dump());
        CHECK(refusal_of(body) == approval_message);
    }
    for (const std::string good : {std::string(128, 'a'), std::string("t"), std::string("~!"),
                                   std::string("a-b_c.d")}) {
        auto body = valid_body();
        body["approval_id"] = good;
        INFO(good);
        const auto ok = api::parse_create_request(body);
        REQUIRE(ok.has_value());
        CHECK(ok->approval_id == good);
    }
}

TEST_CASE("file search job routes: the id list holds at most 10000 ids", "[file_search_job][routes]") {
    CHECK(api::kMaxJobTargets == 10000);

    json ids = json::array();
    for (std::size_t i = 0; i < api::kMaxJobTargets; ++i)
        ids.push_back("agent-" + std::to_string(i));
    auto body = valid_body();
    body["agent_ids"] = ids;
    const auto at_limit = api::parse_create_request(body);
    REQUIRE(at_limit.has_value());
    CHECK(at_limit->agent_ids.size() == 10000);

    ids.push_back("one-more");
    body["agent_ids"] = ids;
    CHECK(refusal_of(body) == "agent_ids has more than 10000 entries");
}

// ── the refusal table ───────────────────────────────────────────────────────

TEST_CASE("file search job routes: each refusal token has its status, retry hint and permission",
          "[file_search_job][routes]") {
    CHECK(api::kRetryAfterMs == 5000);

    struct Expect {
        const char* token;
        int http;
        bool retryable;
        bool audit_failed;
        const char* permission;
    };
    const std::vector<Expect> expected{
        // the runner's create and cancel tokens
        {"invalid_root", 400, false, false, ""},
        {"invalid_pattern", 400, false, false, ""},
        {"invalid_kinds", 400, false, false, ""},
        {"invalid_targets", 400, false, false, ""},
        {"empty_targets", 400, false, false, ""},
        // a scope / scope_expression request
        {"invalid_scope", 400, false, false, ""},
        {"result_set_unusable", 400, false, false, ""},
        {"fleet_wide_required", 403, false, false, ""},
        {"confirmation_required", 400, false, false, ""},
        {"file_retrieval_read_required", 403, false, false, "FileRetrieval:Read"},
        {"creator_not_administrator", 403, false, false, ""},
        {"approval_refused", 403, false, false, ""},
        {"unavailable", 503, true, false, ""},
        {"audit_unavailable", 503, true, true, ""},
        {"not_found", 404, false, false, ""},
        // the approval mint
        {"approval_cap_reached", 429, false, false, ""},
        {"approval_unavailable", 503, true, false, ""},
        {"approval_queue_full", 503, false, false, ""},
        {"approval_submit_failed", 500, false, false, ""},
    };
    REQUIRE(api::kRefusals.size() == expected.size());
    for (const auto& e : expected) {
        const auto& r = api::refusal_for(e.token);
        INFO(e.token);
        CHECK(r.token == e.token);
        CHECK(r.http == e.http);
        CHECK(r.retryable == e.retryable);
        CHECK(r.audit_failed == e.audit_failed);
        CHECK(r.permission == e.permission);
        CHECK_FALSE(r.message.empty());
    }
    // One row per token.
    for (const auto& a : api::kRefusals)
        CHECK(std::ranges::count_if(api::kRefusals, [&](const auto& b) { return b.token == a.token; }) == 1);

    // A token the table does not know is a server fault with no hint.
    const auto& unknown = api::refusal_for("something_else");
    CHECK(unknown.http == 500);
    CHECK_FALSE(unknown.retryable);
    CHECK_FALSE(unknown.audit_failed);
    CHECK(unknown.permission.empty());
    CHECK(api::refusal_for("").http == 500);
}

// ── the status body ─────────────────────────────────────────────────────────

TEST_CASE("file search job routes: the status body holds the request, the state and the device counts",
          "[file_search_job][routes]") {
    FileSearchJobStore::JobView view;
    view.job.job_id = "j1";
    view.job.created_by = "alice";
    view.job.root = "/srv";
    view.job.pattern = "*.log";
    view.job.kinds = "files";
    view.job.status = "running";
    view.job.total = 7;
    view.job.created_at_ms = 1000;
    view.job.deadline_at_ms = 90000;
    view.job.completed_at_ms = 0;
    view.devices = {.pending = 1, .in_flight = 2, .done = 3, .capped = 4, .unknown = 5, .failed = 6};

    const json active = api::status_json(view);
    CHECK(active.size() == 11);
    CHECK(active.at("job_id") == "j1");
    CHECK(active.at("status") == "running");
    CHECK(active.at("reason") == "");
    CHECK(active.at("root") == "/srv");
    CHECK(active.at("pattern") == "*.log");
    CHECK(active.at("kinds") == "files");
    CHECK(active.at("total") == 7);
    CHECK(active.at("created_at_ms") == 1000);
    CHECK(active.at("deadline_at_ms") == 90000);
    CHECK(active.at("completed_at_ms").is_null()); // null while the job is active
    const json& devices = active.at("devices");
    CHECK(devices.size() == 6);
    CHECK(devices.at("pending") == 1);
    CHECK(devices.at("in_flight") == 2);
    CHECK(devices.at("done") == 3);
    CHECK(devices.at("capped") == 4);
    CHECK(devices.at("unknown") == 5);
    CHECK(devices.at("failed") == 6);
    // No creator, no approval and no match appears in the body.
    CHECK_FALSE(active.contains("created_by"));
    CHECK_FALSE(active.contains("approval_id"));

    view.job.status = "canary";
    CHECK(api::status_json(view).at("completed_at_ms").is_null());

    view.job.status = "cancelled";
    view.job.reason = "cancelled";
    view.job.completed_at_ms = 5000;
    const json ended = api::status_json(view);
    CHECK(ended.at("status") == "cancelled");
    CHECK(ended.at("reason") == "cancelled");
    CHECK(ended.at("completed_at_ms") == 5000);
}

TEST_CASE("file search job routes: the create and cancel bodies hold the fields each answer has",
          "[file_search_job][routes]") {
    CHECK(api::start_json(api::StartKind::started, "job-1") ==
          json{{"status", "started"}, {"job_id", "job-1"}});
    CHECK(api::start_json(api::StartKind::joined, "job-1") ==
          json{{"status", "joined"}, {"job_id", "job-1"}});
    CHECK(api::start_json(api::StartKind::pending_approval, "A1B2") ==
          json{{"status", "pending_approval"}, {"approval_id", "A1B2"}});
    CHECK(api::cancel_json("job-1", {"cancelled", "cancelled", true}) ==
          json{{"job_id", "job-1"}, {"status", "cancelled"}, {"reason", "cancelled"}, {"changed", true}});
}

// ── the routes over fake ports ──────────────────────────────────────────────

namespace {

struct AuditRow {
    std::string action;
    std::string result;
    std::string target_type;
    std::string target_id;
    std::string detail;
    std::string session;     ///< the user of the session the row was written for
    std::size_t after_calls; ///< how many port calls had been made when the row was written
};

constexpr const char* kCreatePath = "/api/v1/file-search/jobs";
constexpr const char* kStatusPath = "/api/v1/file-search/jobs/job-1";
constexpr const char* kCancelPath = "/api/v1/file-search/jobs/job-1/cancel";
constexpr const char* kResultsPath = "/api/v1/file-search/jobs/job-1/results";

json create_body() {
    return json{{"root", "/srv"}, {"pattern", "*.log"}, {"agent_ids", json::array({"a1", "a2"})}};
}

/// A token session ("api_token" is not a cookie session, so the same-site gate admits it).
auth::Session token_session(const std::string& name) {
    auth::Session s;
    s.username = name;
    s.role = auth::Role::user;
    s.auth_source = "api_token";
    return s;
}

/// The routes over recording fakes. Declaration order is teardown order reversed: the sink holds
/// handlers that capture this rig, so it is declared last.
struct Rig {
    // ---- the gate ----
    auth::Session session = token_session("alice");
    std::optional<auth::Session> second; ///< the second resolution; unset = the same session
    /// The fake resolver holds the request to one credential, as `resolve_session` does.
    bool pinned{false};
    /// With `pinned`, the permission gate meets the other account first.
    bool gate_resolves_other{false};
    bool authenticated = true;
    bool perm_admits = true;
    int auth_calls = 0;
    std::vector<std::string> perm_asked;
    std::vector<AuditRow> audit;
    bool audit_ok = true;        ///< false: no row persists
    std::string audit_fails_on;  ///< a row of this result does not persist (empty: none)
    std::vector<std::string> scope_counted;
    yuzu::MetricsRegistry metrics;

    // ---- the ports: what they answer ----
    std::expected<std::string, std::string> precheck_answer{std::string("subject-1")};
    std::expected<std::string, std::string> create_answer{std::string("job-1")};
    std::expected<std::optional<FileSearchJobStore::JobRow>, std::string> started_answer{std::nullopt};
    std::expected<void, ConsumeError> spend_answer{};
    std::expected<int, StoreReadError> pending_answer{0};
    std::expected<std::string, SubmitError> mint_answer{std::string("A1B2C3D4E5F6G7H8")};
    std::optional<bool> unfiltered_answer{true};
    std::optional<std::optional<bool>> unfiltered_again; ///< from the second ask on; unset = the same
    std::optional<bool> fleet_admin_answer{true};
    software_sync::Resolved resolved_answer{.status = software_sync::Resolved::Status::Ok,
                                            .caller_unfiltered = true,
                                            .ids = {"b2", "a1"}};
    std::expected<FileSearchJobRunner::CancelResult, std::string> cancel_answer{
        FileSearchJobRunner::CancelResult{"cancelled", "cancelled", true}};
    std::expected<FileSearchJobStore::JobView, std::string> view_answer{FileSearchJobStore::JobView{}};
    std::expected<FileSearchJobStore::ResultsPage, std::string> results_answer{
        FileSearchJobStore::ResultsPage{}};
    bool read_admits = true;                    ///< the fleet read gate's answer
    authz::VisibleSet read_scope{std::nullopt}; ///< its device scope; nullopt = every device
    bool read_gate_resolves_other = false;      ///< the pin refuses inside the read gate

    // ---- the ports: what they saw ----
    std::vector<std::string> calls; ///< port names, in call order
    struct CreateCall {
        std::string creator;
        std::string approval_id;
        bool confirm;
        std::vector<std::string> ids;
        FileSearchJobRunner::Origin origin;
    };
    std::vector<CreateCall> creates;
    std::vector<std::pair<std::string, std::string>> spends; ///< approval id, consumed_by
    ConsumePrecondition precondition;
    std::vector<std::pair<std::string, std::string>> mints; ///< submitted_by, subject
    std::vector<software_sync::Selector> selectors;         ///< what `resolve` was asked
    std::vector<std::string> cancels;
    std::vector<std::string> views;
    struct ResultsCall {
        std::string job_id;
        std::string actor;
        authz::VisibleSet devices;
        ResultsRequest request;
        std::string surface;
        FileSearchJobRunner::Origin origin;
    };
    std::vector<ResultsCall> results_calls;
    std::vector<std::string> read_asked; ///< each fleet read gate question, `type:operation`

    // ---- the audit event the origin is copied from ----
    std::string user_agent = "agent/1.0";

    TestRouteSink sink;

    routes::Deps deps() {
        routes::Deps d;
        d.auth_fn = [this](const httplib::Request&, httplib::Response& res) -> std::optional<auth::Session> {
            if (!authenticated) {
                res.status = 401;
                return std::nullopt;
            }
            auto answer = ++auth_calls == 1 || !second ? session : *second;
            if (pinned && !yuzu::server::request_pin::admits(answer)) {
                res.status = 401;
                return std::nullopt;
            }
            return answer;
        };
        d.perm_fn = [this](const httplib::Request&, httplib::Response& res, const std::string& type,
                           const std::string& op) {
            perm_asked.push_back(type + ":" + op);
            if (pinned && gate_resolves_other &&
                !yuzu::server::request_pin::admits(token_session("mallory"))) {
                res.status = 401;
                return false;
            }
            if (!perm_admits)
                res.status = 403;
            return perm_admits;
        };
        d.audit_as_session = [this](const httplib::Request&, const auth::Session& as,
                                    const std::string&, const std::string& action,
                                    const std::string& result, const std::string& type,
                                    const std::string& id, const std::string& detail) {
            audit.push_back({action, result, type, id, detail, as.username, calls.size()});
            return audit_ok && result != audit_fails_on;
        };
        d.event_for_session = [this](const httplib::Request&, const auth::Session&,
                                     const std::string&, const std::string&, const std::string&,
                                     const std::string&, const std::string&) {
            AuditEvent ev;
            ev.source_ip = "10.1.2.3";
            ev.user_agent = user_agent;
            ev.session_id = "corr-1";
            ev.principal_class = "agent";
            return ev;
        };
        d.fleet_read_fn = [this](const httplib::Request&, httplib::Response& res,
                                 const std::string& type,
                                 const std::string& op) -> authz::FleetReadGate {
            read_asked.push_back(type + ":" + op);
            if (pinned && read_gate_resolves_other &&
                !yuzu::server::request_pin::admits(token_session("mallory"))) {
                res.status = 401;
                return {};
            }
            if (!read_admits) {
                res.status = 403;
                return {};
            }
            return {.admitted = true, .scope = read_scope, .session = session};
        };
        d.write_gate.resolve_session = [this](const httplib::Request&) -> std::optional<auth::Session> {
            return session;
        };
        d.service_scope_denied_fn = [this](const std::string& securable) {
            scope_counted.push_back(securable);
        };
        d.metrics = &metrics;
        d.ports = ports();
        return d;
    }

    routes::Ports ports() {
        routes::Ports p;
        p.precheck = [this](const FileSearchJobRunner::JobSpec&, const std::vector<std::string>&, bool,
                            const std::string&) {
            calls.push_back("precheck");
            return precheck_answer;
        };
        p.create = [this](const FileSearchJobRunner::JobSpec&, const std::vector<std::string>& ids,
                          bool confirm, const std::string& creator, const std::string& approval_id,
                          const FileSearchJobRunner::Origin& origin) {
            calls.push_back("create");
            creates.push_back({creator, approval_id, confirm, ids, origin});
            return create_answer;
        };
        p.cancel = [this](const std::string& id, const std::string&, const FileSearchJobRunner::Origin&) {
            calls.push_back("cancel");
            cancels.push_back(id);
            return cancel_answer;
        };
        p.results = [this](const std::string& id, const std::string& actor,
                           const authz::VisibleSet& devices, const ResultsRequest& request,
                           std::string_view surface, const FileSearchJobRunner::Origin& origin) {
            calls.push_back("results");
            results_calls.push_back({id, actor, devices, request, std::string(surface), origin});
            return results_answer;
        };
        p.view = [this](const std::string& id, const std::string&) {
            calls.push_back("view");
            views.push_back(id);
            return view_answer;
        };
        p.find_started = [this](const std::string&, const std::string&) {
            calls.push_back("find_started");
            return started_answer;
        };
        p.spend = [this](const std::string& approval_id, const std::string& consumed_by,
                         const ConsumePrecondition& check) {
            calls.push_back("spend");
            spends.emplace_back(approval_id, consumed_by);
            precondition = check;
            return spend_answer;
        };
        p.pending_count_for = [this](const std::string&) {
            calls.push_back("pending_count_for");
            return pending_answer;
        };
        p.mint = [this](const std::string& submitted_by, const std::string& subject) {
            calls.push_back("mint");
            mints.emplace_back(submitted_by, subject);
            return mint_answer;
        };
        p.caller_unfiltered = [this](const auth::Session&) {
            const bool again = std::ranges::count(calls, "caller_unfiltered") > 0;
            calls.push_back("caller_unfiltered");
            return again && unfiltered_again ? *unfiltered_again : unfiltered_answer;
        };
        p.fleet_admin = [this](const auth::Session&) {
            calls.push_back("fleet_admin");
            return fleet_admin_answer;
        };
        p.resolve = [this](const auth::Session&, const software_sync::Selector& selector) {
            calls.push_back("resolve");
            selectors.push_back(selector);
            return resolved_answer;
        };
        return p;
    }

    Rig() { routes::register_file_search_job_routes(sink, deps()); }

    std::unique_ptr<httplib::Response> post(const json& body, const std::string& path = kCreatePath,
                                            const std::unordered_map<std::string, std::string>& headers = {}) {
        return sink.dispatch("POST", path, body.dump(), "application/json", headers);
    }
    std::unique_ptr<httplib::Response> get(const std::string& path = kStatusPath) { return sink.Get(path); }

    double refused(const char* reason) {
        return metrics.counter(ie::kApprovalRefusedMetric, {{"reason", reason}}).value();
    }
};

json body_of(const httplib::Response& res) { return json::parse(res.body); }

std::string reason_of(const httplib::Response& res) {
    const auto body = body_of(res);
    return body.at("error").value("reason", std::string());
}

/// A body with the correlation id (the one field that differs between two identical answers) removed.
std::string without_correlation_id(const httplib::Response& res) {
    auto body = body_of(res);
    body.at("error").erase("correlation_id");
    return body.dump();
}

bool has_header(const httplib::Response& res, const char* name) { return res.has_header(name); }

/// The three requests of the surface, by name.
struct Route {
    const char* name;
    std::function<std::unique_ptr<httplib::Response>(Rig&)> call;
    const char* verb;
};
const std::vector<Route>& all_routes() {
    static const std::vector<Route> table{
        {"create", [](Rig& r) { return r.post(create_body()); }, "file_search_job.create"},
        {"status", [](Rig& r) { return r.get(); }, "file_search_job.view"},
        {"cancel", [](Rig& r) { return r.post(json::object(), kCancelPath); }, "file_search_job.cancel"},
        {"results", [](Rig& r) { return r.get(kResultsPath); }, "file_search_job.results"},
    };
    return table;
}

} // namespace

TEST_CASE("file search job routes: an unauthenticated request is 401 and calls no port",
          "[file_search_job][routes]") {
    for (const auto& route : all_routes()) {
        Rig rig;
        rig.authenticated = false;
        INFO(route.name);
        CHECK(route.call(rig)->status == 401);
        CHECK(rig.calls.empty());
        CHECK(rig.perm_asked.empty());
    }
}

TEST_CASE("file search job routes: a caller without Execution:Execute is refused and calls no port",
          "[file_search_job][routes]") {
    for (const auto& route : all_routes()) {
        Rig rig;
        rig.perm_admits = false;
        INFO(route.name);
        CHECK(route.call(rig)->status == 403);
        CHECK(rig.perm_asked == std::vector<std::string>{"Execution:Execute"});
        CHECK(rig.calls.empty());
    }
}

TEST_CASE("file search job routes: a route with an unwired dependency or port answers 503, never 200",
          "[file_search_job][routes]") {
    const auto status_of = [](const routes::Deps& deps, const Route& route) {
        TestRouteSink sink;
        routes::register_file_search_job_routes(sink, deps);
        if (std::string_view(route.name) == "status")
            return sink.Get(kStatusPath)->status;
        if (std::string_view(route.name) == "results")
            return sink.Get(kResultsPath)->status;
        return sink.Post(std::string(route.name) == "create" ? kCreatePath : kCancelPath,
                         create_body().dump())
            ->status;
    };
    for (const auto& route : all_routes()) {
        INFO(route.name);
        // Nothing wired at all.
        CHECK(status_of(routes::Deps{}, route) == 503);
        // Everything but the ports, the origin source, and the session-bound row writer.
        Rig rig;
        auto no_ports = rig.deps();
        no_ports.ports = {};
        CHECK(status_of(no_ports, route) == 503);
        auto no_origin = rig.deps();
        no_origin.event_for_session = nullptr;
        CHECK(status_of(no_origin, route) == 503);
        auto no_audit = rig.deps();
        no_audit.audit_as_session = nullptr;
        CHECK(status_of(no_audit, route) == 503);
        CHECK(rig.calls.empty());
    }
    // Each port the create sequence uses is needed by it, one by one.
    for (const char* missing : {"precheck", "create", "find_started", "spend", "pending_count_for", "mint",
                                "caller_unfiltered", "fleet_admin", "resolve"}) {
        Rig rig;
        auto deps = rig.deps();
        if (std::string_view(missing) == "precheck") deps.ports.precheck = nullptr;
        if (std::string_view(missing) == "create") deps.ports.create = nullptr;
        if (std::string_view(missing) == "find_started") deps.ports.find_started = nullptr;
        if (std::string_view(missing) == "spend") deps.ports.spend = nullptr;
        if (std::string_view(missing) == "pending_count_for") deps.ports.pending_count_for = nullptr;
        if (std::string_view(missing) == "mint") deps.ports.mint = nullptr;
        if (std::string_view(missing) == "caller_unfiltered") deps.ports.caller_unfiltered = nullptr;
        if (std::string_view(missing) == "fleet_admin") deps.ports.fleet_admin = nullptr;
        if (std::string_view(missing) == "resolve") deps.ports.resolve = nullptr;
        TestRouteSink sink;
        routes::register_file_search_job_routes(sink, deps);
        INFO(missing);
        const auto res = sink.Post(kCreatePath, create_body().dump());
        CHECK(res->status == 503);
        CHECK(reason_of(*res) == "unavailable");
        CHECK(body_of(*res).at("error").at("retry_after_ms").is_null()); // a wiring defect has no hint
        CHECK_FALSE(has_header(*res, "Retry-After"));
        CHECK(rig.calls.empty());
    }
}

TEST_CASE("file search job routes: a service-scoped session is refused by the route itself, with an "
          "admitting permission stub",
          "[file_search_job][routes]") {
    static_assert(yuzu::server::authz::kServiceScopeGlobalSafe.empty());
    for (const auto& route : all_routes()) {
        Rig rig;
        rig.session.token_scope_service = "payments";
        INFO(route.name);
        const auto res = route.call(rig);
        CHECK(res->status == 403);
        CHECK(rig.perm_asked.empty()); // refused before the permission gate, which would have admitted
        CHECK(rig.calls.empty());
        REQUIRE(rig.audit.size() == 1);
        CHECK(rig.audit.front().action == route.verb);
        CHECK(rig.audit.front().result == "denied");
        CHECK(rig.audit.front().session == "alice");
        CHECK(rig.scope_counted.size() == 1);
    }
}

TEST_CASE("file search job routes: an engine session is refused by the route itself, the one control "
          "before the unbound mint",
          "[file_search_job][routes]") {
    for (const auto& route : all_routes()) {
        Rig rig;
        rig.session.principal_kind = "engine";
        rig.session.auth_source = "engine_token";
        INFO(route.name);
        // The mint arm would reach the approval store if the route let an engine through.
        rig.create_answer = std::unexpected(std::string("creator_not_administrator"));
        const auto res = route.call(rig);
        CHECK(res->status == 403);
        CHECK(rig.perm_asked.empty()); // refused before the permission gate, which would have admitted
        CHECK(rig.calls.empty());      // no precheck, no count, no mint, no lookup, no spend, no create
        REQUIRE(rig.audit.size() == 1);
        CHECK(rig.audit.front().action == route.verb);
        CHECK(rig.audit.front().result == "denied");
        CHECK(rig.audit.front().detail == "engine_session_denied");
        CHECK(rig.audit.front().session == "alice");
    }
}

TEST_CASE("file search job routes: a second resolution that names another user is 401",
          "[file_search_job][routes]") {
    for (const auto& route : all_routes()) {
        Rig rig;
        rig.second = token_session("mallory");
        INFO(route.name);
        const auto res = route.call(rig);
        CHECK(res->status == 401);
        CHECK(reason_of(*res) == "principal_changed");
        CHECK(rig.calls.empty());
        REQUIRE(rig.audit.size() == 1);
        CHECK(rig.audit.front().action == route.verb);
        CHECK(rig.audit.front().result == "denied");
        // The row names the principal the request was gated as, never the second resolution.
        CHECK(rig.audit.front().session == "alice");
    }
}

TEST_CASE("file search job routes: a cookie POST must name this site; a token POST and a GET are not "
          "gated",
          "[file_search_job][routes]") {
    struct Post {
        const char* endpoint;
        const char* path;
        json body;
    };
    for (const auto& post : {Post{"file_search_job.create", kCreatePath, create_body()},
                             Post{"file_search_job.cancel", kCancelPath, json::object()}}) {
        INFO(post.endpoint);
        Rig rig;
        rig.session.auth_source = "local"; // a cookie session
        const auto no_origin = rig.post(post.body, post.path);
        CHECK(no_origin->status == 403);
        const auto foreign = rig.post(post.body, post.path,
                                      {{"Host", "yuzu.example"}, {"Origin", "https://evil.example"}});
        CHECK(foreign->status == 403);
        CHECK(rig.calls.empty());
        REQUIRE(rig.audit.size() == 2);
        for (const auto& row : rig.audit) {
            CHECK(row.action == "csrf.denied");
            CHECK(row.target_id == post.endpoint);
            CHECK(row.session == "alice");
        }
        // This site's own Origin is admitted.
        const auto own = rig.post(post.body, post.path,
                                  {{"Host", "yuzu.example"}, {"Origin", "http://yuzu.example"}});
        CHECK(own->status != 403);
        CHECK_FALSE(rig.calls.empty());

        // A bearer token is not riding a cookie.
        Rig token_rig;
        CHECK(token_rig.post(post.body, post.path)->status != 403);
        CHECK_FALSE(token_rig.calls.empty());
    }
    Rig rig;
    rig.session.auth_source = "local";
    CHECK(rig.get()->status == 200); // the status read is not a write
    CHECK(rig.get(kResultsPath)->status == 200); // nor is the results read
}

TEST_CASE("file search job routes: a refused body writes no audit row and calls no port",
          "[file_search_job][routes]") {
    Rig rig;
    for (const char* text : {"", "not json", "[1,2]", "{\"root\":", R"({"root":5})",
                             R"({"root":"/srv","pattern":"*","agent_ids":["a"],"scope":"x"})"}) {
        const auto res = rig.sink.Post(kCreatePath, text);
        INFO(text);
        CHECK(res->status == 400);
        CHECK(reason_of(*res) == "invalid_request");
    }
    CHECK(rig.audit.empty());
    CHECK(rig.calls.empty());
    // A body that is not JSON answers one fixed message, never the parser's own text.
    const auto garbage = rig.sink.Post(kCreatePath, "{\"root\": tru}");
    CHECK(body_of(*garbage).at("error").at("message") == "request body must be a JSON object");
}

TEST_CASE("file search job routes: create by an administrator calls create once, with the built Origin",
          "[file_search_job][routes]") {
    Rig rig;
    rig.session.role = auth::Role::user;
    rig.user_agent = std::string(300, 'u');
    auto body = create_body();
    body["confirm"] = true;
    const auto res = rig.post(body);
    CHECK(res->status == 202);
    CHECK(body_of(*res).at("data") == json{{"status", "started"}, {"job_id", "job-1"}});
    CHECK(rig.calls == std::vector<std::string>{"create"});
    REQUIRE(rig.creates.size() == 1);
    const auto& call = rig.creates.front();
    CHECK(call.creator == "alice");
    CHECK(call.approval_id.empty());
    CHECK(call.confirm);
    CHECK(call.ids == std::vector<std::string>{"a1", "a2"});
    // The Origin: the effective role, the source address, the session correlator and the class; a
    // 300-byte User-Agent reaches the port cut to 256.
    CHECK(call.origin.principal_role == auth::role_to_string(auth::effective_role(rig.session)));
    CHECK(call.origin.source_ip == "10.1.2.3");
    CHECK(call.origin.session_id == "corr-1");
    CHECK(call.origin.principal_class == "agent");
    CHECK(call.origin.user_agent == std::string(256, 'u'));
    CHECK(rig.audit.empty()); // the runner writes the create rows; the route writes none of its own
}

TEST_CASE("file search job routes: the approval mint refuses by its bounds and counts each refusal",
          "[file_search_job][routes]") {
    const auto mint_rig = [] {
        auto rig = std::make_unique<Rig>();
        rig->create_answer = std::unexpected(std::string("creator_not_administrator"));
        return rig;
    };
    SECTION("an unreadable pending count is a retryable 503 and mints nothing") {
        auto rig = mint_rig();
        rig->pending_answer = std::unexpected(StoreReadError{.message = "down"});
        const auto res = rig->post(create_body());
        CHECK(res->status == 503);
        CHECK(reason_of(*res) == "approval_unavailable");
        CHECK(body_of(*res).at("error").at("retry_after_ms") == 5000);
        CHECK(res->get_header_value("Retry-After") == "5");
        CHECK(rig->mints.empty());
        CHECK(rig->refused("approval_unavailable") == 1.0);
        REQUIRE(rig->audit.size() == 1);
        CHECK(rig->audit.front().action == "file_search_job.create");
        CHECK(rig->audit.front().result == "failure");
    }
    SECTION("a full per-account bound is a 429 with no retry hint and mints nothing") {
        auto rig = mint_rig();
        CHECK(ie::kSubmitterPendingCap == 25);
        rig->pending_answer = 25;
        const auto res = rig->post(create_body());
        CHECK(res->status == 429);
        CHECK(reason_of(*res) == "approval_cap_reached");
        CHECK(body_of(*res).at("error").at("retry_after_ms").is_null());
        CHECK_FALSE(has_header(*res, "Retry-After"));
        CHECK(rig->mints.empty());
        CHECK(rig->refused("approval_cap_reached") == 1.0);
        REQUIRE(rig->audit.size() == 1);
        CHECK(rig->audit.front().result == "denied");
        CHECK(rig->audit.front().session == "alice"); // written for the session the request was gated as
    }
    SECTION("a full global queue is a 503 with no retry hint") {
        auto rig = mint_rig();
        rig->mint_answer = std::unexpected(SubmitError{SubmitFailure::kQueueFull, "full"});
        const auto res = rig->post(create_body());
        CHECK(res->status == 503);
        CHECK(reason_of(*res) == "approval_queue_full");
        CHECK(body_of(*res).at("error").at("retry_after_ms").is_null());
        CHECK_FALSE(has_header(*res, "Retry-After"));
        CHECK(rig->refused("approval_queue_full") == 1.0);
        REQUIRE(rig->audit.size() == 2); // the attempt, then the refusal
        CHECK(rig->audit.front().result == "attempted");
        CHECK(rig->audit.back().result == "denied");
    }
    SECTION("any other store error is a 500") {
        auto rig = mint_rig();
        rig->mint_answer = std::unexpected(SubmitError{SubmitFailure::kStoreError, "db"});
        const auto res = rig->post(create_body());
        CHECK(res->status == 500);
        CHECK(reason_of(*res) == "approval_submit_failed");
        CHECK(rig->refused("approval_submit_failed") == 1.0);
        REQUIRE(rig->audit.size() == 2); // the attempt, then the failure
        CHECK(rig->audit.front().result == "attempted");
        CHECK(rig->audit.back().result == "failure");
    }
    SECTION("a minted approval is a 202 with its id, and one row naming only the head of the id") {
        auto rig = mint_rig();
        rig->pending_answer = 24; // one below the bound
        const auto res = rig->post(create_body());
        CHECK(res->status == 202);
        CHECK(body_of(*res).at("data") ==
              json{{"status", "pending_approval"}, {"approval_id", "A1B2C3D4E5F6G7H8"}});
        // create asked first, then the precheck (the subject), then the count, then the mint.
        CHECK(rig->calls == std::vector<std::string>{"create", "precheck", "pending_count_for", "mint"});
        REQUIRE(rig->mints.size() == 1);
        CHECK(rig->mints.front() == std::pair<std::string, std::string>{"alice", "subject-1"});
        REQUIRE(rig->audit.size() == 2);
        const auto& attempt = rig->audit.front();
        CHECK(attempt.action == "file_search_job.create");
        CHECK(attempt.result == "attempted");
        CHECK(attempt.detail == "step=approval_mint targets=2");
        CHECK(attempt.after_calls == 3); // written after create, precheck and the count, before the mint
        const auto& pending = rig->audit.back();
        CHECK(pending.action == "file_search_job.create");
        CHECK(pending.result == "pending");
        CHECK(pending.session == "alice");
        CHECK(pending.after_calls == 4); // written after the mint
        CHECK(pending.detail.find("approval=A1B2C3D4") != std::string::npos);
        CHECK(pending.detail.find("E5F6") == std::string::npos);
        CHECK(rig->refused("approval_cap_reached") == 0.0);
    }
    SECTION("an attempt row that does not persist mints nothing and answers 503 audit_unavailable") {
        auto rig = mint_rig();
        rig->audit_ok = false;
        const auto res = rig->post(create_body());
        CHECK(res->status == 503);
        CHECK(reason_of(*res) == "audit_unavailable");
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        CHECK(rig->mints.empty());
        CHECK(rig->calls == std::vector<std::string>{"create", "precheck", "pending_count_for"});
        REQUIRE(rig->audit.size() == 1);
        CHECK(rig->audit.front().result == "attempted");
    }
    SECTION("a pending row that does not persist is flagged and the request still answers 202") {
        auto rig = mint_rig();
        rig->audit_fails_on = "pending";
        const auto res = rig->post(create_body());
        CHECK(res->status == 202);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        CHECK(rig->mints.size() == 1);
    }
    SECTION("the bound is a soft one: the route holds nothing between the count and the mint") {
        // Two requests of one account each read a count of 24, below the bound, and both mint: the
        // interleaving the docs describe, forced through the ports.
        auto rig = mint_rig();
        rig->pending_answer = 24;
        CHECK(rig->post(create_body())->status == 202);
        CHECK(rig->post(create_body())->status == 202);
        CHECK(rig->mints.size() == 2);
    }
}

TEST_CASE("file search job routes: under approval_always a request with no id mints and never calls "
          "create",
          "[file_search_job][routes]") {
    Rig rig;
    const auto request = api::parse_create_request(create_body());
    REQUIRE(request.has_value());
    std::vector<std::pair<std::string, std::string>> rows; // result, detail
    const routes::CreateAudit audit = [&](std::string_view result, const std::string& detail) {
        rows.emplace_back(std::string(result), detail);
        return true;
    };
    const auto run = [&](routes::ApprovalRule rule) {
        return routes::start(rig.ports(), &rig.metrics, rule, *request, rig.session, {}, audit);
    };
    using Calls = std::vector<std::string>;

    SECTION("an administrator is asked too: one mint, no create") {
        const auto out = run(routes::ApprovalRule::approval_always);
        CHECK(out.kind == routes::StartOutcome::Kind::pending_approval);
        CHECK(out.id == "A1B2C3D4E5F6G7H8");
        CHECK(rig.calls == Calls{"precheck", "pending_count_for", "mint"});
        CHECK(rig.mints.size() == 1);
        REQUIRE(rows.size() == 2);
        CHECK(rows.front().first == "attempted");
        CHECK(rows.back().first == "pending");
    }
    SECTION("a refusal of the caller's own is one denied row and no mint") {
        rig.precheck_answer = std::unexpected(std::string("file_retrieval_read_required"));
        const auto out = run(routes::ApprovalRule::approval_always);
        CHECK(out.kind == routes::StartOutcome::Kind::refused);
        CHECK(out.token == "file_retrieval_read_required");
        CHECK(rig.calls == Calls{"precheck"});
        REQUIRE(rows.size() == 1);
        CHECK(rows.front() == std::pair<std::string, std::string>{
                                  "denied", "reason=file_retrieval_read_required targets=2"});
    }
    SECTION("a fault of the server writes no row and mints nothing") {
        rig.precheck_answer = std::unexpected(std::string("unavailable"));
        const auto out = run(routes::ApprovalRule::approval_always);
        CHECK(out.token == "unavailable");
        CHECK(rig.mints.empty());
        CHECK(rows.empty());
    }
    SECTION("role_or_approval: create decides, and only a creator it refuses is asked") {
        CHECK(run(routes::ApprovalRule::role_or_approval).kind == routes::StartOutcome::Kind::started);
        CHECK(rig.calls == Calls{"create"});
        CHECK(rig.mints.empty());
        rig.calls.clear();
        rig.create_answer = std::unexpected(std::string("creator_not_administrator"));
        CHECK(run(routes::ApprovalRule::role_or_approval).kind ==
              routes::StartOutcome::Kind::pending_approval);
        CHECK(rig.calls == Calls{"create", "precheck", "pending_count_for", "mint"});
    }
}

TEST_CASE("file search job routes: a request naming an approval checks, then spends, then creates",
          "[file_search_job][routes]") {
    auto body = create_body();
    body["approval_id"] = "tok-1";
    SECTION("the order is precheck, find_started, spend, create, and the spend is by the caller") {
        Rig rig;
        const auto res = rig.post(body);
        CHECK(res->status == 202);
        CHECK(body_of(*res).at("data") == json{{"status", "started"}, {"job_id", "job-1"}});
        CHECK(rig.calls == std::vector<std::string>{"precheck", "find_started", "spend", "create"});
        REQUIRE(rig.spends.size() == 1);
        CHECK(rig.spends.front() == std::pair<std::string, std::string>{"tok-1", "alice"});
        REQUIRE(rig.creates.size() == 1);
        CHECK(rig.creates.front().approval_id == "tok-1");
        // One attempt row, written after the lookup and before the spend, naming the head of the id.
        REQUIRE(rig.audit.size() == 1);
        CHECK(rig.audit.front().action == "file_search_job.create");
        CHECK(rig.audit.front().result == "attempted");
        CHECK(rig.audit.front().detail == "step=approval_spend approval=tok-1");
        CHECK(rig.audit.front().session == "alice");
        CHECK(rig.audit.front().after_calls == 2);
    }
    SECTION("an attempt row that does not persist spends nothing, creates nothing and answers 503") {
        Rig rig;
        rig.audit_ok = false;
        const auto res = rig.post(body);
        CHECK(res->status == 503);
        CHECK(reason_of(*res) == "audit_unavailable");
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        CHECK(rig.calls == std::vector<std::string>{"precheck", "find_started"});
        CHECK(rig.spends.empty());
        CHECK(rig.creates.empty());
    }
    SECTION("a precheck that cannot answer is a 503 and nothing is spent") {
        Rig rig;
        rig.precheck_answer = std::unexpected(std::string("unavailable"));
        const auto res = rig.post(body);
        CHECK(res->status == 503);
        CHECK(rig.calls == std::vector<std::string>{"precheck"});
    }
    SECTION("a precheck refusal skips the spend, and create answers its own token") {
        Rig rig;
        rig.precheck_answer = std::unexpected(std::string("invalid_root"));
        rig.create_answer = std::unexpected(std::string("invalid_root"));
        const auto res = rig.post(body);
        CHECK(res->status == 400);
        CHECK(reason_of(*res) == "invalid_root");
        CHECK(rig.calls == std::vector<std::string>{"precheck", "create"});
        CHECK(rig.spends.empty());
        CHECK(rig.audit.empty()); // nothing is spent, so no attempt is written
    }
    SECTION("a ticket that already started the same job answers that job and spends nothing") {
        Rig rig;
        FileSearchJobStore::JobRow job;
        job.job_id = "job-9";
        job.root = "/srv";
        job.pattern = "*.log";
        job.kinds = "files";
        job.total = 2;
        job.targets_sha256 = std::string(64, 'a');
        rig.precheck_answer = fsj::approval_subject("/srv", "*.log", "files", 2, job.targets_sha256);
        rig.started_answer = job;
        const auto res = rig.post(body);
        CHECK(res->status == 202);
        CHECK(body_of(*res).at("data") == json{{"status", "joined"}, {"job_id", "job-9"}});
        CHECK(rig.calls == std::vector<std::string>{"precheck", "find_started"});
        CHECK(rig.audit.empty()); // a joined answer writes no row

        // A job of the same ticket for another request is not joined.
        Rig other;
        job.root = "/other";
        other.precheck_answer = fsj::approval_subject("/srv", "*.log", "files", 2, job.targets_sha256);
        other.started_answer = job;
        CHECK(other.post(body)->status == 202);
        CHECK(other.calls == std::vector<std::string>{"precheck", "find_started", "spend", "create"});
    }
    SECTION("a lookup that cannot answer is a 503 and nothing is spent") {
        Rig rig;
        rig.started_answer = std::unexpected(std::string("down"));
        const auto res = rig.post(body);
        CHECK(res->status == 503);
        CHECK(rig.calls == std::vector<std::string>{"precheck", "find_started"});
    }
    SECTION("a spend the store cannot answer is a 503 and create is not called") {
        Rig rig;
        rig.spend_answer = std::unexpected(ConsumeError{.kind = ConsumeFailure::kStoreError});
        const auto res = rig.post(body);
        CHECK(res->status == 503);
        CHECK(reason_of(*res) == "approval_unavailable");
        CHECK(rig.calls == std::vector<std::string>{"precheck", "find_started", "spend"});
    }
    SECTION("every other refusal of the spend still reaches create, whose answer is returned") {
        for (const auto kind : {ConsumeFailure::kNotConsumable, ConsumeFailure::kPrecondition,
                                ConsumeFailure::kForeignOrigin, ConsumeFailure::kForeignSubmitter,
                                ConsumeFailure::kExpired}) {
            Rig rig;
            rig.spend_answer = std::unexpected(ConsumeError{.kind = kind});
            rig.create_answer = std::unexpected(std::string("approval_refused"));
            const auto res = rig.post(body);
            INFO(static_cast<int>(kind));
            CHECK(res->status == 403);
            CHECK(reason_of(*res) == "approval_refused");
            CHECK(rig.calls == std::vector<std::string>{"precheck", "find_started", "spend", "create"});
        }
    }
    SECTION("the request-match precondition passes the approved subject and refuses anything else") {
        Rig rig;
        REQUIRE(rig.post(body)->status == 202);
        REQUIRE(rig.precondition);
        Approval row;
        row.definition_id = std::string(fsj::kApprovalDefinitionId);
        row.scope_expression = "subject-1";
        CHECK(rig.precondition(row).has_value());

        Approval other_definition = row;
        other_definition.definition_id = "SECRET-DEFINITION";
        const auto a = rig.precondition(other_definition);
        REQUIRE_FALSE(a.has_value());
        Approval other_subject = row;
        other_subject.scope_expression = "SECRET-SCOPE";
        const auto b = rig.precondition(other_subject);
        REQUIRE_FALSE(b.has_value());
        // The message echoes no field of the row it read.
        for (const auto& message : {a.error(), b.error()}) {
            CHECK(message == "the approval does not match this job request");
            CHECK(message.find("SECRET") == std::string::npos);
        }
    }
}

TEST_CASE("file search job routes: every runner token is answered as the table says",
          "[file_search_job][routes]") {
    for (const auto& r : api::kRefusals) {
        if (r.token == "creator_not_administrator")
            continue; // asks for an approval; its arm is tested above
        Rig rig;
        rig.create_answer = std::unexpected(std::string(r.token));
        INFO(r.token);
        const auto res = rig.post(create_body());
        CHECK(res->status == r.http);
        CHECK(reason_of(*res) == r.token);
        CHECK(has_header(*res, "Retry-After") == r.retryable);
        CHECK(body_of(*res).at("error").at("retry_after_ms").is_null() == !r.retryable);
        CHECK(has_header(*res, "Sec-Audit-Failed") == r.audit_failed);
        CHECK(body_of(*res).at("error").value("permission", std::string()) == r.permission);
    }
    // A token the table does not know is a 500 with no hint.
    Rig rig;
    rig.create_answer = std::unexpected(std::string("something_else"));
    const auto res = rig.post(create_body());
    CHECK(res->status == 500);
    CHECK_FALSE(has_header(*res, "Retry-After"));
    CHECK(body_of(*res).at("error").at("retry_after_ms").is_null());
}

TEST_CASE("file search job routes: cancel answers its result and its refusals",
          "[file_search_job][routes]") {
    Rig rig;
    const auto changed = rig.post(json::object(), kCancelPath);
    CHECK(changed->status == 200);
    CHECK(body_of(*changed).at("data") ==
          json{{"job_id", "job-1"}, {"status", "cancelled"}, {"reason", "cancelled"}, {"changed", true}});
    CHECK(rig.cancels == std::vector<std::string>{"job-1"});

    rig.cancel_answer = FileSearchJobRunner::CancelResult{"complete", "", false};
    const auto unchanged = rig.post(json::object(), kCancelPath);
    CHECK(unchanged->status == 200);
    CHECK(body_of(*unchanged).at("data") ==
          json{{"job_id", "job-1"}, {"status", "complete"}, {"reason", ""}, {"changed", false}});

    rig.cancel_answer = std::unexpected(std::string("not_found"));
    CHECK(rig.post(json::object(), kCancelPath)->status == 404);
    rig.cancel_answer = std::unexpected(std::string("unavailable"));
    const auto unavailable = rig.post(json::object(), kCancelPath);
    CHECK(unavailable->status == 503);
    CHECK(unavailable->get_header_value("Retry-After") == "5");
    rig.cancel_answer = std::unexpected(std::string("audit_unavailable"));
    const auto audit_down = rig.post(json::object(), kCancelPath);
    CHECK(audit_down->status == 503);
    CHECK(audit_down->get_header_value("Sec-Audit-Failed") == "true");
}

TEST_CASE("file search job routes: status answers the job body, and an unknown id and a foreign id "
          "are the same 404",
          "[file_search_job][routes]") {
    Rig rig;
    rig.view_answer->job.job_id = "job-1";
    rig.view_answer->job.status = "running";
    rig.view_answer->devices.in_flight = 3;
    const auto ok = rig.get();
    CHECK(ok->status == 200);
    CHECK(body_of(*ok).at("data").at("status") == "running");
    CHECK(body_of(*ok).at("data").at("devices").at("in_flight") == 3);
    CHECK(rig.audit.empty()); // a read writes no row

    rig.view_answer = std::unexpected(std::string("unavailable"));
    CHECK(rig.get()->status == 503);

    // The ports answer the same token for an id nobody owns and for another creator's id, and the
    // two answers, of the status and of the cancel alike, are byte for byte one.
    rig.view_answer = std::unexpected(std::string("not_found"));
    rig.cancel_answer = std::unexpected(std::string("not_found"));
    const auto unknown = rig.get("/api/v1/file-search/jobs/unknown-id");
    const auto foreign = rig.get("/api/v1/file-search/jobs/foreign-id");
    const auto cancel_unknown = rig.post(json::object(), "/api/v1/file-search/jobs/unknown-id/cancel");
    const auto cancel_foreign = rig.post(json::object(), "/api/v1/file-search/jobs/foreign-id/cancel");
    CHECK(unknown->status == 404);
    CHECK(without_correlation_id(*unknown) == without_correlation_id(*foreign));
    CHECK(without_correlation_id(*unknown) == without_correlation_id(*cancel_unknown));
    CHECK(without_correlation_id(*cancel_unknown) == without_correlation_id(*cancel_foreign));
}

// ── the results route: the pure parts ──────────────────────────────────────

namespace {

FileSearchJobStore::ResultsEntry results_entry(std::string agent_id, int seq = -1, std::string row = {},
                                               std::string reason = {}) {
    FileSearchJobStore::ResultsEntry e;
    e.agent_id = std::move(agent_id);
    e.state = "done";
    e.reason = std::move(reason);
    e.coverage = "complete";
    e.matches = seq >= 0 ? seq + 1 : 0;
    e.seq = seq;
    e.row = std::move(row);
    return e;
}

std::expected<ResultsRequest, std::string> query_of(
    std::initializer_list<std::pair<const std::string, std::string>> params) {
    return api::parse_results_query(model_detail::Params(params));
}

/// The body the route writes for a page: the same dump `results_fit` measures.
std::string results_wire(const std::vector<FileSearchJobStore::ResultsEntry>& entries, std::size_t kept,
                         bool more) {
    return json{{"data", api::results_json("job-1", std::span(entries).first(kept), more)},
                {"meta", {{"api_version", "v1"}}}}
        .dump(-1, ' ', false, json::error_handler_t::replace);
}

} // namespace

TEST_CASE("file search job routes: the results query takes limit 1 to 1000 and one cursor",
          "[file_search_job][routes]") {
    const auto none = query_of({});
    REQUIRE(none);
    CHECK(none->limit == 200);
    CHECK_FALSE(none->after.has_value());
    CHECK(query_of({{"limit", "1"}})->limit == 1);
    CHECK(query_of({{"limit", "1000"}})->limit == 1000);
    for (const char* bad : {"0", "1001", "-1", "1e3", "", "99999999999", " 5", "5 ", "+5", "0x10", "5.0"}) {
        INFO(bad);
        CHECK_FALSE(query_of({{"limit", bad}}));
    }
    CHECK_FALSE(query_of({{"limit", "5"}, {"limit", "6"}}));
    const std::string token = api::encode_results_cursor({"a1", 3});
    CHECK_FALSE(query_of({{"cursor", token}, {"cursor", token}}));
    const auto with_cursor = query_of({{"cursor", token}, {"limit", "7"}});
    REQUIRE(with_cursor);
    CHECK(with_cursor->limit == 7);
    REQUIRE(with_cursor->after.has_value());
    CHECK(with_cursor->after->agent_id == "a1");
    CHECK(with_cursor->after->after_seq == 3);
    CHECK_FALSE(query_of({{"cursor", "nonsense"}}));
}

TEST_CASE("file search job routes: an unknown results query name is refused, echoed cut to 64 bytes",
          "[file_search_job][routes]") {
    const auto refused = query_of({{std::string(100, 'x') + "\nINJECT", "1"}});
    REQUIRE_FALSE(refused);
    CHECK(refused.error().find(std::string(64, 'x')) != std::string::npos);
    CHECK(refused.error().find(std::string(65, 'x')) == std::string::npos);
    CHECK(refused.error().find('\n') == std::string::npos);
    CHECK(refused.error().find("INJECT") == std::string::npos);
}

TEST_CASE("file search job routes: the results cursor codec round-trips and refuses anything else",
          "[file_search_job][routes]") {
    for (const std::string& id : {std::string("a"), std::string(256, 'z'), std::string("a:b")}) {
        for (const int seq : {-1, 0, 7, 49}) {
            const FileSearchJobStore::ResultsCursor c{id, seq};
            const std::string token = api::encode_results_cursor(c);
            INFO(token);
            const auto back = api::decode_results_cursor(token);
            REQUIRE(back.has_value());
            CHECK(back->agent_id == id);
            CHECK(back->after_seq == seq);
        }
    }
    CHECK(api::encode_results_cursor({"a", -1}) == "fr1:0:YQ");
    CHECK(api::encode_results_cursor({"a", 49}) == "fr1:50:YQ");
    using namespace std::string_literals;
    for (const std::string& bad :
         {"fr2:1:YQ"s, "fr1:51:YQ"s, "fr1:-1:YQ"s, "fr1:01:YQ"s, "fr1:1:"s, "fr1:1"s, "fr1::YQ"s, ""s,
          "fr1:1:YR"s,     // not canonical base64 (stray low bits)
          "fr1:1:YQ="s,    // padding
          "fr1:1:YQ:x"s,   // trailing bytes
          "FR1:1:YQ"s,
          "fr1:1:"s + keyset::b64url_encode(std::string(257, 'z')),
          "fr1:1:"s + keyset::b64url_encode("a\0b"s),
          "fr1:0:_w"s, // one 0xFF byte: not valid UTF-8, and it re-encodes to itself
          "fr1:1:"s + std::string(2048, 'A')}) {
        INFO(bad.substr(0, 40));
        CHECK_FALSE(api::decode_results_cursor(bad).has_value());
    }
}

TEST_CASE("file search job routes: results_json groups entries per device and ends with a cursor or null",
          "[file_search_job][routes]") {
    const std::vector<FileSearchJobStore::ResultsEntry> entries{
        results_entry("a1", 0, "r0"), results_entry("a1", 1, "r1"), results_entry("a2"),
        results_entry("a3", 0, "r3")};
    const json last = api::results_json("job-1", entries, false);
    CHECK(last.at("job_id") == "job-1");
    CHECK(last.at("next_cursor").is_null());
    const json& devices = last.at("devices");
    REQUIRE(devices.size() == 3);
    CHECK(devices.at(0).at("agent_id") == "a1");
    CHECK(devices.at(0).at("rows") == json::array({"r0", "r1"}));
    CHECK(devices.at(0).at("matches") == 1); // the device's stored match count
    CHECK(devices.at(1).at("agent_id") == "a2");
    CHECK(devices.at(1).at("rows") == json::array()); // no match row: an empty list, the verdict stays
    CHECK(devices.at(1).at("state") == "done");
    CHECK(devices.at(1).at("coverage") == "complete");
    CHECK(devices.at(2).at("rows") == json::array({"r3"}));

    const json more = api::results_json("job-1", entries, true);
    const auto cursor = api::decode_results_cursor(more.at("next_cursor").get<std::string>());
    REQUIRE(cursor.has_value());
    CHECK(cursor->agent_id == "a3");
    CHECK(cursor->after_seq == 0);

    // A device that has no match row and ends the page resumes after the device itself.
    const std::vector<FileSearchJobStore::ResultsEntry> empty_last{results_entry("a1", 0, "r0"),
                                                                    results_entry("a2")};
    const auto resume =
        api::decode_results_cursor(
            api::results_json("job-1", empty_last, true).at("next_cursor").get<std::string>());
    REQUIRE(resume.has_value());
    CHECK(resume->agent_id == "a2");
    CHECK(resume->after_seq == -1);

    // A page holding no entry has no cursor, whatever `more` says.
    CHECK(api::results_json("job-1", {}, true).at("next_cursor").is_null());
}

TEST_CASE("file search job routes: a page cut by results_fit dumps within the page budget, whatever the text",
          "[file_search_job][routes]") {
    const std::size_t budget = fsj::kResultsPageBytes;
    CHECK(budget == 4194304);
    struct Shape {
        const char* name;
        std::vector<FileSearchJobStore::ResultsEntry> entries;
        std::optional<std::size_t> kept; ///< the count the shape must keep, when it is pinned
    };
    const auto fill = [](std::size_t n, const std::function<FileSearchJobStore::ResultsEntry(int)>& make) {
        std::vector<FileSearchJobStore::ResultsEntry> out;
        for (std::size_t i = 0; i < n; ++i)
            out.push_back(make(static_cast<int>(i)));
        return out;
    };
    const auto device_id = [](int i) { return "agent-" + std::to_string(1000 + i); };
    std::vector<Shape> shapes;
    // A control byte is six bytes on the wire (\u0001): 22 rows of 190,000 of them are 25 MB.
    shapes.push_back({"control bytes", fill(22, [&](int i) {
                          return results_entry(device_id(i), 0, std::string(190000, '\x01'));
                      }),
                      3});
    shapes.push_back({"one maximal row", fill(1, [&](int i) {
                          return results_entry(device_id(i), 0, std::string(196608, '\x01'));
                      }),
                      1});
    shapes.push_back({"many maximal rows", fill(10, [&](int i) {
                          return results_entry(device_id(i), 0, std::string(196608, '\x01'));
                      }),
                      3});
    shapes.push_back({"invalid utf-8", fill(40, [&](int i) {
                          return results_entry(device_id(i), 0, std::string(190000, '\xff'));
                      }),
                      std::nullopt});
    shapes.push_back({"four-byte characters", fill(40, [&](int i) {
                          std::string row;
                          for (int c = 0; c < 45000; ++c)
                              row += "\xF0\x9F\x98\x80";
                          return results_entry(device_id(i), 0, std::move(row));
                      }),
                      std::nullopt});
    shapes.push_back({"devices with no row", fill(1000, [&](int i) {
                          return results_entry(std::string(256, static_cast<char>('a' + i % 26)), -1, {},
                                               std::string(256, '\x01'));
                      }),
                      std::nullopt});
    for (const auto& shape : shapes) {
        INFO(shape.name);
        const std::size_t kept = results_fit(shape.entries, "job-1");
        REQUIRE(kept >= 1);
        REQUIRE(kept <= shape.entries.size());
        if (shape.kept)
            CHECK(kept == *shape.kept);
        // `more` set, so the next cursor is present in the measured body.
        CHECK(results_wire(shape.entries, kept, true).size() <= budget);
    }
}

// ── the results route over fake ports ───────────────────────────────────────

namespace {

double results_count(Rig& rig, const char* result) {
    return rig.metrics.counter("yuzu_file_search_job_results_total", {{"result", result}}).value();
}

} // namespace

TEST_CASE("file search job routes: results is wired by its read gate and its port, or answers 503",
          "[file_search_job][routes]") {
    Rig rig;
    auto no_gate = rig.deps();
    no_gate.fleet_read_fn = nullptr;
    auto no_port = rig.deps();
    no_port.ports.results = nullptr;
    for (const routes::Deps* deps : {&no_gate, &no_port}) {
        TestRouteSink sink;
        routes::register_file_search_job_routes(sink, *deps);
        const auto res = sink.Get(kResultsPath);
        CHECK(res->status == 503);
        CHECK(reason_of(*res) == "unavailable");
        CHECK_FALSE(has_header(*res, "Retry-After"));
    }
    CHECK(rig.calls.empty());
    CHECK(rig.read_asked.empty());
}

TEST_CASE(
    "file search job routes: results asks Response:Read once and hands the gate's device scope "
    "to the port",
    "[file_search_job][routes]") {
    for (const authz::VisibleSet& scope :
         {authz::VisibleSet{std::nullopt}, authz::VisibleSet{{std::string("a1")}},
          authz::deny_all()}) {
        Rig rig;
        rig.read_scope = scope;
        const auto res = rig.get(std::string(kResultsPath) + "?limit=5");
        CHECK(res->status == 200);
        CHECK(rig.read_asked == std::vector<std::string>{"Response:Read"});
        REQUIRE(rig.results_calls.size() == 1);
        const auto& call = rig.results_calls.front();
        CHECK(call.devices == scope);
        CHECK(call.job_id == "job-1");
        CHECK(call.actor == "alice");
        CHECK(call.surface == "rest");
        CHECK(call.request.limit == 5);
        CHECK(call.origin.source_ip == "10.1.2.3");
        CHECK(rig.audit.empty()); // the runner writes the rows; the route writes none
    }
    // A refused gate has written its answer: no port is called, so no job is looked up.
    Rig refused;
    refused.read_admits = false;
    CHECK(refused.get(kResultsPath)->status == 403);
    CHECK(refused.calls.empty());
    CHECK(refused.audit.empty());
}

TEST_CASE(
    "file search job routes: a refused results query is 400, asks no read gate and calls no port",
    "[file_search_job][routes]") {
    const std::string base = kResultsPath;
    for (const std::string& query : {"?limit=0", "?limit=1001", "?limit=x", "?cursor=bad",
                                     "?cursor=fr1:0:_w", "?other=1", "?limit=1&limit=2"}) {
        Rig rig;
        INFO(query);
        const auto res = rig.get(base + query);
        CHECK(res->status == 400);
        CHECK(reason_of(*res) == "invalid_request");
        CHECK(rig.read_asked.empty());
        CHECK(rig.calls.empty());
        CHECK(rig.audit.empty());
        CHECK(results_count(rig, "invalid_request") == 1.0);
    }
    // The cursor of a request reaches the port decoded.
    Rig rig;
    const auto res = rig.get(base + "?cursor=" + api::encode_results_cursor({"a2", 4}));
    CHECK(res->status == 200);
    REQUIRE(rig.results_calls.size() == 1);
    REQUIRE(rig.results_calls.front().request.after.has_value());
    CHECK(rig.results_calls.front().request.after->agent_id == "a2");
    CHECK(rig.results_calls.front().request.after->after_seq == 4);
}

TEST_CASE("file search job routes: every results token is answered as the table says and counted once",
          "[file_search_job][routes]") {
    struct Expect {
        const char* token;
        int status;
        bool retry;
        bool audit_failed;
    };
    for (const Expect& e :
         {Expect{"not_found", 404, false, false}, Expect{"unavailable", 503, true, false},
          Expect{"audit_unavailable", 503, true, true}}) {
        Rig rig;
        rig.results_answer = std::unexpected(std::string(e.token));
        INFO(e.token);
        const auto res = rig.get(kResultsPath);
        CHECK(res->status == e.status);
        CHECK(reason_of(*res) == e.token);
        CHECK(has_header(*res, "Retry-After") == e.retry);
        CHECK(has_header(*res, "Sec-Audit-Failed") == e.audit_failed);
        CHECK_FALSE(body_of(*res).contains("data"));
        CHECK(results_count(rig, e.token) == 1.0);
        CHECK(results_count(rig, "served") == 0.0);
    }
    Rig unavailable;
    unavailable.results_answer = std::unexpected(std::string("unavailable"));
    CHECK(unavailable.get(kResultsPath)->get_header_value("Retry-After") == "5");
}

TEST_CASE("file search job routes: the results counter has three exits and the gate counts nothing",
          "[file_search_job][routes]") {
    {
        Rig rig;
        CHECK(rig.get(kResultsPath)->status == 200);
        CHECK(results_count(rig, "served") == 1.0);
    }
    {
        Rig rig;
        auto deps = rig.deps();
        deps.ports.results = nullptr;
        TestRouteSink sink;
        routes::register_file_search_job_routes(sink, deps);
        CHECK(sink.Get(kResultsPath)->status == 503);
        CHECK(results_count(rig, "unavailable") == 1.0);
    }
    for (const char* refusal : {"unauthenticated", "no_permission", "service_scoped", "engine", "principal"}) {
        Rig rig;
        const std::string_view r = refusal;
        if (r == "unauthenticated")
            rig.authenticated = false;
        else if (r == "no_permission")
            rig.perm_admits = false;
        else if (r == "service_scoped")
            rig.session.token_scope_service = "payments";
        else if (r == "engine") {
            rig.session.principal_kind = "engine";
            rig.session.auth_source = "engine_token";
        } else
            rig.second = token_session("mallory");
        INFO(refusal);
        CHECK(rig.get(kResultsPath)->status != 200);
        for (const char* series :
             {"served", "invalid_request", "unavailable", "not_found", "audit_unavailable"})
            CHECK(results_count(rig, series) == 0.0);
    }
    // No registry wired: nothing to count, and the answer is the same.
    Rig rig;
    auto deps = rig.deps();
    deps.metrics = nullptr;
    TestRouteSink sink;
    routes::register_file_search_job_routes(sink, deps);
    CHECK(sink.Get(kResultsPath)->status == 200);
}

TEST_CASE("file search job routes: results serves stored text as data, never as a token or a 500",
          "[file_search_job][routes]") {
    Rig rig;
    FileSearchJobStore::ResultsPage page;
    page.entries.push_back(
        results_entry("a1", 0, std::string("ab\xff\xfe") + "cd", "audit_unavailable"));
    page.entries.push_back(results_entry("a1", 1, "not_found"));
    page.entries.push_back(results_entry("a2", -1, {}, "not_found"));
    rig.results_answer = page;
    const auto res = rig.get(kResultsPath);
    REQUIRE(res->status == 200);
    const json data = body_of(*res).at("data");
    CHECK(data.at("job_id") == "job-1");
    const json& first = data.at("devices").at(0);
    CHECK(first.at("reason") == "audit_unavailable");
    CHECK(first.at("rows").at(0).get<std::string>() == "ab\xEF\xBF\xBD\xEF\xBF\xBD" "cd");
    CHECK(first.at("rows").at(1) == "not_found");
    CHECK(data.at("devices").at(1).at("reason") == "not_found");
    CHECK(data.at("next_cursor").is_null());
    CHECK(body_of(*res).at("meta").at("api_version") == "v1");
}

TEST_CASE("file search job routes: the four approval-mint tokens are the shared refusal reasons",
          "[file_search_job][routes]") {
    for (const auto reason : ie::kApprovalRefusedReasons)
        CHECK(api::refusal_for(reason).token == reason);
}

namespace {

/// The text of a file of the server's own source directory.
std::string server_source(const char* file) {
#ifndef YUZU_SERVER_SRC_DIR
#error "YUZU_SERVER_SRC_DIR must be injected by tests/meson.build."
#endif
    std::ifstream in(std::filesystem::path(YUZU_SERVER_SRC_DIR) / file, std::ios::binary);
    REQUIRE(in.is_open());
    std::string source{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    REQUIRE(source.size() > 1000);
    return source;
}

} // namespace

TEST_CASE("file search job routes: the route source asks no role, builds no caller and intersects "
          "no visibility",
          "[file_search_job][routes]") {
    for (const char* file : {"file_search_job_routes.cpp", "mcp_file_search_job.cpp"}) {
        INFO(file);
        const std::string source = server_source(file);
        for (const char* forbidden : {"Role::admin", "admin_for", "DispatchCaller{", "filter_to_scope"})
            CHECK(source.find(forbidden) == std::string::npos);
    }
    // The MCP tools mint and spend through `routes::start` and read through the ports alone.
    const std::string tools = server_source("mcp_file_search_job.cpp");
    for (const char* forbidden :
         {"submit_typed", "consume_ticket", "->results(", "FileSearchJobStore", "ApprovalManager"})
        CHECK(tools.find(forbidden) == std::string::npos);
}

// The status route says its job row and device counts are one snapshot. That holds by the SHAPE of
// `get_job_view`: one statement, so one snapshot, which no sequential case can show (a read of two
// statements passes it too). This pins the shape and proves nothing about concurrency.
TEST_CASE("file search job store: get_job_view reads its row and its counts in one statement",
          "[file_search_job][routes]") {
    const std::string source = server_source("file_search_job_store.cpp");
    const std::string head = "FileSearchJobStore::get_job_view(";
    const auto start = source.find(head);
    REQUIRE(start != std::string::npos);
    REQUIRE(source.find(head, start + head.size()) == std::string::npos); // one definition
    const auto end = source.find("\n}\n", start); // a function ends at the first column-0 brace
    REQUIRE(end != std::string::npos);
    const std::string body = source.substr(start, end - start);
    std::size_t statements = 0;
    for (auto at = body.find("pg::exec_params("); at != std::string::npos;
         at = body.find("pg::exec_params(", at + 1))
        ++statements;
    CHECK(statements == 1);
}

// #7815: with one credential per request the second account is refused inside the resolver or the
// gate, before the route's own comparison. The routes still answer and record it the same way.
TEST_CASE("file search job routes: a second account refused by the request pin is 401 "
          "principal_changed with its row",
          "[file_search_job][routes][7815]") {
    const bool at_gate = GENERATE(false, true);
    for (const auto& route : all_routes()) {
        Rig rig;
        rig.pinned = true;
        if (at_gate)
            rig.gate_resolves_other = true;
        else
            rig.second = token_session("mallory");
        INFO(route.name << ", refused at the gate: " << at_gate);
        const auto res = route.call(rig);
        CHECK(res->status == 401);
        CHECK(reason_of(*res) == "principal_changed");
        CHECK(rig.calls.empty());
        REQUIRE(rig.audit.size() == 1);
        CHECK(rig.audit.front().action == route.verb);
        CHECK(rig.audit.front().result == "denied");
        CHECK(rig.audit.front().detail == "reason=principal_changed now=mallory");
        CHECK(rig.audit.front().session == "alice");
    }
}

// The results route asks a second gate, Response:Read: a pin refusal there answers the same way.
TEST_CASE("file search job routes: a second account refused inside the results read gate is 401 "
          "principal_changed with its row",
          "[file_search_job][routes][7815]") {
    Rig rig;
    rig.pinned = true;
    rig.read_gate_resolves_other = true;
    const auto res = rig.get(kResultsPath);
    CHECK(res->status == 401);
    CHECK(reason_of(*res) == "principal_changed");
    CHECK(rig.calls.empty());
    REQUIRE(rig.audit.size() == 1);
    CHECK(rig.audit.front().action == "file_search_job.results");
    CHECK(rig.audit.front().result == "denied");
    CHECK(rig.audit.front().detail == "reason=principal_changed now=mallory");
}

// ── a scope / scope_expression request ──────────────────────────────────────

namespace {

json selector_body(const char* key = "scope", const char* value = "__all__") {
    return json{{"root", "/srv"}, {"pattern", "*.log"}, {key, value}};
}

} // namespace

TEST_CASE("file search job routes: a selector is resolved first, and the resolved ids are what the "
          "job, the approval and the rows count",
          "[file_search_job][routes]") {
    using Calls = std::vector<std::string>;
    const auto after_resolve = [](std::initializer_list<const char*> rest) {
        Calls calls{"caller_unfiltered", "fleet_admin", "resolve"};
        calls.insert(calls.end(), rest.begin(), rest.end());
        return calls;
    };

    SECTION("an administrator: create gets the resolved ids") {
        Rig rig;
        CHECK(rig.post(selector_body())->status == 202);
        CHECK(rig.calls == after_resolve({"create"}));
        REQUIRE(rig.creates.size() == 1);
        CHECK(rig.creates.front().ids == std::vector<std::string>{"b2", "a1"});
        CHECK(rig.creates.front().creator == "alice");
        REQUIRE(rig.selectors.size() == 1);
        CHECK(rig.selectors.front().arm == DispatchArm::Broadcast);
        CHECK(rig.selectors.front().expr == "__all__");
    }
    SECTION("the approval request: judged and minted for the resolved ids") {
        Rig rig;
        rig.create_answer = std::unexpected(std::string("creator_not_administrator"));
        CHECK(rig.post(selector_body())->status == 202);
        CHECK(rig.calls == after_resolve({"create", "precheck", "pending_count_for", "mint"}));
        REQUIRE(rig.audit.size() == 2);
        CHECK(rig.audit[0].detail == "step=approval_mint targets=2 scope=__all__ arm=broadcast");
        CHECK(rig.audit[1].detail == "approval=A1B2C3D4 targets=2 scope=__all__ arm=broadcast");
    }
    SECTION("the spend resolves again before it reads or spends anything") {
        Rig rig;
        auto body = selector_body();
        body["approval_id"] = "ticket-1";
        CHECK(rig.post(body)->status == 202);
        CHECK(rig.calls == after_resolve({"precheck", "find_started", "spend", "create"}));
    }
    SECTION("an empty set goes on to the job's own judgment") {
        Rig rig;
        rig.resolved_answer.ids.clear();
        rig.create_answer = std::unexpected(std::string("empty_targets"));
        const auto res = rig.post(selector_body("scope", "group:none"));
        CHECK(res->status == 400);
        CHECK(reason_of(*res) == "empty_targets");
        REQUIRE(rig.creates.size() == 1);
        CHECK(rig.creates.front().ids.empty());
    }
    SECTION("explicit ids ask none of the three") {
        Rig rig;
        CHECK(rig.post(create_body())->status == 202);
        CHECK(rig.calls == Calls{"create"});
    }
}

TEST_CASE("file search job routes: a selector that cannot be answered, or may not be used, reaches "
          "neither the job nor the approval",
          "[file_search_job][routes]") {
    struct Case {
        const char* name;
        json body;
        std::function<void(Rig&)> arrange;
        int status;
        const char* reason;
        bool resolves; ///< `resolve` was asked
        const char* named; ///< how the denied row names the selector; unused for a fault
    };
    using Status = software_sync::Resolved::Status;
    const auto group = selector_body("scope", "group:g1");
    const auto all = selector_body();
    const auto expr = selector_body("scope_expression", "ostype ==");
    const auto result_set = selector_body("scope_expression", "from_result_set:rs_1");
    const std::vector<Case> cases{
        {"visibility unknown", group, [](Rig& r) { r.unfiltered_answer.reset(); }, 503,
         "unavailable", false, ""},
        {"fleet grant unknown", all, [](Rig& r) { r.fleet_admin_answer.reset(); }, 503,
         "unavailable", false, ""},
        {"all devices by a filtered caller who holds the grant", all,
         [](Rig& r) { r.unfiltered_answer = false; }, 403, "fleet_wide_required", false, "scope=__all__ arm=broadcast"},
        {"all devices without the grant", all, [](Rig& r) { r.fleet_admin_answer = false; }, 403,
         "fleet_wide_required", false, "scope=__all__ arm=broadcast"},
        {"all devices spelled as an expression", selector_body("scope_expression", "__all__"),
         [](Rig& r) { r.fleet_admin_answer = false; }, 403, "fleet_wide_required", false, "scope=__all__ arm=broadcast"},
        {"an expression that does not parse", expr,
         [](Rig& r) { r.resolved_answer.status = Status::InvalidScope; }, 400, "invalid_scope", true, "scope=ostype___ arm=scope"},
        {"a group is never an invalid expression", group,
         [](Rig& r) { r.resolved_answer.status = Status::InvalidScope; }, 503, "unavailable", true, ""},
        {"an aborted read", group, [](Rig& r) { r.resolved_answer.status = Status::Aborted; }, 503,
         "unavailable", true, ""},
        {"an expression whose evaluation may succeed later", result_set,
         [](Rig& r) { r.resolved_answer.status = Status::Aborted; }, 503, "unavailable", true, ""},
        {"a result set that cannot be used", result_set,
         [](Rig& r) {
             r.resolved_answer.status = Status::Aborted;
             r.resolved_answer.abort_permanent = true;
         },
         400, "result_set_unusable", true, "scope=from_result_set:rs_1 arm=scope"},
        {"a list that may be missing devices", all,
         [](Rig& r) { r.resolved_answer.partial_list = true; }, 503, "unavailable", true, ""},
        {"the resolver saw other visibility", group,
         [](Rig& r) { r.resolved_answer.caller_unfiltered = false; }, 503, "unavailable", true, ""}};
    for (const auto& c : cases) {
        for (const char* approval : {"", "ticket-1"}) {
            INFO(c.name << " approval=" << approval);
            Rig rig;
            c.arrange(rig);
            auto body = c.body;
            if (*approval != '\0')
                body["approval_id"] = approval;
            const auto res = rig.post(body);
            CHECK(res->status == c.status);
            CHECK(reason_of(*res) == c.reason);
            CHECK(body_of(*res).at("error").value("permission", std::string()).empty());
            CHECK(rig.selectors.size() == (c.resolves ? 1u : 0u));
            // Nothing past the resolution; a refusal of all devices asks the visibility twice.
            const bool twice = std::string_view(c.reason) == "fleet_wide_required";
            CHECK(rig.calls.size() == (c.resolves || twice ? 3u : 2u));
            CHECK(has_header(*res, "Retry-After") == (c.status == 503));
            // A refusal of the caller's own is one row naming the selector; a fault is none.
            if (c.status == 503) {
                CHECK(rig.audit.empty());
            } else {
                REQUIRE(rig.audit.size() == 1);
                CHECK(rig.audit.front().result == "denied");
                CHECK(rig.audit.front().detail ==
                      std::string("reason=") + c.reason + " " + c.named);
            }
        }
    }
    // A filtered caller may name a group: the resolver confines it.
    Rig rig;
    rig.unfiltered_answer = false;
    rig.fleet_admin_answer = false;
    rig.resolved_answer.caller_unfiltered = false;
    CHECK(rig.post(group)->status == 202);
    REQUIRE(rig.selectors.size() == 1);
    CHECK(rig.selectors.front().arm == DispatchArm::Group);
}

TEST_CASE("file search job routes: every create row of a selector request names the selector, "
          "bounded and neutralised",
          "[file_search_job][routes]") {
    SECTION("the job's own rows get it through the origin") {
        Rig rig;
        CHECK(rig.post(selector_body("scope", "group:g1"))->status == 202);
        REQUIRE(rig.creates.size() == 1);
        CHECK(rig.creates.front().origin.target_selector == "scope=group:g1 arm=group");
        CHECK(rig.post(create_body())->status == 202);
        CHECK(rig.creates.back().origin.target_selector.empty());
    }
    SECTION("an expression longer than a row keeps is cut") {
        Rig rig;
        rig.resolved_answer.status = software_sync::Resolved::Status::InvalidScope;
        const std::string expr(1000, '=');
        CHECK(rig.post(selector_body("scope_expression", expr.c_str()))->status == 400);
        REQUIRE(rig.audit.size() == 1);
        CHECK(rig.audit.front().detail ==
              "reason=invalid_scope scope=" + std::string(128, '_') + "... arm=scope");
    }
    SECTION("the approval rows name it: the request, its outcome, a refused mint and the spend") {
        const auto rows_of = [](Rig& rig, const char* approval) {
            auto body = selector_body();
            if (*approval != '\0')
                body["approval_id"] = approval;
            const auto request = api::parse_create_request(body);
            REQUIRE(request.has_value());
            std::vector<std::string> rows;
            const routes::CreateAudit audit = [&](std::string_view, const std::string& detail) {
                rows.push_back(detail);
                return true;
            };
            (void)routes::start(rig.ports(), &rig.metrics, routes::ApprovalRule::approval_always,
                                *request, rig.session, {}, audit);
            return rows;
        };
        const std::string tail = " scope=__all__ arm=broadcast";
        Rig minted;
        CHECK(rows_of(minted, "") ==
              std::vector<std::string>{"step=approval_mint targets=2" + tail,
                                       "approval=A1B2C3D4 targets=2" + tail});
        Rig capped;
        capped.pending_answer = ie::kSubmitterPendingCap;
        CHECK(rows_of(capped, "") ==
              std::vector<std::string>{std::string("reason=") + ie::kReasonApprovalCapReached + tail});
        Rig spent;
        CHECK(rows_of(spent, "ticket-1") ==
              std::vector<std::string>{"step=approval_spend approval=ticket-1" + tail});
    }
    SECTION("a refusal before an approval is asked for names it too") {
        Rig rig;
        rig.precheck_answer = std::unexpected(std::string("confirmation_required"));
        const auto request = api::parse_create_request(selector_body());
        REQUIRE(request.has_value());
        std::vector<std::string> rows;
        const routes::CreateAudit audit = [&](std::string_view, const std::string& detail) {
            rows.push_back(detail);
            return true;
        };
        CHECK(routes::start(rig.ports(), &rig.metrics, routes::ApprovalRule::approval_always,
                            *request, rig.session, {}, audit)
                  .token == "confirmation_required");
        CHECK(rows == std::vector<std::string>{
                          "reason=confirmation_required targets=2 scope=__all__ arm=broadcast"});
    }
}

TEST_CASE("file search job routes: a create row that does not persist is counted",
          "[file_search_job][routes]") {
    const auto lost = [](Rig& rig) {
        return rig.metrics.counter("yuzu_file_search_job_audit_failed_total").value();
    };
    SECTION("a denied row: the refusal is the same") {
        Rig rig;
        rig.audit_ok = false;
        rig.fleet_admin_answer = false;
        const auto res = rig.post(selector_body());
        CHECK(res->status == 403);
        CHECK(reason_of(*res) == "fleet_wide_required");
        CHECK(lost(rig) == 1.0);
    }
    SECTION("an attempted row: nothing is spent") {
        Rig rig;
        rig.audit_ok = false;
        auto body = create_body();
        body["approval_id"] = "ticket-1";
        CHECK(reason_of(*rig.post(body)) == "audit_unavailable");
        CHECK(rig.spends.empty());
        CHECK(lost(rig) == 1.0);
    }
    SECTION("a row that persists counts nothing") {
        Rig rig;
        rig.fleet_admin_answer = false;
        CHECK(rig.post(selector_body())->status == 403);
        CHECK(lost(rig) == 0.0);
    }
}

TEST_CASE("file search job routes: a refusal of all devices and an empty set are believed only "
          "while the caller's visibility answers the same",
          "[file_search_job][routes]") {
    const std::optional<bool> unread;
    SECTION("all devices") {
        for (const auto& again : {std::optional<bool>{true}, unread}) {
            Rig rig;
            rig.unfiltered_answer = false;
            rig.unfiltered_again = again;
            const auto res = rig.post(selector_body());
            CHECK(res->status == 503);
            CHECK(reason_of(*res) == "unavailable");
            CHECK(rig.selectors.empty());
            CHECK(rig.audit.empty());
        }
    }
    SECTION("an empty set") {
        for (const auto& again : {std::optional<bool>{false}, unread}) {
            Rig rig;
            rig.resolved_answer.ids.clear();
            rig.unfiltered_again = again;
            const auto res = rig.post(selector_body("scope", "group:g1"));
            CHECK(res->status == 503);
            CHECK(reason_of(*res) == "unavailable");
            CHECK(rig.creates.empty());
            CHECK(rig.audit.empty());
        }
    }
}

TEST_CASE("file search job routes: a visibility read that fails inside the resolution is "
          "unavailable for a confined caller and never an empty set",
          "[file_search_job][routes]") {
    // The caller's visibility answers `confined` both times it is asked; the read the resolver
    // intersects with failed. The resolver's own answer to that goes to the route.
    Rig rig;
    rig.unfiltered_answer = false;
    rig.fleet_admin_answer = false;
    software_sync::Expansion ex;
    ex.group_members = [](const std::string&) {
        return std::optional<std::vector<std::string>>{{"a1"}};
    };
    rig.resolved_answer = software_sync::resolve_targets({DispatchArm::Group, "group:g1"},
                                                         authz::deny_all(), ex, true);
    const auto res = rig.post(selector_body("scope", "group:g1"));
    CHECK(res->status == 503);
    CHECK(reason_of(*res) == "unavailable");
    CHECK(rig.calls == std::vector<std::string>{"caller_unfiltered", "fleet_admin", "resolve"});
    CHECK(rig.audit.empty()); // no denied row: the fault is the server's
}
