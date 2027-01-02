// The call sequences of the four MCP file search job tools (mcp_file_search_job.hpp) over fake
// ports: no database, no socket and no real process.

#include "file_search_job_api.hpp"
#include "file_search_job_rules.hpp"
#include "instruction_execute.hpp"
#include "mcp_file_search_job.hpp"
#include "mcp_jsonrpc.hpp"
#include "openapi_body_check.hpp"
#include "openapi_spec_access.hpp"

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <cstddef>
#include <expected>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace api = yuzu::server::file_search_job_api;
namespace auth = yuzu::server::auth;
namespace authz = yuzu::server::authz;
namespace fsj = yuzu::server::file_search_job;
namespace ie = yuzu::server::instruction_execute;
namespace mcp = yuzu::server::mcp;
namespace oa = yuzu::test::openapi;
namespace routes = yuzu::server::file_search_job_routes;
namespace software_sync = yuzu::server::software_sync;
namespace tools = yuzu::server::mcp::file_search_job_tools;
using nlohmann::json;
using yuzu::server::AuditEvent;
using yuzu::server::ConsumeError;
using yuzu::server::ConsumeFailure;
using yuzu::server::ConsumePrecondition;
using yuzu::server::FileSearchJobRunner;
using yuzu::server::FileSearchJobStore;
using yuzu::server::ResultsRequest;
using yuzu::server::StoreReadError;
using yuzu::server::SubmitError;
using yuzu::server::SubmitFailure;

namespace {

constexpr const char* kTicket = "A1B2C3D4E5F6G7H8";

json create_args() {
    return json{{"root", "/srv"}, {"pattern", "*.log"}, {"agent_ids", json::array({"a1", "a2"})}};
}
json job_args(const std::string& id = "job-1") { return json{{"job_id", id}}; }

auth::Session session_of(const std::string& name, const std::string& tier) {
    auth::Session s;
    s.username = name;
    s.role = auth::Role::user;
    s.auth_source = "api_token";
    s.mcp_tier = tier;
    return s;
}

struct Row {
    std::string action;
    std::string result;
    std::string target_id;
    std::string detail;
};

/// The four sequences over recording fakes.
struct Rig {
    auth::Session session = session_of("alice", "operator");
    std::optional<auth::Session> second; ///< the second resolution; unset = the same session
    bool resolves = true;                ///< false: the second resolution answers nothing
    bool perm_admits = true;
    std::optional<bool> unfiltered_answer{true};
    std::optional<bool> fleet_admin_answer{true};
    software_sync::Resolved resolved_answer{.status = software_sync::Resolved::Status::Ok,
                                            .caller_unfiltered = true,
                                            .ids = {"b2", "a1"}};
    std::vector<software_sync::Selector> selectors; ///< what `resolve` was asked
    int gate_asks = 0;       ///< how many times the Response:Read gate was asked
    bool read_admits = true; ///< its answer
    std::vector<Row> rows;
    bool audit_ok = true;
    std::string audit_fails_on; ///< a row of this result does not persist (empty: none)
    yuzu::MetricsRegistry metrics;
    httplib::Request request;

    std::expected<std::string, std::string> precheck_answer{std::string("subject-1")};
    std::expected<std::string, std::string> create_answer{std::string("job-1")};
    std::expected<std::optional<FileSearchJobStore::JobRow>, std::string> started_answer{std::nullopt};
    std::expected<void, ConsumeError> spend_answer{};
    std::expected<int, StoreReadError> pending_answer{0};
    std::expected<std::string, SubmitError> mint_answer{std::string(kTicket)};
    std::expected<FileSearchJobRunner::CancelResult, std::string> cancel_answer{
        FileSearchJobRunner::CancelResult{"cancelled", "cancelled", true}};
    std::expected<FileSearchJobStore::JobView, std::string> view_answer{FileSearchJobStore::JobView{}};
    std::expected<FileSearchJobStore::ResultsPage, std::string> results_answer{
        FileSearchJobStore::ResultsPage{}};
    authz::VisibleSet read_scope{std::nullopt}; ///< the gate's device scope; nullopt = all

    std::vector<std::string> calls; ///< port names, in call order
    struct CreateCall {
        FileSearchJobRunner::JobSpec spec;
        std::vector<std::string> ids;
        bool confirm;
        std::string creator;
        std::string approval_id;
        FileSearchJobRunner::Origin origin;
    };
    std::vector<CreateCall> creates;
    std::vector<std::string> actors; ///< the actor of each view and cancel
    struct ResultsCall {
        std::string job_id;
        std::string actor;
        ResultsRequest request;
        authz::VisibleSet devices;
        std::string surface;
    };
    std::vector<ResultsCall> results_calls;

    tools::Deps deps() {
        tools::Deps d;
        d.metrics = &metrics;
        d.audit_as_session = [this](const httplib::Request&, const auth::Session&, const std::string&,
                                    const std::string& action, const std::string& result,
                                    const std::string&, const std::string& id,
                                    const std::string& detail) {
            rows.push_back({action, result, id, detail});
            return audit_ok && result != audit_fails_on;
        };
        d.event_for_session = [](const httplib::Request&, const auth::Session&, const std::string&,
                                 const std::string&, const std::string&, const std::string&,
                                 const std::string&) {
            AuditEvent ev;
            ev.source_ip = "10.1.2.3";
            ev.session_id = "corr-1";
            return ev;
        };
        d.ports.precheck = [this](const FileSearchJobRunner::JobSpec&, const std::vector<std::string>&,
                                  bool, const std::string&) {
            calls.push_back("precheck");
            return precheck_answer;
        };
        d.ports.create = [this](const FileSearchJobRunner::JobSpec& spec,
                                const std::vector<std::string>& ids, bool confirm,
                                const std::string& creator, const std::string& approval_id,
                                const FileSearchJobRunner::Origin& origin) {
            calls.push_back("create");
            creates.push_back({spec, ids, confirm, creator, approval_id, origin});
            return create_answer;
        };
        d.ports.find_started = [this](const std::string&, const std::string&) {
            calls.push_back("find_started");
            return started_answer;
        };
        d.ports.spend = [this](const std::string&, const std::string&, const ConsumePrecondition&) {
            calls.push_back("spend");
            return spend_answer;
        };
        d.ports.pending_count_for = [this](const std::string&) {
            calls.push_back("pending_count_for");
            return pending_answer;
        };
        d.ports.mint = [this](const std::string&, const std::string&) {
            calls.push_back("mint");
            return mint_answer;
        };
        d.ports.caller_unfiltered = [this](const auth::Session&) {
            calls.push_back("caller_unfiltered");
            return unfiltered_answer;
        };
        d.ports.fleet_admin = [this](const auth::Session&) {
            calls.push_back("fleet_admin");
            return fleet_admin_answer;
        };
        d.ports.resolve = [this](const auth::Session&, const software_sync::Selector& selector) {
            calls.push_back("resolve");
            selectors.push_back(selector);
            return resolved_answer;
        };
        d.ports.view = [this](const std::string&, const std::string& actor) {
            calls.push_back("view");
            actors.push_back(actor);
            return view_answer;
        };
        d.ports.cancel = [this](const std::string&, const std::string& actor,
                                const FileSearchJobRunner::Origin&) {
            calls.push_back("cancel");
            actors.push_back(actor);
            return cancel_answer;
        };
        d.ports.results = [this](const std::string& id, const std::string& actor,
                                 const authz::VisibleSet& devices, const ResultsRequest& rq,
                                 std::string_view surface, const FileSearchJobRunner::Origin&) {
            calls.push_back("results");
            results_calls.push_back({id, actor, rq, devices, std::string(surface)});
            return results_answer;
        };
        return d;
    }

    tools::Caller caller() {
        return {.request = request,
                .session = session,
                .tier = session.mcp_tier,
                .perm = [this](const std::string&, const std::string&) { return perm_admits; },
                .resolve_again = [this]() -> std::optional<auth::Session> {
                    if (!resolves)
                        return std::nullopt;
                    return second ? *second : session;
                },
                .response_scope = [this]() -> authz::FleetReadGate {
                    ++gate_asks;
                    if (!read_admits)
                        return {};
                    return {.admitted = true, .scope = read_scope, .session = session};
                }};
    }

    using Sequence = std::optional<tools::Answer> (*)(const tools::Deps&, const tools::Caller&,
                                                      const json&);
    std::optional<tools::Answer> run(Sequence sequence, const json& args) {
        return sequence(deps(), caller(), args);
    }

    double refused(const char* reason) {
        return metrics.counter(ie::kApprovalRefusedMetric, {{"reason", reason}}).value();
    }
    double counted(const char* result) {
        return metrics.counter("yuzu_file_search_job_results_total", {{"result", result}}).value();
    }
};

struct Tool {
    const char* name;
    Rig::Sequence sequence;
    json args;
    const char* verb;
};
std::vector<Tool> all_tools() {
    return {{"create", &tools::create, create_args(), "file_search_job.create"},
            {"status", &tools::status, job_args(), "file_search_job.view"},
            {"results", &tools::results, job_args(), "file_search_job.results"},
            {"cancel", &tools::cancel, job_args(), "file_search_job.cancel"}};
}

/// `openapi_body_check.hpp` takes one type name per schema: spell `["x","null"]` as nullable x.
void nullable_form(json& node) {
    if (node.is_object()) {
        if (const auto type = node.find("type"); type != node.end() && type->is_array()) {
            const json one = (*type)[0];
            node["type"] = one;
            node["nullable"] = true;
        }
        for (auto& item : node.items())
            nullable_form(item.value());
    } else if (node.is_array()) {
        for (auto& item : node)
            nullable_form(item);
    }
}

/// The `data` schema the twin route's OpenAPI operation declares.
std::vector<std::string> data_violations(const std::string& path, const std::string& method,
                                         const std::string& status, const json& data) {
    json spec = json::parse(yuzu::server::openapi_spec_json());
    nullable_form(spec);
    const json& schema = spec.at("paths").at(path).at(method).at("responses").at(status).at(
        "content").at("application/json").at("schema").at("properties").at("data");
    return oa::body_violations(spec, schema, data);
}

FileSearchJobStore::ResultsEntry entry(std::string agent, std::string reason, std::string row,
                                       int seq) {
    FileSearchJobStore::ResultsEntry e;
    e.agent_id = std::move(agent);
    e.state = "done";
    e.reason = std::move(reason);
    e.coverage = "complete";
    e.matches = 1;
    e.seq = seq;
    e.row = std::move(row);
    return e;
}

using Calls = std::vector<std::string>;

} // namespace

TEST_CASE("mcp file search job: at operator tier the runner decides who needs an approval",
          "[mcp][file_search_job]") {
    Rig rig;
    SECTION("an administrator's own job starts, with the whole request and the origin") {
        auto args = create_args();
        args["confirm"] = true;
        args["kinds"] = "files";
        const auto out = rig.run(&tools::create, args);
        REQUIRE(out.has_value());
        CHECK(out->ok);
        CHECK(out->data == json{{"status", "started"}, {"job_id", "job-1"}});
        CHECK(rig.calls == Calls{"create"});
        const auto& made = rig.creates.at(0);
        CHECK(made.spec.root == "/srv");
        CHECK(made.spec.pattern == "*.log");
        CHECK(made.spec.kinds == "files");
        CHECK(made.ids == Calls{"a1", "a2"});
        CHECK(made.confirm);
        CHECK(made.creator == "alice");
        CHECK(made.approval_id.empty());
        CHECK(made.origin.source_ip == "10.1.2.3");
        CHECK(made.origin.session_id == "corr-1");
        CHECK(made.origin.principal_role == "user");
    }
    SECTION("a creator who is not an administrator is asked for an approval") {
        rig.create_answer = std::unexpected(std::string("creator_not_administrator"));
        const auto out = rig.run(&tools::create, create_args());
        REQUIRE(out.has_value());
        CHECK(out->data == json{{"status", "pending_approval"}, {"approval_id", kTicket}});
        CHECK(rig.calls == Calls{"create", "precheck", "pending_count_for", "mint"});
    }
    SECTION("a recall with the id spends it and starts the job") {
        auto args = create_args();
        args["approval_id"] = kTicket;
        const auto out = rig.run(&tools::create, args);
        REQUIRE(out.has_value());
        CHECK(out->data == json{{"status", "started"}, {"job_id", "job-1"}});
        CHECK(rig.calls == Calls{"precheck", "find_started", "spend", "create"});
        CHECK(rig.creates.at(0).approval_id == kTicket);
    }
    SECTION("a recall of an id that already started a job joins it, as a success") {
        FileSearchJobStore::JobRow job;
        job.job_id = "job-9";
        job.root = "/srv";
        job.pattern = "*.log";
        job.total = 2;
        rig.precheck_answer = fsj::approval_subject("/srv", "*.log", "", 2, "");
        rig.started_answer = std::optional{job};
        auto args = create_args();
        args["approval_id"] = kTicket;
        const auto out = rig.run(&tools::create, args);
        REQUIRE(out.has_value());
        CHECK(out->ok);
        CHECK(out->data == json{{"status", "joined"}, {"job_id", "job-9"}});
        CHECK(rig.calls == Calls{"precheck", "find_started"});
    }
}

TEST_CASE("mcp file search job: at supervised tier a create takes the job's own one approval",
          "[mcp][file_search_job]") {
    Rig rig;
    rig.session = session_of("alice", "supervised");
    SECTION("an administrator is asked too, and create is never called") {
        const auto out = rig.run(&tools::create, create_args());
        REQUIRE(out.has_value());
        CHECK(out->data == json{{"status", "pending_approval"}, {"approval_id", kTicket}});
        CHECK(rig.calls == Calls{"precheck", "pending_count_for", "mint"});
        CHECK(rig.creates.empty());
    }
    SECTION("an id the runner will not use is approval_refused and mints nothing") {
        rig.spend_answer = std::unexpected(ConsumeError{.kind = ConsumeFailure::kNotConsumable});
        rig.create_answer = std::unexpected(std::string("approval_refused"));
        auto args = create_args();
        args["approval_id"] = "bogus";
        const auto out = rig.run(&tools::create, args);
        REQUIRE(out.has_value());
        CHECK_FALSE(out->ok);
        CHECK(out->reason == "approval_refused");
        CHECK(out->code == mcp::kPermissionDenied);
        CHECK(rig.calls == Calls{"precheck", "find_started", "spend", "create"});
        CHECK(rig.refused("approval_refused") == 0.0); // the counter is the mint's refusals only
    }
    SECTION("a full per-account bound is counted and mints nothing") {
        rig.pending_answer = ie::kSubmitterPendingCap;
        const auto out = rig.run(&tools::create, create_args());
        REQUIRE(out.has_value());
        CHECK(out->reason == "approval_cap_reached");
        CHECK(out->code == mcp::kTierDenied); // as every other tool that mints an approval
        CHECK(out->retry_after_ms == -1);
        CHECK(rig.refused("approval_cap_reached") == 1.0);
        CHECK(rig.calls == Calls{"precheck", "pending_count_for"});
    }
}

TEST_CASE("mcp file search job: a selector is resolved first, then takes the id sequence",
          "[mcp][file_search_job]") {
    Rig rig;
    const json args{{"root", "/srv"}, {"pattern", "*.log"}, {"scope", "__all__"}};
    SECTION("at operator tier create gets the resolved ids and the selector") {
        const auto out = rig.run(&tools::create, args);
        REQUIRE(out.has_value());
        CHECK(out->data == json{{"status", "started"}, {"job_id", "job-1"}});
        CHECK(rig.calls == Calls{"caller_unfiltered", "fleet_admin", "resolve", "create"});
        CHECK(rig.creates.at(0).ids == Calls{"b2", "a1"});
        CHECK(rig.creates.at(0).origin.target_selector == "scope=__all__ arm=broadcast");
    }
    SECTION("at supervised tier the approval is minted for the resolved ids") {
        rig.session = session_of("alice", "supervised");
        const auto out = rig.run(&tools::create, args);
        REQUIRE(out.has_value());
        CHECK(out->data == json{{"status", "pending_approval"}, {"approval_id", kTicket}});
        CHECK(rig.calls == Calls{"caller_unfiltered", "fleet_admin", "resolve", "precheck",
                                 "pending_count_for", "mint"});
        REQUIRE(rig.rows.size() == 2);
        CHECK(rig.rows[0].detail == "step=approval_mint targets=2 scope=__all__ arm=broadcast");
        CHECK(rig.rows[1].detail.ends_with(" targets=2 scope=__all__ arm=broadcast"));
    }
    SECTION("a refusal of the selector is permission denied and one row naming it") {
        rig.fleet_admin_answer = false;
        const auto out = rig.run(&tools::create, args);
        REQUIRE(out.has_value());
        CHECK_FALSE(out->ok);
        CHECK(out->code == mcp::kPermissionDenied);
        CHECK(out->reason == "fleet_wide_required");
        CHECK(out->retry_after_ms == -1);
        CHECK(rig.calls == Calls{"caller_unfiltered", "fleet_admin", "caller_unfiltered"});
        REQUIRE(rig.rows.size() == 1);
        CHECK(rig.rows[0].result == "denied");
        CHECK(rig.rows[0].detail == "reason=fleet_wide_required scope=__all__ arm=broadcast");
    }
    SECTION("none, or two, of the three ways of naming devices calls no port") {
        auto both = args;
        both["agent_ids"] = json::array({"a1"});
        for (const json& bad : {both, json{{"root", "/srv"}, {"pattern", "*.log"}}}) {
            const auto out = rig.run(&tools::create, bad);
            REQUIRE(out.has_value());
            CHECK(out->code == mcp::kInvalidParams);
            CHECK(out->message == "supply exactly one of agent_ids, scope or scope_expression");
        }
        CHECK(rig.calls.empty());
    }
}

TEST_CASE("mcp file search job: a precheck refusal mints nothing at either tier",
          "[mcp][file_search_job]") {
    for (const char* tier : {"operator", "supervised"}) {
        INFO(tier);
        Rig rig;
        rig.session = session_of("alice", tier);
        rig.precheck_answer = std::unexpected(std::string("file_retrieval_read_required"));
        rig.create_answer = std::unexpected(std::string("file_retrieval_read_required"));
        const auto out = rig.run(&tools::create, create_args());
        REQUIRE(out.has_value());
        CHECK_FALSE(out->ok);
        CHECK(out->code == mcp::kPermissionDenied);
        CHECK(out->reason == "file_retrieval_read_required");
        CHECK(out->retry_after_ms == -1);
        CHECK(std::ranges::count(rig.calls, std::string("mint")) == 0);
        // At operator tier `create` refuses and writes its own row; at supervised tier it is never
        // called and the one `denied` row is written here.
        if (std::string_view(tier) == "supervised") {
            REQUIRE(rig.rows.size() == 1);
            CHECK(rig.rows.front().result == "denied");
            CHECK(rig.rows.front().action == "file_search_job.create");
        } else {
            CHECK(rig.rows.empty());
        }
    }
}

TEST_CASE("mcp file search job: an engine session is refused on all four before any port",
          "[mcp][file_search_job]") {
    for (const Tool& tool : all_tools()) {
        INFO(tool.name);
        Rig rig;
        rig.session = session_of("engine:vuln", "supervised");
        rig.session.auth_source = "engine_token";
        rig.session.principal_kind = "engine";
        REQUIRE(rig.session.is_engine());
        const auto out = rig.run(tool.sequence, tool.args);
        REQUIRE(out.has_value());
        CHECK_FALSE(out->ok);
        CHECK(out->code == mcp::kPermissionDenied);
        CHECK(out->reason == "engine_session_denied");
        CHECK(rig.calls.empty());
        REQUIRE(rig.rows.size() == 1);
        CHECK(rig.rows.front().action == tool.verb);
        CHECK(rig.rows.front().result == "denied");
        CHECK(rig.rows.front().detail == "engine_session_denied");
    }
}

TEST_CASE("mcp file search job: the readonly tier is refused on all four before any port",
          "[mcp][file_search_job]") {
    for (const Tool& tool : all_tools()) {
        INFO(tool.name);
        Rig rig;
        rig.session = session_of("alice", "readonly");
        const auto out = rig.run(tool.sequence, tool.args);
        REQUIRE(out.has_value());
        CHECK_FALSE(out->ok);
        CHECK(out->code == mcp::kTierDenied);
        CHECK(rig.calls.empty());
        CHECK(rig.rows.empty());
    }
}

TEST_CASE("mcp file search job: a refused permission or a second principal reaches no port",
          "[mcp][file_search_job]") {
    for (const Tool& tool : all_tools()) {
        INFO(tool.name);
        {
            Rig rig;
            rig.perm_admits = false;
            CHECK_FALSE(rig.run(tool.sequence, tool.args).has_value()); // perm wrote the answer
            CHECK(rig.calls.empty());
        }
        {
            Rig rig;
            rig.resolves = false;
            CHECK_FALSE(rig.run(tool.sequence, tool.args).has_value());
            CHECK(rig.calls.empty());
        }
        {
            Rig rig;
            rig.second = session_of("mallory", "operator");
            const auto out = rig.run(tool.sequence, tool.args);
            REQUIRE(out.has_value());
            CHECK(out->reason == "principal_changed");
            CHECK(out->code == mcp::kPermissionDenied);
            CHECK(rig.calls.empty());
            REQUIRE(rig.rows.size() == 1);
            CHECK(rig.rows.front().action == tool.verb);
            CHECK(rig.rows.front().detail == "reason=principal_changed now=mallory");
        }
    }
}

TEST_CASE("mcp file search job: an unwired dependency is an internal error with no retry hint",
          "[mcp][file_search_job]") {
    using Break = std::function<void(tools::Deps&, tools::Caller&)>;
    const std::vector<std::pair<std::string, Break>> common{
        {"audit", [](tools::Deps& d, tools::Caller&) { d.audit_as_session = nullptr; }},
        {"event", [](tools::Deps& d, tools::Caller&) { d.event_for_session = nullptr; }},
        {"perm", [](tools::Deps&, tools::Caller& c) { c.perm = nullptr; }},
        {"second", [](tools::Deps&, tools::Caller& c) { c.resolve_again = nullptr; }}};
    const std::vector<std::vector<std::pair<std::string, Break>>> ports{
        {{"precheck", [](tools::Deps& d, tools::Caller&) { d.ports.precheck = nullptr; }},
         {"caller_unfiltered",
          [](tools::Deps& d, tools::Caller&) { d.ports.caller_unfiltered = nullptr; }},
         {"fleet_admin", [](tools::Deps& d, tools::Caller&) { d.ports.fleet_admin = nullptr; }},
         {"resolve", [](tools::Deps& d, tools::Caller&) { d.ports.resolve = nullptr; }},
         {"create", [](tools::Deps& d, tools::Caller&) { d.ports.create = nullptr; }},
         {"find_started", [](tools::Deps& d, tools::Caller&) { d.ports.find_started = nullptr; }},
         {"spend", [](tools::Deps& d, tools::Caller&) { d.ports.spend = nullptr; }},
         {"pending", [](tools::Deps& d, tools::Caller&) { d.ports.pending_count_for = nullptr; }},
         {"mint", [](tools::Deps& d, tools::Caller&) { d.ports.mint = nullptr; }}},
        {{"view", [](tools::Deps& d, tools::Caller&) { d.ports.view = nullptr; }}},
        {{"results", [](tools::Deps& d, tools::Caller&) { d.ports.results = nullptr; }},
         {"read gate", [](tools::Deps&, tools::Caller& c) { c.response_scope = nullptr; }}},
        {{"cancel", [](tools::Deps& d, tools::Caller&) { d.ports.cancel = nullptr; }}}};
    const auto tool_list = all_tools();
    for (std::size_t i = 0; i < tool_list.size(); ++i) {
        auto breaks = common;
        breaks.insert(breaks.end(), ports[i].begin(), ports[i].end());
        for (const auto& [what, break_it] : breaks) {
            INFO(tool_list[i].name << " without " << what);
            Rig rig;
            auto deps = rig.deps();
            auto caller = rig.caller();
            break_it(deps, caller);
            const auto out = tool_list[i].sequence(deps, caller, tool_list[i].args);
            REQUIRE(out.has_value());
            CHECK_FALSE(out->ok);
            CHECK(out->code == mcp::kInternalError);
            CHECK(out->reason == "unavailable");
            CHECK(out->retry_after_ms == -1);
            CHECK(rig.calls.empty());
        }
    }
}

TEST_CASE("mcp file search job: every refusal token is answered as the table says",
          "[mcp][file_search_job]") {
    CHECK(tools::rpc_code_for(400) == mcp::kInvalidParams);
    CHECK(tools::rpc_code_for(404) == mcp::kInvalidParams);
    CHECK(tools::rpc_code_for(403) == mcp::kPermissionDenied);
    CHECK(tools::rpc_code_for(429) == mcp::kTierDenied);
    CHECK(tools::rpc_code_for(500) == mcp::kInternalError);
    CHECK(tools::rpc_code_for(503) == mcp::kInternalError);
    for (const api::Refusal& r : api::kRefusals) {
        INFO(r.token);
        Rig rig;
        rig.view_answer = std::unexpected(std::string(r.token));
        const auto out = rig.run(&tools::status, job_args());
        REQUIRE(out.has_value());
        CHECK_FALSE(out->ok);
        CHECK(out->code == tools::rpc_code_for(r.http));
        CHECK(out->reason == r.token);
        CHECK(out->message == r.message);
        CHECK(out->retry_after_ms == (r.retryable ? api::kRetryAfterMs : -1));
        CHECK(out->audit_ok == !r.audit_failed);
    }
}

TEST_CASE("mcp file search job: a row that does not persist mints and spends nothing, and a lost "
          "outcome row is carried",
          "[mcp][file_search_job]") {
    SECTION("the attempt before the mint") {
        Rig rig;
        rig.session = session_of("alice", "supervised");
        rig.audit_fails_on = "attempted";
        const auto out = rig.run(&tools::create, create_args());
        REQUIRE(out.has_value());
        CHECK(out->reason == "audit_unavailable");
        CHECK_FALSE(out->audit_ok);
        CHECK(rig.calls == Calls{"precheck", "pending_count_for"});
    }
    SECTION("the attempt before the spend") {
        Rig rig;
        rig.audit_ok = false;
        auto args = create_args();
        args["approval_id"] = kTicket;
        const auto out = rig.run(&tools::create, args);
        REQUIRE(out.has_value());
        CHECK(out->reason == "audit_unavailable");
        CHECK(rig.calls == Calls{"precheck", "find_started"});
    }
    SECTION("the results page is not served without its read row") {
        Rig rig;
        rig.results_answer = std::unexpected(std::string("audit_unavailable"));
        const auto out = rig.run(&tools::results, job_args());
        REQUIRE(out.has_value());
        CHECK_FALSE(out->ok);
        CHECK_FALSE(out->audit_ok);
        CHECK(out->data.is_null());
    }
    SECTION("the outcome row of a mint") {
        Rig rig;
        rig.session = session_of("alice", "supervised");
        rig.audit_fails_on = "pending";
        const auto out = rig.run(&tools::create, create_args());
        REQUIRE(out.has_value());
        CHECK(out->ok);
        CHECK_FALSE(out->audit_ok);
    }
}

TEST_CASE("mcp file search job: arguments are checked strictly and a refusal calls no port",
          "[mcp][file_search_job]") {
    const auto refused = [](Rig::Sequence sequence, const json& args) {
        Rig rig;
        const auto out = rig.run(sequence, args);
        REQUIRE(out.has_value());
        CHECK_FALSE(out->ok);
        CHECK(out->code == mcp::kInvalidParams);
        CHECK(out->reason == "invalid_request");
        CHECK(rig.calls.empty());
        CHECK(rig.rows.empty());
        return out->message;
    };
    const auto with = [](json args, const char* key, json value) {
        args[key] = std::move(value);
        return args;
    };
    CHECK(refused(&tools::create, with(create_args(), "confirm", "true")) ==
          "confirm must be a JSON boolean");
    CHECK(refused(&tools::create, with(create_args(), "group", "g1")) ==
          "unknown request field group");
    CHECK(refused(&tools::create, with(create_args(), "scope", "__all__")) ==
          "supply exactly one of agent_ids, scope or scope_expression");
    refused(&tools::create,
            with(create_args(), "agent_ids", std::vector<std::string>(api::kMaxJobTargets + 1, "a")));
    refused(&tools::create, with(create_args(), "root", std::string("/srv/\xff")));
    refused(&tools::create, json::array());

    const std::string too_long(129, 'a');
    for (const auto sequence : {&tools::status, &tools::results, &tools::cancel}) {
        refused(sequence, json::object());
        refused(sequence, job_args(too_long));
        refused(sequence, job_args("job\x7f"));
        refused(sequence, job_args("job-1\xff"));
        refused(sequence, json{{"job_id", 7}});
        refused(sequence, with(job_args(), "agent_id", "a1"));
    }
    for (const json& limit : {json(0), json(1001), json("10"), json(1.5), json(true)})
        CHECK(refused(&tools::results, with(job_args(), "limit", limit)) ==
              "limit must be a whole number from 1 to 1000");
    refused(&tools::results, with(job_args(), "cursor", "not-a-cursor"));
    refused(&tools::results, with(job_args(), "cursor", 5));
}

TEST_CASE("mcp file search job: an id the routes accept reaches the port, which answers it",
          "[mcp][file_search_job]") {
    // `__all__` is a job id like any other, as on the REST route: it names no fan-out.
    Rig rig;
    rig.view_answer = std::unexpected(std::string("not_found"));
    const auto out = rig.run(&tools::status, job_args("__all__"));
    REQUIRE(out.has_value());
    CHECK(out->reason == "not_found");
    CHECK(rig.calls == Calls{"view"});
}

TEST_CASE("mcp file search job: status and cancel ask as the session and answer as the routes do",
          "[mcp][file_search_job]") {
    Rig rig;
    rig.session = session_of("mallory", "operator");
    rig.view_answer = std::unexpected(std::string("not_found"));
    rig.cancel_answer = std::unexpected(std::string("not_found"));
    const auto viewed = rig.run(&tools::status, job_args());
    const auto cancelled = rig.run(&tools::cancel, job_args());
    REQUIRE(viewed.has_value());
    REQUIRE(cancelled.has_value());
    CHECK(viewed->reason == "not_found");
    CHECK(viewed->code == mcp::kInvalidParams);
    CHECK(cancelled->message == viewed->message);
    CHECK(cancelled->code == viewed->code);
    CHECK(rig.actors == Calls{"mallory", "mallory"});

    Rig ok;
    const auto done = ok.run(&tools::cancel, job_args());
    REQUIRE(done.has_value());
    CHECK(done->data == json{{"job_id", "job-1"},
                             {"status", "cancelled"},
                             {"reason", "cancelled"},
                             {"changed", true}});
}

TEST_CASE(
    "mcp file search job: results asks Response:Read once and reads the MCP page in its scope",
    "[mcp][file_search_job]") {
    Rig rig;
    // Device text is data: a bidirectional override, a NUL and bytes that are not UTF-8.
    const std::string text = std::string("a\xe2\x80\xae") + '\0' + "\xff";
    rig.results_answer = FileSearchJobStore::ResultsPage{{entry("a1", text, text, 0)}, true};
    rig.read_scope = authz::VisibleSet{{std::string("a1")}};
    const auto out = rig.run(&tools::results, job_args());
    REQUIRE(out.has_value());
    CHECK(out->ok);
    CHECK(rig.gate_asks == 1);
    REQUIRE(rig.results_calls.size() == 1);
    CHECK(rig.results_calls.front().surface == "mcp");
    CHECK(rig.results_calls.front().devices == rig.read_scope);
    CHECK(rig.results_calls.front().request.page_bytes == fsj::kMcpResultsPageBytes);
    CHECK(rig.results_calls.front().request.limit == fsj::kResultsDefaultRows);
    CHECK(rig.results_calls.front().actor == "alice");
    CHECK(rig.counted("served") == 1.0);
    const auto dump = [](const json& j) {
        return j.dump(-1, ' ', false, json::error_handler_t::replace);
    };
    CHECK(dump(out->data) ==
          dump(api::results_json("job-1", rig.results_answer->entries, rig.results_answer->more)));

    CHECK_FALSE(rig.run(&tools::results, json{{"job_id", "job-1"}, {"limit", 0}})->ok);
    CHECK(rig.counted("invalid_request") == 1.0);
    rig.results_answer = std::unexpected(std::string("not_found"));
    CHECK(rig.run(&tools::results, job_args())->reason == "not_found");
    CHECK(rig.counted("not_found") == 1.0);

    // A refused gate has written its answer: no port is called, so no job is looked up.
    Rig refused;
    refused.read_admits = false;
    CHECK_FALSE(refused.run(&tools::results, job_args()).has_value());
    CHECK(refused.gate_asks == 1);
    CHECK(refused.calls.empty());
}

TEST_CASE("mcp file search job: a port that throws leaves a failure row and an internal error",
          "[mcp][file_search_job]") {
    for (const Tool& tool : all_tools()) {
        INFO(tool.name);
        Rig rig;
        auto deps = rig.deps();
        const auto boom = [] { throw std::runtime_error("boom"); };
        deps.ports.create = [boom](const FileSearchJobRunner::JobSpec&, const std::vector<std::string>&,
                                   bool, const std::string&, const std::string&,
                                   const FileSearchJobRunner::Origin&)
            -> std::expected<std::string, std::string> {
            boom();
            return {};
        };
        deps.ports.view = [boom](const std::string&, const std::string&)
            -> std::expected<FileSearchJobStore::JobView, std::string> {
            boom();
            return {};
        };
        deps.ports.cancel = [boom](const std::string&, const std::string&,
                                   const FileSearchJobRunner::Origin&)
            -> std::expected<FileSearchJobRunner::CancelResult, std::string> {
            boom();
            return {};
        };
        deps.ports.results = [boom](const std::string&, const std::string&,
                                    const authz::VisibleSet&, const ResultsRequest&,
                                    std::string_view, const FileSearchJobRunner::Origin&)
            -> std::expected<FileSearchJobStore::ResultsPage, std::string> {
            boom();
            return {};
        };
        const auto out = tool.sequence(deps, rig.caller(), tool.args);
        REQUIRE(out.has_value());
        CHECK_FALSE(out->ok);
        CHECK(out->code == mcp::kInternalError);
        CHECK(out->reason == "internal_error");
        REQUIRE(rig.rows.size() == 1);
        CHECK(rig.rows.front().action == tool.verb);
        CHECK(rig.rows.front().result == "failure");
    }
}

TEST_CASE("mcp file search job: every success body is the twin route's declared data object",
          "[mcp][file_search_job]") {
    Rig rig;
    const auto body_of = [&](Rig::Sequence sequence, const json& args) {
        const auto out = rig.run(sequence, args);
        REQUIRE(out.has_value());
        REQUIRE(out->ok);
        return out->data;
    };
    const auto none = std::vector<std::string>{};
    CHECK(data_violations("/file-search/jobs", "post", "202", body_of(&tools::create, create_args())) ==
          none);
    rig.create_answer = std::unexpected(std::string("creator_not_administrator"));
    CHECK(data_violations("/file-search/jobs", "post", "202", body_of(&tools::create, create_args())) ==
          none);
    FileSearchJobStore::JobView view;
    view.job.job_id = "job-1";
    view.job.status = "running";
    rig.view_answer = view;
    CHECK(data_violations("/file-search/jobs/{id}", "get", "200",
                          body_of(&tools::status, job_args())) == none);
    CHECK(data_violations("/file-search/jobs/{id}/cancel", "post", "200",
                          body_of(&tools::cancel, job_args())) == none);
    const auto results = [&] {
        return data_violations("/file-search/jobs/{id}/results", "get", "200",
                               body_of(&tools::results, job_args()));
    };
    CHECK(results() == none); // no rows, next_cursor null
    rig.results_answer = FileSearchJobStore::ResultsPage{{entry("a1", "", "/srv/a.log", 0)}, true};
    CHECK(results() == none); // rows and a next_cursor
}
