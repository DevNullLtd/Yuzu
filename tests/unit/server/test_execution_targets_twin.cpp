/**
 * test_execution_targets_twin.cpp -- the pure pieces of the execution target list, shared by
 * GET /api/v1/executions/{id}/targets and MCP `get_execution_targets`: the page body builder and
 * the tool's argument parser. No Postgres, no server, no clock.
 */

#include "execution_model.hpp"
#include "mcp_execution_targets.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <set>
#include <string>

using namespace yuzu::server;
using nlohmann::json;

namespace {

ExecutionTargetPage two_row_page() {
    ExecutionTargetPage page;
    page.rows = {{"a-1", "contacted", "success", 10, 11}, {"a-2", "offline", "", 0, 0}};
    page.population = "listed";
    page.targets_state = "recorded";
    return page;
}

/// The refusal message for `args`, or "(accepted)".
std::string refusal(const json& args) {
    const auto r = mcp::parse_execution_targets_args(args);
    return r ? std::string("(accepted)") : r.error();
}

json with_id(const char* key, json value) {
    json args{{"execution_id", "e1"}};
    args[key] = std::move(value);
    return args;
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

} // namespace

TEST_CASE("execution_targets_page_json: rows carry exactly the five row fields",
          "[mcp][execution][targets]") {
    const auto body = execution_targets_page_json("e1", two_row_page(), 100, false);
    CHECK(body.at("execution_id") == "e1");
    REQUIRE(body.at("targets").size() == 2);
    const auto& row = body.at("targets")[0];
    std::set<std::string> keys;
    for (const auto& [k, v] : row.items())
        keys.insert(k);
    CHECK(keys == std::set<std::string>{"agent_id", "disposition", "outcome", "resolved_at",
                                        "last_signal_at"});
    CHECK(row.at("agent_id") == "a-1");
    CHECK(row.at("disposition") == "contacted");
    CHECK(row.at("outcome") == "success");
    CHECK(row.at("resolved_at") == 10);
    CHECK(row.at("last_signal_at") == 11);
    CHECK(body.at("targets")[1].at("outcome") == "");
}

TEST_CASE("execution_targets_page_json: population is null when confined or empty",
          "[mcp][execution][targets]") {
    auto page = two_row_page();
    CHECK(execution_targets_page_json("e1", page, 100, false).at("population") == "listed");
    CHECK(execution_targets_page_json("e1", page, 100, true).at("population").is_null());
    page.population.clear();
    CHECK(execution_targets_page_json("e1", page, 100, false).at("population").is_null());
}

TEST_CASE("execution_targets_page_json: paging fields and the run's list state",
          "[mcp][execution][targets]") {
    auto page = two_row_page();
    auto body = execution_targets_page_json("e1", page, 7, false);
    CHECK(body.at("page_size") == 7);
    CHECK(body.at("has_more") == false);
    CHECK(body.at("next_cursor") == "");
    CHECK(body.at("targets_state") == "recorded");
    CHECK(body.at("targets_incomplete") == false);

    page.has_more = true;
    page.targets_state = "expected";
    page.targets_incomplete = true;
    body = execution_targets_page_json("e1", page, 2, true);
    CHECK(body.at("has_more") == true);
    CHECK(body.at("next_cursor") == "a-2");
    CHECK(body.at("targets_state") == "expected");
    CHECK(body.at("targets_incomplete") == true);
}

TEST_CASE("parse_execution_targets_args: the arguments object and the execution id",
          "[mcp][execution][targets]") {
    CHECK(refusal(json::array()) == "arguments must be a JSON object");
    CHECK(refusal(json(5)) == "arguments must be a JSON object");

    const std::string bad_id = refusal(json::object());
    CHECK(contains(bad_id, "execution_id must be a string"));
    for (const json& id : {json(7), json(""), json(std::string(129, 'a')), json("a b"),
                           json("a/b"), json("a\n")})
        CHECK(refusal({{"execution_id", id}}) == bad_id);

    const auto ok = mcp::parse_execution_targets_args({{"execution_id", std::string(128, 'a')}});
    REQUIRE(ok);
    CHECK(ok->execution_id.size() == 128);
    CHECK(ok->query.dispositions.empty());
    CHECK(ok->query.outcomes.empty());
    CHECK(refusal({{"execution_id", "Az0_-"}}) == "(accepted)");
}

TEST_CASE("parse_execution_targets_args: an argument outside the five is refused",
          "[mcp][execution][targets]") {
    for (const char* key : {"outcomes", "offset", "", "zz-caller-bytes"}) {
        const auto message = refusal(with_id(key, 1));
        CHECK(contains(message, "execution_id, disposition, outcome, limit and cursor"));
        CHECK_FALSE(contains(message, "zz-caller-bytes"));
    }
}

TEST_CASE("parse_execution_targets_args: the disposition filter", "[mcp][execution][targets]") {
    for (const char* token : kTargetDispositionTokens) {
        const auto ok = mcp::parse_execution_targets_args(with_id("disposition", {token}));
        REQUIRE(ok);
        CHECK(ok->query.dispositions == std::vector<std::string>{token});
    }
    const auto message = refusal(with_id("disposition", {"zz-caller-bytes"}));
    CHECK(contains(message, "disposition must be an array of 1 to 8 of: contacted, "));
    CHECK_FALSE(contains(message, "none"));
    CHECK_FALSE(contains(message, "zz-caller-bytes"));
    for (const json& value :
         {json::array({"none"}), json("offline"), json::array({7}), json::array(),
          json(std::vector<std::string>(9, "offline"))})
        CHECK(refusal(with_id("disposition", value)) == message);
}

TEST_CASE("parse_execution_targets_args: the outcome filter, none being the undecided outcome",
          "[mcp][execution][targets]") {
    for (const char* token : kTargetOutcomeTokens) {
        const auto ok = mcp::parse_execution_targets_args(with_id("outcome", {token}));
        REQUIRE(ok);
        CHECK(ok->query.outcomes == std::vector<std::string>{token});
    }
    const auto mixed = mcp::parse_execution_targets_args(with_id("outcome", {"none", "success"}));
    REQUIRE(mixed);
    CHECK(mixed->query.outcomes == std::vector<std::string>{"", "success"});
    CHECK(refusal(with_id("outcome", json(std::vector<std::string>(9, "none")))) ==
          "(accepted)");

    const auto message = refusal(with_id("outcome", {"zz-caller-bytes"}));
    CHECK(contains(message, "outcome must be an array of 1 to 9 of: success, "));
    CHECK(contains(message, ", none"));
    CHECK_FALSE(contains(message, "zz-caller-bytes"));
    for (const json& value : {json::array({""}), json("none"), json::array(),
                              json(std::vector<std::string>(10, "none"))})
        CHECK(refusal(with_id("outcome", value)) == message);
}

TEST_CASE("parse_execution_targets_args: limit is a strict integer from 1 to 1000",
          "[mcp][execution][targets]") {
    const auto absent = mcp::parse_execution_targets_args({{"execution_id", "e1"}});
    REQUIRE(absent);
    CHECK(absent->query.limit == 100);
    for (const int n : {1, 1000}) {
        const auto ok = mcp::parse_execution_targets_args(with_id("limit", n));
        REQUIRE(ok);
        CHECK(ok->query.limit == n);
    }
    // Parsed text, so a positive value arrives unsigned as it does over the transport.
    CHECK(refusal(json::parse(R"({"execution_id":"e1","limit":5})")) == "(accepted)");
    for (const char* text : {"0", "1001", "-1", "1.5", "\"10\"", "true", "null",
                             "18446744073709551615", "1e30"})
        CHECK(refusal(with_id("limit", json::parse(text))) ==
              "limit must be an integer from 1 to 1000");
}

TEST_CASE("parse_execution_targets_args: the cursor is bounded to what a stored id can be",
          "[mcp][execution][targets]") {
    const auto absent = mcp::parse_execution_targets_args({{"execution_id", "e1"}});
    REQUIRE(absent);
    CHECK_FALSE(absent->query.after_agent_id.has_value());
    const auto empty = mcp::parse_execution_targets_args(with_id("cursor", ""));
    REQUIRE(empty);
    REQUIRE(empty->query.after_agent_id.has_value());
    CHECK(empty->query.after_agent_id->empty());

    CHECK(refusal(with_id("cursor", std::string(kMaxTargetIdBytes, 'a'))) == "(accepted)");
    CHECK(refusal(with_id("cursor", "a\tb")) == "(accepted)");
    for (const json& value :
         {json(std::string(kMaxTargetIdBytes + 1, 'a')), json(std::string("a\0b", 3)),
          json(std::string("\xff")), json(7), json(nullptr)})
        CHECK(refusal(with_id("cursor", value)) == "invalid cursor; restart from the first page");
}

TEST_CASE("execution_targets_page_json: every next_cursor it issues is a cursor the parser accepts",
          "[mcp][execution][targets]") {
    // The stored ids a page can end on: a control byte, a multi-byte character, the longest id the
    // tracker stores and an empty id. A refused cursor would end the paging at that row.
    for (const std::string id :
         {std::string("a\x01" "b"), std::string("a\x1f"), std::string("a\x7f"),
          std::string("caf\xc3\xa9"), std::string(kMaxTargetIdBytes, 'z'), std::string{}}) {
        ExecutionTargetPage page;
        page.rows = {{id, "contacted", "", 0, 0}};
        page.has_more = true;
        const auto body = execution_targets_page_json("e1", page, 1, false);
        const auto parsed = mcp::parse_execution_targets_args(
            json{{"execution_id", "e1"}, {"cursor", body.at("next_cursor")}});
        REQUIRE(parsed);
        REQUIRE(parsed->query.after_agent_id.has_value());
        CHECK(*parsed->query.after_agent_id == id);
    }
}
