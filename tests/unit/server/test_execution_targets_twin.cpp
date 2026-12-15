/**
 * test_execution_targets_twin.cpp -- the pure pieces of the execution target list, shared by
 * GET /api/v1/executions/{id}/targets and MCP `get_execution_targets`: the page body builder and
 * the tool's argument parser. No Postgres, no server, no clock.
 */

#include "execution_model.hpp"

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
