/**
 * test_inventory_model.cpp - the pure shared generic-inventory read model
 * (inventory_model.{hpp,cpp}): request parsing, the agent-scope derivation, the record and table
 * projections, the depth guard and the next-offset arithmetic. No Postgres: every input is a plain
 * value.
 */

#include "inventory_model.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>

using namespace yuzu::server;
using namespace yuzu::server::inventory_read;
using nlohmann::json;

namespace {

InventoryRecord rec(std::string agent, std::string plugin, std::string data, std::int64_t at) {
    InventoryRecord r;
    r.agent_id = std::move(agent);
    r.plugin = std::move(plugin);
    r.data_json = std::move(data);
    r.collected_at = at;
    return r;
}

// `{"a":{"a":...1...}}` nested `depth` objects deep.
std::string nested(int depth) {
    std::string s;
    for (int i = 0; i < depth; ++i)
        s += R"({"a":)";
    s += "1";
    for (int i = 0; i < depth; ++i)
        s += "}";
    return s;
}

// `{"k0":1,"k1":1,...}` with `n` distinct keys.
std::string wide_object(std::size_t n) {
    std::string s = "{";
    for (std::size_t i = 0; i < n; ++i) {
        if (i)
            s += ",";
        s += "\"k" + std::to_string(i) + "\":1";
    }
    return s + "}";
}

InventoryPageInfo info(bool row_limit, bool byte_capped, std::int64_t candidates,
                       std::int64_t returned) {
    InventoryPageInfo i;
    i.row_limit_reached = row_limit;
    i.byte_capped = byte_capped;
    i.candidate_rows = candidates;
    i.returned_rows = returned;
    return i;
}

} // namespace

// ── parse_query_args ─────────────────────────────────────────────────────────

TEST_CASE("parse_query_args: an empty object takes every default", "[inventory_model]") {
    const auto a = parse_query_args(json::object());
    REQUIRE(a.has_value());
    CHECK(a->agent_id.empty());
    CHECK(a->plugin.empty());
    CHECK_FALSE(a->since.has_value());
    CHECK_FALSE(a->until.has_value());
    CHECK(a->limit == 100);
    CHECK(a->offset == 0);
}

TEST_CASE("parse_query_args: a full request parses to its exact values", "[inventory_model]") {
    const auto a = parse_query_args(json{{"agent_id", "agent-1"},
                                         {"plugin", "hardware_info"},
                                         {"since", 100},
                                         {"until", 200},
                                         {"limit", 25},
                                         {"offset", 50},
                                         {"unknown_key", true}});
    REQUIRE(a.has_value());
    CHECK(a->agent_id == "agent-1");
    CHECK(a->plugin == "hardware_info");
    CHECK(a->since == 100);
    CHECK(a->until == 200);
    CHECK(a->limit == 25);
    CHECK(a->offset == 50);
}

TEST_CASE("parse_query_args: a body that is not an object is refused", "[inventory_model]") {
    for (const json& bad : {json::array(), json("text"), json(7), json(nullptr)}) {
        const auto a = parse_query_args(bad);
        REQUIRE_FALSE(a.has_value());
        CHECK(a.error().field == "body");
        CHECK(a.error().message == "request must be a JSON object");
    }
}

TEST_CASE("parse_query_args: a wrong-typed string argument is refused, never dropped",
          "[inventory_model]") {
    for (const char* key : {"agent_id", "plugin"}) {
        for (const json& bad : {json(123), json(true), json(nullptr), json::array(),
                                json::object(), json(1.5)}) {
            const auto a = parse_query_args(json{{key, bad}});
            REQUIRE_FALSE(a.has_value());
            CHECK(a.error().field == key);
            CHECK(a.error().message == std::string(key) + " must be a string");
        }
    }
}

TEST_CASE("parse_query_args: since and until", "[inventory_model]") {
    SECTION("a wrong type names the field") {
        auto s = parse_query_args(json{{"since", "yesterday"}});
        REQUIRE_FALSE(s.has_value());
        CHECK(s.error().field == "since");
        CHECK(s.error().message ==
              "since must be a JSON integer that fits in a signed 64-bit value");
        auto u = parse_query_args(json{{"until", 1.5}});
        REQUIRE_FALSE(u.has_value());
        CHECK(u.error().field == "until");
        CHECK(u.error().message ==
              "until must be a JSON integer that fits in a signed 64-bit value");
    }
    SECTION("range rules") {
        auto neg = parse_query_args(json{{"since", -1}});
        REQUIRE_FALSE(neg.has_value());
        CHECK(neg.error().field == "since");
        CHECK(neg.error().message == "since must not be negative");
        auto zero_until = parse_query_args(json{{"until", 0}});
        REQUIRE_FALSE(zero_until.has_value());
        CHECK(zero_until.error().field == "until");
        CHECK(zero_until.error().message == "until must be a positive epoch second or omitted");
        auto zero_since = parse_query_args(json{{"since", 0}});
        REQUIRE(zero_since.has_value());
        CHECK(zero_since->since == 0); // a literal 0 is a bound, not "unbounded"
    }
}

TEST_CASE("parse_query_args: limit", "[inventory_model]") {
    SECTION("below 1 and non-integers are errors") {
        for (const json& bad : {json(0), json(-1), json(-100)}) {
            const auto a = parse_query_args(json{{"limit", bad}});
            REQUIRE_FALSE(a.has_value());
            CHECK(a.error().field == "limit");
            CHECK(a.error().message == "limit must be at least 1");
        }
        for (const json& bad : {json("10"), json(2.5), json(true), json(nullptr)}) {
            const auto a = parse_query_args(json{{"limit", bad}});
            REQUIRE_FALSE(a.has_value());
            CHECK(a.error().field == "limit");
            CHECK(a.error().message == "limit must be a JSON integer");
        }
    }
    SECTION("above the maximum is clamped, at it is kept") {
        auto at = parse_query_args(json{{"limit", 1000}});
        REQUIRE(at.has_value());
        CHECK(at->limit == 1000);
        auto over = parse_query_args(json{{"limit", 1001}});
        REQUIRE(over.has_value());
        CHECK(over->limit == 1000);
        auto huge = parse_query_args(json{{"limit", std::uint64_t{18446744073709551615ULL}}});
        REQUIRE(huge.has_value());
        CHECK(huge->limit == 1000);
        auto wrap = parse_query_args(json{{"limit", std::int64_t{4294967297LL}}});
        REQUIRE(wrap.has_value());
        CHECK(wrap->limit == 1000); // never wraps through a narrower read to 1
    }
    SECTION("1 is the smallest page") {
        auto one = parse_query_args(json{{"limit", 1}});
        REQUIRE(one.has_value());
        CHECK(one->limit == 1);
    }
}

TEST_CASE("parse_query_args: offset is bounded and never clamped", "[inventory_model]") {
    auto zero = parse_query_args(json{{"offset", 0}});
    REQUIRE(zero.has_value());
    CHECK(zero->offset == 0);
    auto top = parse_query_args(json{{"offset", 100000}});
    REQUIRE(top.has_value());
    CHECK(top->offset == 100000);

    for (const json& bad : {json(-1), json(100001), json(std::int64_t{4294967297LL})}) {
        const auto a = parse_query_args(json{{"offset", bad}});
        REQUIRE_FALSE(a.has_value());
        CHECK(a.error().field == "offset");
        CHECK(a.error().message == "offset must be between 0 and 100000");
    }
    for (const json& bad : {json("5"), json(1.5), json(true), json(nullptr),
                            json(std::uint64_t{18446744073709551615ULL})}) {
        const auto a = parse_query_args(json{{"offset", bad}});
        REQUIRE_FALSE(a.has_value());
        CHECK(a.error().field == "offset");
        CHECK(a.error().message == "offset must be a JSON integer");
    }
}

// ── parse_get_args ───────────────────────────────────────────────────────────

TEST_CASE("parse_get_args: agent_id is required, plugin optional", "[inventory_model]") {
    auto ok = parse_get_args(json{{"agent_id", "agent-1"}});
    REQUIRE(ok.has_value());
    CHECK(ok->agent_id == "agent-1");
    CHECK(ok->plugin.empty());
    CHECK(ok->limit == 100);
    CHECK(ok->offset == 0);

    auto with_plugin = parse_get_args(json{{"agent_id", "agent-1"}, {"plugin", "p"}});
    REQUIRE(with_plugin.has_value());
    CHECK(with_plugin->plugin == "p");

    for (const json& absent : {json::object(), json{{"agent_id", ""}}}) {
        auto a = parse_get_args(absent);
        REQUIRE_FALSE(a.has_value());
        CHECK(a.error().field == "agent_id");
        CHECK(a.error().message == "agent_id is required");
    }
    auto wrong = parse_get_args(json{{"agent_id", 5}});
    REQUIRE_FALSE(wrong.has_value());
    CHECK(wrong.error().field == "agent_id");
    CHECK(wrong.error().message == "agent_id must be a string");

    auto bad_plugin = parse_get_args(json{{"agent_id", "a"}, {"plugin", 3}});
    REQUIRE_FALSE(bad_plugin.has_value());
    CHECK(bad_plugin.error().field == "plugin");

    auto not_object = parse_get_args(json::array());
    REQUIRE_FALSE(not_object.has_value());
    CHECK(not_object.error().field == "body");
}

TEST_CASE("parse_get_args: limit and offset follow the same rules, maximum 1000",
          "[inventory_model]") {
    auto clamped = parse_get_args(json{{"agent_id", "a"}, {"limit", 5000}, {"offset", 7}});
    REQUIRE(clamped.has_value());
    CHECK(clamped->limit == 1000);
    CHECK(clamped->offset == 7);
    auto zero = parse_get_args(json{{"agent_id", "a"}, {"limit", 0}});
    REQUIRE_FALSE(zero.has_value());
    CHECK(zero.error().message == "limit must be at least 1");
    auto off = parse_get_args(json{{"agent_id", "a"}, {"offset", 100001}});
    REQUIRE_FALSE(off.has_value());
    CHECK(off.error().message == "offset must be between 0 and 100000");
}

// ── effective_agent_set ──────────────────────────────────────────────────────

TEST_CASE("effective_agent_set: the truth table", "[inventory_model]") {
    const authz::VisibleSet top = std::nullopt;
    const authz::VisibleSet some = std::unordered_set<std::string>{"b", "a", "c"};
    const authz::VisibleSet none = authz::deny_all();

    SECTION("unrestricted stays unrestricted, named or not") {
        CHECK_FALSE(effective_agent_set(top, "").has_value());
        CHECK_FALSE(effective_agent_set(top, "anything").has_value());
    }
    SECTION("restricted with no agent named is the whole set, sorted") {
        const auto s = effective_agent_set(some, "");
        REQUIRE(s.has_value());
        CHECK(*s == std::vector<std::string>{"a", "b", "c"});
    }
    SECTION("restricted with a named agent in scope is just that agent") {
        const auto s = effective_agent_set(some, "b");
        REQUIRE(s.has_value());
        CHECK(*s == std::vector<std::string>{"b"});
    }
    SECTION("restricted with a named agent out of scope is deny-all, not the set and not nullopt") {
        const auto s = effective_agent_set(some, "zzz");
        REQUIRE(s.has_value());
        CHECK(s->empty());
    }
    SECTION("an empty restricted set is deny-all whatever is named") {
        const auto none_unnamed = effective_agent_set(none, "");
        REQUIRE(none_unnamed.has_value());
        CHECK(none_unnamed->empty());
        const auto none_named = effective_agent_set(none, "a");
        REQUIRE(none_named.has_value());
        CHECK(none_named->empty());
    }
}

// ── projections ──────────────────────────────────────────────────────────────

TEST_CASE("project_record: data is a JSON value when valid, a string otherwise",
          "[inventory_model]") {
    SECTION("valid JSON is embedded as a value, key order preserved") {
        const auto j = project_record(rec("agent-1", "hardware_info", R"({"z":1,"a":[1,2]})", 42));
        REQUIRE(j.has_value());
        CHECK(json_text(*j) ==
              R"({"agent_id":"agent-1","plugin":"hardware_info","data":{"z":1,"a":[1,2]},)"
              R"("collected_at":42})");
        CHECK((*j)["data"].is_object());
    }
    SECTION("text that is not JSON becomes a JSON string") {
        const auto j = project_record(rec("a", "p", "not json {", 1));
        REQUIRE(j.has_value());
        CHECK((*j)["data"].is_string());
        CHECK((*j)["data"].get<std::string>() == "not json {");
    }
    SECTION("a bare scalar blob is a scalar value, not a string") {
        const auto j = project_record(rec("a", "p", "17", 1));
        REQUIRE(j.has_value());
        CHECK((*j)["data"].is_number_integer());
    }
    SECTION("invalid UTF-8 in a non-JSON blob serialises with a replacement, never throws") {
        const auto j = project_record(rec("a", "p", std::string("bad \xff byte"), 1));
        REQUIRE(j.has_value());
        std::string text;
        REQUIRE_NOTHROW(text = json_text(*j));
        CHECK(text.find("bad") != std::string::npos);
    }
}

TEST_CASE("depth guard: a blob at the bound is kept, one past it is excluded",
          "[inventory_model]") {
    // The shared bound is 32 nested containers.
    const auto at_bound = project_record(rec("a", "p", nested(32), 1));
    REQUIRE(at_bound.has_value());
    CHECK((*at_bound)["data"].is_object());

    const auto past = project_record(rec("a", "p", nested(33), 1));
    CHECK_FALSE(past.has_value());

    // A very deep blob is refused before any parse (the point of the guard).
    CHECK_FALSE(project_record(rec("a", "p", nested(5000), 1)).has_value());

    // Brackets inside a string do not count toward depth.
    const auto in_string = project_record(rec("a", "p", std::string(R"({"s":")") +
                                                             std::string(100, '[') + R"("})",
                                              1));
    REQUIRE(in_string.has_value());
}

TEST_CASE("project_tables: plugin, agent_count, last_collected in order", "[inventory_model]") {
    InventoryTable a;
    a.plugin = "hardware_info";
    a.agent_count = 3;
    a.last_collected = 99;
    InventoryTable b;
    b.plugin = "network_config";
    b.agent_count = 1;
    b.last_collected = 5;
    const auto j = project_tables({a, b});
    CHECK(json_text(j) ==
          R"([{"plugin":"hardware_info","agent_count":3,"last_collected":99},)"
          R"({"plugin":"network_config","agent_count":1,"last_collected":5}])");
    CHECK(json_text(project_tables({})) == "[]");
}

// ── project_page: counts and next_offset ─────────────────────────────────────

TEST_CASE("project_page: a complete page has no next_offset and no truncation",
          "[inventory_model]") {
    const std::vector<InventoryRecord> rows{rec("a", "p", "{}", 3), rec("b", "p", "{}", 2)};
    const auto page = project_page(rows, info(false, false, 2, 2), 0);
    CHECK(page.count == 2);
    CHECK(page.records.size() == 2);
    CHECK(page.excluded_by_poison == 0);
    CHECK(page.excluded_by_size == 0);
    CHECK_FALSE(page.truncated);
    CHECK_FALSE(page.next_offset.has_value());
    CHECK(json_text(page.records) ==
          R"([{"agent_id":"a","plugin":"p","data":{},"collected_at":3},)"
          R"({"agent_id":"b","plugin":"p","data":{},"collected_at":2}])");
}

TEST_CASE("project_page: a full page advances next_offset by the rows returned",
          "[inventory_model]") {
    const std::vector<InventoryRecord> rows{rec("a", "p", "{}", 3), rec("b", "p", "{}", 2)};
    const auto first = project_page(rows, info(true, false, 2, 2), 0);
    CHECK(first.truncated);
    REQUIRE(first.next_offset.has_value());
    CHECK(*first.next_offset == 2);

    const auto later = project_page(rows, info(true, false, 2, 2), 40);
    REQUIRE(later.next_offset.has_value());
    CHECK(*later.next_offset == 42);
}

TEST_CASE("project_page: a byte-capped short page resumes after the rows it returned",
          "[inventory_model]") {
    // Four rows were selected for a limit of 10, the byte cap kept two.
    const std::vector<InventoryRecord> rows{rec("a", "p", "{}", 4), rec("b", "p", "{}", 3)};
    const auto page = project_page(rows, info(false, true, 4, 2), 6);
    CHECK(page.count == 2);
    CHECK(page.truncated);
    CHECK(page.excluded_by_size == 0);
    REQUIRE(page.next_offset.has_value());
    CHECK(*page.next_offset == 8); // 6 + 2 returned, NOT 6 + limit and NOT 6 + 4 selected
}

TEST_CASE("project_page: a page whose first row exceeds the byte budget skips it and advances",
          "[inventory_model]") {
    const auto page = project_page({}, info(false, true, 3, 0), 10);
    CHECK(page.count == 0);
    CHECK(page.truncated);
    CHECK(page.excluded_by_size == 1);
    REQUIRE(page.next_offset.has_value());
    CHECK(*page.next_offset == 11); // never 10: that would make no progress
}

TEST_CASE("project_page: a poison-shortened page still advances past the excluded rows",
          "[inventory_model]") {
    const std::vector<InventoryRecord> rows{rec("a", "p", "{}", 5),
                                            rec("poisoned", "p", nested(33), 4),
                                            rec("c", "p", "{}", 3)};
    const auto page = project_page(rows, info(true, false, 3, 3), 0);
    CHECK(page.count == 2);
    CHECK(page.excluded_by_poison == 1);
    CHECK(page.records.size() == 2);
    CHECK(page.truncated);
    REQUIRE(page.next_offset.has_value());
    CHECK(*page.next_offset == 3); // the store consumed three rows, the poisoned one included
    for (const auto& r : page.records)
        CHECK(r["agent_id"].get<std::string>() != "poisoned");
}

TEST_CASE("project_page: an unaddressable next page is withheld, truncation still reported",
          "[inventory_model]") {
    const std::vector<InventoryRecord> rows{rec("a", "p", "{}", 3), rec("b", "p", "{}", 2)};
    const auto edge = project_page(rows, info(true, false, 2, 2), 99998);
    REQUIRE(edge.next_offset.has_value());
    CHECK(*edge.next_offset == 100000); // the last addressable offset
    const auto past = project_page(rows, info(true, false, 2, 2), 99999);
    CHECK(past.truncated);
    CHECK_FALSE(past.next_offset.has_value()); // 100001 is refused by the parser
}

TEST_CASE("project_page: an empty permitted set is an empty, complete page", "[inventory_model]") {
    const auto page = project_page({}, InventoryPageInfo{}, 0);
    CHECK(page.count == 0);
    CHECK(json_text(page.records) == "[]");
    CHECK_FALSE(page.truncated);
    CHECK_FALSE(page.next_offset.has_value());
}

// ── key-count bound ─────────────────────────────────────────────────────────

TEST_CASE("project_record: an object at the key bound is kept, one above it is excluded",
          "[inventory_model]") {
    const auto at = project_record(rec("a", "p", wide_object(kMaxObjectKeys), 1));
    REQUIRE(at.has_value());
    CHECK((*at)["data"].size() == kMaxObjectKeys);
    CHECK_FALSE(project_record(rec("a", "p", wide_object(kMaxObjectKeys + 1), 1)).has_value());
}

TEST_CASE("project_record: the key bound is per object, not per blob", "[inventory_model]") {
    // Two objects, each at the bound, inside an array and a parent object: 4,000+ keys in all.
    const std::string blob = "{\"x\":" + wide_object(kMaxObjectKeys) + ",\"y\":[" +
                             wide_object(kMaxObjectKeys) + "]}";
    CHECK(project_record(rec("a", "p", blob, 1)).has_value());
    // An oversized object nested below an array is still found.
    const std::string deep = "[[{\"ok\":1}," + wide_object(kMaxObjectKeys + 1) + "]]";
    CHECK_FALSE(project_record(rec("a", "p", deep, 1)).has_value());
}

TEST_CASE("project_record: key text inside strings and invalid JSON do not count",
          "[inventory_model]") {
    // A string value full of key-looking text is one string, not keys.
    std::string noisy = "\"";
    for (std::size_t i = 0; i < kMaxObjectKeys + 10; ++i)
        noisy += "\\\"k\\\":1,";
    noisy += "\"";
    CHECK(project_record(rec("a", "p", noisy, 1)).has_value());
    // Text that is not JSON is served as a string, never excluded by the pre-pass.
    const auto bad = project_record(rec("a", "p", "{not json", 1));
    REQUIRE(bad.has_value());
    CHECK((*bad)["data"] == "{not json");
}

TEST_CASE("project_page: an over-wide row is excluded and next_offset still advances",
          "[inventory_model]") {
    const std::vector<InventoryRecord> rows{rec("a", "p", "{}", 5),
                                            rec("wide", "p", wide_object(kMaxObjectKeys + 1), 4),
                                            rec("c", "p", wide_object(kMaxObjectKeys), 3)};
    const auto page = project_page(rows, info(true, false, 3, 3), 10);
    CHECK(page.count == 2);
    CHECK(page.excluded_by_poison == 1);
    REQUIRE(page.records.size() == 2);
    CHECK(page.records[0]["agent_id"] == "a");
    CHECK(page.records[1]["agent_id"] == "c");
    REQUIRE(page.next_offset.has_value());
    CHECK(*page.next_offset == 13); // the store consumed all three rows, the wide one included
}

TEST_CASE("project_record: a hostile wide object is bounded in time", "[inventory_model]") {
    // 200,000 keys parsed into an ordered_json took 20 s before the bound; the pre-pass refuses
    // it without building the tree. The assertion is the exclusion, not a wall clock.
    CHECK_FALSE(project_record(rec("a", "p", wide_object(200000), 1)).has_value());
}
