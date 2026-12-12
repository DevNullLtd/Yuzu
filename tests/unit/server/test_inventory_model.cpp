/**
 * test_inventory_model.cpp - the pure shared generic-inventory read model
 * (inventory_model.{hpp,cpp}): request parsing, the agent-scope derivation, the record and table
 * projections (the stored text is spliced verbatim), the depth guard, the keyset cursor codec
 * and the next-cursor arithmetic, and the exact row/byte cap classification. No Postgres: every input is a plain value.
 */

#include "inventory_model.hpp"
#include "list_keyset.hpp" // keyset::b64url_decode (the slack-bit alternates)

#include <yuzu/server/auth.hpp> // auth::kMaxAgentIdLength

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <nlohmann/json.hpp>

#include <cctype>
#include <cstdint>
#include <limits>
#include <optional>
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

// The page's records as a parsed array (for structure checks; byte checks use records_json).
json page_records(const Page& page) {
    const auto j = json::parse(page.records_json, nullptr, false);
    REQUIRE_FALSE(j.is_discarded());
    REQUIRE(j.is_array());
    return j;
}

// The exact bytes the page holds for one row's `data`, for a blob stored as `stored`.
std::string data_bytes(const std::string& stored) {
    const auto t = project_record(rec("a", "p", stored, 1));
    REQUIRE(t.has_value());
    const std::string head = R"({"agent_id":"a","plugin":"p","data":)";
    const std::string tail = R"(,"collected_at":1})";
    REQUIRE(t->starts_with(head));
    REQUIRE(t->ends_with(tail));
    return t->substr(head.size(), t->size() - head.size() - tail.size());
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

// The fingerprint of a request with no filters.
const std::string kFp = cursor_fingerprint("", "", std::nullopt, std::nullopt);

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
    CHECK_FALSE(a->after.has_value());
    CHECK(a->cursor_fp.size() == 16);
}

TEST_CASE("parse_query_args: a full request parses to its exact values", "[inventory_model]") {
    const auto a = parse_query_args(json{{"agent_id", "agent-1"},
                                         {"plugin", "hardware_info"},
                                         {"since", 100},
                                         {"until", 200},
                                         {"limit", 25},
                                         {"unknown_key", true}});
    REQUIRE(a.has_value());
    CHECK(a->agent_id == "agent-1");
    CHECK(a->plugin == "hardware_info");
    CHECK(a->since == 100);
    CHECK(a->until == 200);
    CHECK(a->limit == 25);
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

TEST_CASE("parse_query_args: there is no offset, an `offset` key is ignored like any unknown key",
          "[inventory_model]") {
    // The integer offset is gone: paging is by cursor only, so the key reads as unknown.
    const auto a = parse_query_args(json{{"offset", 50}});
    REQUIRE(a.has_value());
    CHECK_FALSE(a->after.has_value());
}

// ── parse_get_args ───────────────────────────────────────────────────────────

TEST_CASE("parse_get_args: agent_id is required, plugin optional", "[inventory_model]") {
    auto ok = parse_get_args(json{{"agent_id", "agent-1"}});
    REQUIRE(ok.has_value());
    CHECK(ok->agent_id == "agent-1");
    CHECK(ok->plugin.empty());
    CHECK(ok->limit == 100);
    CHECK_FALSE(ok->after.has_value());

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

TEST_CASE("parse_get_args: limit follows the same rules, maximum 1000", "[inventory_model]") {
    auto clamped = parse_get_args(json{{"agent_id", "a"}, {"limit", 5000}});
    REQUIRE(clamped.has_value());
    CHECK(clamped->limit == 1000);
    auto zero = parse_get_args(json{{"agent_id", "a"}, {"limit", 0}});
    REQUIRE_FALSE(zero.has_value());
    CHECK(zero.error().message == "limit must be at least 1");
}

// ── request ids: control bytes are refused before any store call ─────────────

TEST_CASE("request ids: a NUL or another byte below 0x20 is refused on every parser",
          "[inventory_model]") {
    const std::string nul("ab\0cd", 5);
    const std::string unit_sep = "ab\x1f";
    const std::string newline = "ab\ncd";
    // GENERATE reruns the whole case per value, so every SECTION below runs for every byte.
    const std::string bad = GENERATE_COPY(Catch::Generators::values<std::string>({nul, unit_sep, newline, std::string("\x01")}));
    {
        INFO(bad.size());
        SECTION("query agent_id") {
            const auto a = parse_query_args(json{{"agent_id", bad}});
            REQUIRE_FALSE(a.has_value());
            CHECK(a.error().field == "agent_id");
            CHECK(a.error().message == "agent_id must be at most 256 bytes with no byte below 0x20");
        }
        SECTION("query plugin") {
            const auto a = parse_query_args(json{{"plugin", bad}});
            REQUIRE_FALSE(a.has_value());
            CHECK(a.error().field == "plugin");
            CHECK(a.error().message == "plugin must not contain a byte below 0x20");
        }
        SECTION("get agent_id") {
            const auto a = parse_get_args(json{{"agent_id", bad}});
            REQUIRE_FALSE(a.has_value());
            CHECK(a.error().field == "agent_id");
            CHECK(a.error().message == "agent_id must be at most 256 bytes with no byte below 0x20");
        }
        SECTION("get plugin") {
            const auto a = parse_get_args(json{{"agent_id", "a"}, {"plugin", bad}});
            REQUIRE_FALSE(a.has_value());
            CHECK(a.error().field == "plugin");
        }
        SECTION("the path-segment helper") {
            REQUIRE(validate_request_ids(bad, "p").has_value());
            REQUIRE(validate_request_ids("a", bad).has_value());
            CHECK(validate_request_ids(bad, "p")->message ==
                  "agent_id must be at most 256 bytes with no byte below 0x20");
        }
    }
}

TEST_CASE("request ids: an agent_id over 256 bytes is refused, 256 is kept, a normal id passes",
          "[inventory_model]") {
    CHECK(validate_request_ids(std::string(256, 'a'), "p") == std::nullopt);
    REQUIRE(validate_request_ids(std::string(257, 'a'), "p").has_value());
    CHECK(validate_request_ids("agent-1", "hardware_info") == std::nullopt);
    CHECK(validate_request_ids("", "") == std::nullopt); // empty is each caller's own rule
    // The boundary: a space (0x20) is kept and DEL (0x7f) is kept, matching auth::is_audit_safe_bytes.
    CHECK(validate_request_ids("a b", "p b") == std::nullopt);
    CHECK(validate_request_ids("a\x7f", "p\x7f") == std::nullopt);
    CHECK(parse_query_args(json{{"agent_id", std::string(257, 'a')}}).has_value() == false);
    CHECK(parse_query_args(json{{"agent_id", "agent-1"}, {"plugin", "hardware_info"}}).has_value());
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

TEST_CASE("project_record: data is the stored text spliced verbatim when valid JSON",
          "[inventory_model]") {
    const auto j = project_record(rec("agent-1", "hardware_info", R"({"z":1,"a":[1,2]})", 42));
    REQUIRE(j.has_value());
    CHECK(*j == R"({"agent_id":"agent-1","plugin":"hardware_info","data":{"z":1,"a":[1,2]},)"
                R"("collected_at":42})");
}

TEST_CASE("project_record: the stored text reaches the client byte for byte",
          "[inventory_model]") {
    // A duplicate key, an integer beyond 64 bits, an exponent spelling, a non-ASCII character and
    // an escaped NUL: re-serialising through a DOM would change every one of these.
    const std::string stored =
        R"({"x":1,"x":2,"n":123456789012345678901234567890,"e":1E2,"u":"é\u0000","f":1.50,)"
        R"("big":-9223372036854775809,"z":[0.10,1e-7]})";
    CHECK(data_bytes(stored) == stored);

    // The same blob inside a page.
    const auto page = project_page({rec("a", "p", stored, 7)}, InventoryPageInfo{}, kFp);
    CHECK(page.records_json == R"([{"agent_id":"a","plugin":"p","data":)" + stored +
                                   R"(,"collected_at":7}])");
}

TEST_CASE("project_record: only ASCII JSON whitespace around the stored text is trimmed",
          "[inventory_model]") {
    CHECK(data_bytes(" \t\r\n{ \"a\" :  [1,\n 2] }\n\r\t ") == "{ \"a\" :  [1,\n 2] }");
    // A non-ASCII space is not JSON whitespace, so that text is not a JSON value at all.
    const auto text = data_bytes(std::string("\xC2\xA0{\"a\":1}"));
    CHECK(text.front() == '"');
}

TEST_CASE("project_record: a bare JSON scalar is spliced as a scalar", "[inventory_model]") {
    CHECK(data_bytes("17") == "17");
    CHECK(data_bytes("1E2") == "1E2");
    CHECK(data_bytes("true") == "true");
    CHECK(data_bytes("null") == "null");
    CHECK(data_bytes(R"("text")") == R"("text")");
    CHECK(data_bytes("[]") == "[]");
}

TEST_CASE("project_record: text that is not valid JSON is a JSON string", "[inventory_model]") {
    SECTION("garbage, truncation, trailing text, two values, comments") {
        for (const std::string bad : {std::string("not json {"), std::string("{\"a\":"),
                                      std::string("{\"a\":1} x"), std::string("{} {}"),
                                      std::string("{\"a\":1,}"), std::string("[1,2"),
                                      std::string("// c\n{}"), std::string("NaN")}) {
            INFO(bad);
            const auto text = data_bytes(bad);
            const auto parsed = json::parse(text, nullptr, false);
            REQUIRE_FALSE(parsed.is_discarded());
            REQUIRE(parsed.is_string());
            CHECK(parsed.get<std::string>() == bad);
        }
    }
    SECTION("empty and whitespace-only text are strings") {
        for (const std::string bad : {std::string(), std::string("   "), std::string("\n")}) {
            const auto parsed = json::parse(data_bytes(bad), nullptr, false);
            REQUIRE(parsed.is_string());
            CHECK(parsed.get<std::string>() == bad);
        }
    }
    SECTION("a byte-order mark is not JSON here: it would put three bytes before the value") {
        const std::string bom = std::string("\xEF\xBB\xBF") + R"({"a":1})";
        const auto parsed = json::parse(data_bytes(bom), nullptr, false);
        REQUIRE(parsed.is_string());
        CHECK(parsed.get<std::string>() == bom);
    }
    SECTION("a complete value followed by a NUL and more bytes is not JSON: the NUL ends nlohmann's input") {
        for (const std::string bad : {std::string("{\"a\":1}\0,\"evil\":1}", 18), std::string("{}\0", 3),
                                      std::string("[1]\0[2", 6)}) {
            const auto parsed = json::parse(data_bytes(bad), nullptr, false);
            REQUIRE(parsed.is_string());
            CHECK(parsed.get<std::string>() == bad);
        }
    }
    SECTION("invalid UTF-8 is not JSON: served as a string with a replacement, never thrown") {
        // Invalid bytes inside what would otherwise be a valid object.
        const std::string bad = std::string("{\"a\":\"bad \xff byte\"}");
        std::optional<std::string> text;
        REQUIRE_NOTHROW(text = project_record(rec("a", "p", bad, 1)));
        REQUIRE(text.has_value());
        const auto parsed = json::parse(*text, nullptr, false);
        REQUIRE_FALSE(parsed.is_discarded()); // the response stays valid JSON
        REQUIRE(parsed.at("data").is_string());
        CHECK(parsed.at("data").get<std::string>().find("bad") != std::string::npos);
    }
}

TEST_CASE("project_record: agent_id and plugin are escaped", "[inventory_model]") {
    const auto text = project_record(rec("a\"b\\c\n", "p\td", "{}", 3));
    REQUIRE(text.has_value());
    const auto parsed = json::parse(*text, nullptr, false);
    REQUIRE_FALSE(parsed.is_discarded());
    CHECK(parsed.at("agent_id").get<std::string>() == "a\"b\\c\n");
    CHECK(parsed.at("plugin").get<std::string>() == "p\td");
    CHECK(parsed.at("data").is_object());
}

TEST_CASE("depth guard: a blob at the bound is kept, one past it is excluded",
          "[inventory_model]") {
    // The shared bound is 32 nested containers.
    CHECK(data_bytes(nested(32)) == nested(32));

    const auto past = project_record(rec("a", "p", nested(33), 1));
    CHECK_FALSE(past.has_value());

    // A very deep blob is refused before any parse (the point of the guard).
    CHECK_FALSE(project_record(rec("a", "p", nested(5000), 1)).has_value());

    // Brackets inside a string do not count toward depth.
    const std::string in_string = std::string(R"({"s":")") + std::string(100, '[') + R"("})";
    CHECK(data_bytes(in_string) == in_string);
}

TEST_CASE("a blob with many keys is served, never excluded", "[inventory_model]") {
    // There is no key-count bound: the stored text is validated by a parse that builds no tree and
    // then spliced, so the width of an object costs nothing beyond the bytes themselves.
    for (const std::size_t n : {std::size_t{2000}, std::size_t{2001}, std::size_t{5000},
                                std::size_t{200000}}) {
        INFO(n);
        const auto stored = wide_object(n);
        CHECK(data_bytes(stored) == stored);
    }
    const std::vector<InventoryRecord> rows{rec("a", "p", "{}", 5),
                                            rec("wide", "p", wide_object(5000), 4),
                                            rec("c", "p", "{}", 3)};
    const auto page = project_page(rows, info(true, false, 3, 3), kFp);
    CHECK(page.count == 3);
    CHECK(page.excluded_by_poison == 0);
    CHECK(page_records(page).size() == 3);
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

// ── cursor codec ─────────────────────────────────────────────────────────────

namespace {
// Re-spell a token with a different payload (keeps the `i1:<fp>:` head).
std::string with_payload(const std::string& token, const std::string& payload) {
    const auto head = token.substr(0, token.rfind(':') + 1);
    return head + payload;
}
} // namespace

TEST_CASE("cursor: encode then decode round-trips the key exactly", "[inventory_model][cursor]") {
    const InventoryRowKey key{1735689600, "agent-0001", "hardware_info"};
    const auto token = encode_cursor(key, kFp);
    REQUIRE(token.has_value());
    CHECK(token->starts_with("i1:"));
    CHECK(token->size() <= kMaxCursorChars);
    // URL-safe: nothing outside the base64url alphabet, the colons and the fingerprint's hex.
    for (const char c : *token)
        CHECK((std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_' || c == ':'));
    const auto back = decode_cursor(*token, kFp);
    REQUIRE(back.has_value());
    CHECK(*back == key);
}

TEST_CASE("cursor: collected_at 0 and the largest value round-trip", "[inventory_model][cursor]") {
    for (const std::int64_t at : {std::int64_t{0}, std::int64_t{9223372036854775807LL}}) {
        const InventoryRowKey key{at, "a", "p"};
        const auto token = encode_cursor(key, kFp);
        REQUIRE(token.has_value());
        const auto back = decode_cursor(*token, kFp);
        REQUIRE(back.has_value());
        CHECK(back->collected_at == at);
    }
}

TEST_CASE("cursor: every key the store can hold round-trips: control bytes, negative and extreme "
          "collected_at",
          "[inventory_model][cursor]") {
    // A stored id may carry a control byte (the request filters refuse it, the cursor does not) and a
    // stored collected_at may be negative (rows that predate the ingest clamp).
    const std::vector<InventoryRowKey> keys{
        {5, "a", "p\x01q"},
        {5, "a\nb", "p"},
        {5, "a\x1f", "p\x7f"},
        {-1, "a", "p"},
        {-1735689600, "a", "p"},
        {std::numeric_limits<std::int64_t>::max(), "a", "p"},
        {std::numeric_limits<std::int64_t>::min(), "a", "p"},
    };
    for (const auto& key : keys) {
        INFO(key.collected_at);
        const auto token = encode_cursor(key, kFp);
        REQUIRE(token.has_value());
        const auto back = decode_cursor(*token, kFp);
        REQUIRE(back.has_value());
        CHECK(*back == key);
    }
}

TEST_CASE("cursor: every key within the ingest bounds fits a token", "[inventory_model][cursor]") {
    // Sweep the maximum sizes: agent_id at the registry bound, plugin at the ingest bound and the
    // longest collected_at text. Every one must mint a token that decodes.
    for (const std::size_t agent_len : {std::size_t{1}, auth::kMaxAgentIdLength - 1,
                                        auth::kMaxAgentIdLength}) {
        for (const std::size_t plugin_len :
             {std::size_t{1}, kMaxPluginBytes - 1, kMaxPluginBytes}) {
            for (const std::int64_t at : {std::int64_t{0}, std::numeric_limits<std::int64_t>::min(),
                                          std::numeric_limits<std::int64_t>::max()}) {
                const InventoryRowKey key{at, std::string(agent_len, 'a'),
                                          std::string(plugin_len, 'p')};
                INFO(agent_len << " " << plugin_len << " " << at);
                const auto token = encode_cursor(key, kFp);
                REQUIRE(token.has_value());
                CHECK(token->size() <= kMaxCursorChars);
                const auto back = decode_cursor(*token, kFp);
                REQUIRE(back.has_value());
                CHECK(*back == key);
            }
        }
    }
}

TEST_CASE("cursor: the 2048 character boundary: a token is minted up to it, never past it",
          "[inventory_model][cursor]") {
    // Plugin names longer than the ingest bound can exist in rows an earlier build stored.
    bool refused = false;
    std::size_t largest_token = 0;
    for (std::size_t len = 1; len <= 1700; ++len) {
        const InventoryRowKey key{1735689600, "agent", std::string(len, 'p')};
        const auto token = encode_cursor(key, kFp);
        if (!token) {
            refused = true;
            continue;
        }
        REQUIRE_FALSE(refused); // monotone: once too long, every longer name is too long
        REQUIRE(token->size() <= kMaxCursorChars);
        largest_token = token->size();
        const auto back = decode_cursor(*token, kFp);
        REQUIRE(back.has_value());
        REQUIRE(*back == key);
    }
    CHECK(refused);
    CHECK(largest_token > kMaxCursorChars - 4); // the sweep reached the boundary
}

TEST_CASE("cursor: no prefix or single-byte edit of a token is accepted under another spelling",
          "[inventory_model][cursor]") {
    const auto good = encode_cursor({1735689600, "agent-1", "hw"}, kFp);
    REQUIRE(good.has_value());
    const auto canonical_if_accepted = [&](const std::string& t) {
        const auto r = decode_cursor(t, kFp);
        if (r.has_value())
            CHECK(encode_cursor(*r, kFp) == std::optional<std::string>(t));
    };
    for (std::size_t n = 0; n < good->size(); ++n)
        canonical_if_accepted(good->substr(0, n));
    std::string edits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_:=+/ %";
    edits += '\0';
    edits += '\x1f';
    edits += '\xff';
    for (std::size_t i = 0; i < good->size(); ++i) {
        for (const char c : edits) {
            std::string t = *good;
            t[i] = c;
            canonical_if_accepted(t);
        }
    }
}

TEST_CASE("cursor: a token minted for other filters is refused as a mismatch",
          "[inventory_model][cursor]") {
    const auto token = encode_cursor({5, "a", "p"}, kFp);
    REQUIRE(token.has_value());
    const auto other = cursor_fingerprint("agent-x", "", std::nullopt, std::nullopt);
    REQUIRE(other != kFp);
    const auto r = decode_cursor(*token, other);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == CursorError::kFilterMismatch);
    CHECK(std::string(cursor_error_message(r.error())).find("does not match this query") !=
          std::string::npos);
}

TEST_CASE("cursor: every filter is part of the fingerprint, presence-tracked",
          "[inventory_model][cursor]") {
    const auto base = cursor_fingerprint("a", "p", std::nullopt, std::nullopt);
    CHECK(base.size() == 16);
    CHECK(base == cursor_fingerprint("a", "p", std::nullopt, std::nullopt)); // deterministic
    CHECK(base != cursor_fingerprint("b", "p", std::nullopt, std::nullopt));
    CHECK(base != cursor_fingerprint("a", "q", std::nullopt, std::nullopt));
    CHECK(base != cursor_fingerprint("a", "p", 0, std::nullopt)); // since=0 is a value, not unset
    CHECK(base != cursor_fingerprint("a", "p", std::nullopt, 1));
    CHECK(cursor_fingerprint("a", "p", 1, 2) != cursor_fingerprint("a", "p", 2, 1));
    // Length-prefixed: moving a byte between the two ids changes it.
    CHECK(cursor_fingerprint("ab", "c", std::nullopt, std::nullopt) !=
          cursor_fingerprint("a", "bc", std::nullopt, std::nullopt));
}

TEST_CASE("cursor: malformed tokens are refused, never decoded", "[inventory_model][cursor]") {
    const auto good = encode_cursor({5, "a", "p"}, kFp);
    REQUIRE(good.has_value());
    const auto payload = good->substr(good->rfind(':') + 1);
    const std::string head = good->substr(0, good->rfind(':') + 1);
    std::vector<std::string> bad{
        "",
        "garbage",
        "i1",
        "i1:",
        "i1::",
        "i2:" + kFp + ":" + payload,                       // wrong version
        "i1:" + kFp,                                       // no payload
        head + payload + ":extra",                         // a fourth part
        head + payload + "=",                              // padding
        head + payload + "!",                              // outside the alphabet
        head + "%%%%",
        "i1:ABCDEF0123456789:" + payload,                  // upper-case fingerprint
        "i1:" + kFp.substr(0, 15) + ":" + payload,         // short fingerprint
        std::string(kMaxCursorChars + 1, 'A'),             // oversized
        head + std::string(kMaxCursorChars, 'A'),          // oversized payload
    };
    // A payload that decodes but is not three well-formed fields, and one with a bad id.
    const auto spell = [&](const std::string& raw) {
        // base64url without padding of `raw`.
        static const char* a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        std::string out;
        std::size_t i = 0;
        for (; i + 2 < raw.size(); i += 3) {
            const unsigned v = (static_cast<unsigned char>(raw[i]) << 16) |
                               (static_cast<unsigned char>(raw[i + 1]) << 8) |
                               static_cast<unsigned char>(raw[i + 2]);
            out += a[(v >> 18) & 63]; out += a[(v >> 12) & 63]; out += a[(v >> 6) & 63]; out += a[v & 63];
        }
        if (raw.size() - i == 1) {
            const unsigned v = static_cast<unsigned char>(raw[i]) << 16;
            out += a[(v >> 18) & 63]; out += a[(v >> 12) & 63];
        } else if (raw.size() - i == 2) {
            const unsigned v = (static_cast<unsigned char>(raw[i]) << 16) |
                               (static_cast<unsigned char>(raw[i + 1]) << 8);
            out += a[(v >> 18) & 63]; out += a[(v >> 12) & 63]; out += a[(v >> 6) & 63];
        }
        return out;
    };
    const char sep = '\x1f';
    const auto field = [&](const std::string& f) { return std::to_string(f.size()) + ":" + f + sep; };
    bad.push_back(with_payload(*good, spell(field("5") + field("a"))));                    // two fields
    bad.push_back(with_payload(*good, spell(field("05") + field("a") + field("p"))));      // non-canonical
    bad.push_back(with_payload(*good, spell(field("-05") + field("a") + field("p"))));     // non-canonical
    bad.push_back(with_payload(*good, spell(field("-0") + field("a") + field("p"))));      // non-canonical
    bad.push_back(with_payload(*good, spell(field("+5") + field("a") + field("p"))));      // sign
    bad.push_back(with_payload(*good, spell(field("-") + field("a") + field("p"))));       // sign only
    bad.push_back(with_payload(*good, spell(field("9223372036854775808") + field("a") + field("p"))));
    bad.push_back(with_payload(*good, spell(field("-9223372036854775809") + field("a") + field("p"))));
    // A length prefix beyond int64 (from_chars answers out_of_range).
    bad.push_back(with_payload(*good, spell("99999999999999999999:5" + std::string(1, sep) +
                                            field("a") + field("p"))));
    bad.push_back(with_payload(*good, spell(field("5") + field("") + field("p"))));        // empty agent
    bad.push_back(with_payload(*good, spell(field("5") + field("a") + field(""))));        // empty plugin
    bad.push_back(with_payload(*good, spell(field("5") + field(std::string("a\0b", 3)) + field("p")))); // NUL
    bad.push_back(with_payload(*good, spell(field("5") + field("a") + field(std::string("p\0", 2))))); // NUL
    bad.push_back(with_payload(*good, spell(field("5") + field(std::string(257, 'x')) + field("p"))));
    bad.push_back(with_payload(*good, spell(field("5") + field("\xff\xfe") + field("p"))));  // bad UTF-8
    bad.push_back(with_payload(*good, spell(field("5") + field("a") + field("p") + field("x"))));
    bad.push_back(with_payload(*good, spell("5:a" + std::string(1, sep) + "1:p")));       // short length
    for (const auto& t : bad) {
        INFO(t.substr(0, 80));
        const auto r = decode_cursor(t, kFp);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == CursorError::kMalformed);
    }
    // The spelling helper itself is sound: the well-formed field layout decodes.
    const auto ok = with_payload(*good, spell(field("5") + field("a") + field("p")));
    CHECK(decode_cursor(ok, kFp).has_value());
}

TEST_CASE("cursor: a non-canonical base64url tail is refused (one spelling per position)",
          "[inventory_model][cursor]") {
    // Slack bits exist only when the payload length is not a multiple of 3: four of them when it
    // is 1 mod 3, two when it is 2 mod 3. The agent_id length picks the case.
    static const std::string alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const auto check = [&](const std::string& agent, std::size_t chars_mod4, unsigned slack_mask) {
        INFO(agent);
        const auto good = encode_cursor({5, agent, "p"}, kFp);
        REQUIRE(good.has_value());
        const auto payload = good->substr(good->rfind(':') + 1);
        REQUIRE(payload.size() % 4 == chars_mod4);
        const auto last = static_cast<unsigned>(alphabet.find(payload.back()));
        REQUIRE((last & slack_mask) == 0); // the canonical spelling has zero slack bits
        for (unsigned bits = 1; bits <= slack_mask; ++bits) {
            std::string alt = *good;
            alt.back() = alphabet[last | bits];
            const auto alt_payload = alt.substr(alt.rfind(':') + 1);
            // It is the same bytes under another spelling ...
            REQUIRE(yuzu::server::keyset::b64url_decode(alt_payload) ==
                    yuzu::server::keyset::b64url_decode(payload));
            // ... and is refused.
            const auto r = decode_cursor(alt, kFp);
            REQUIRE_FALSE(r.has_value());
            CHECK(r.error() == CursorError::kMalformed);
        }
    };
    check("ab", 2, 15); // 13 payload bytes
    check("abc", 3, 3); // 14 payload bytes
}

TEST_CASE("cursor: encode refuses a key decode would refuse", "[inventory_model][cursor]") {
    CHECK_FALSE(encode_cursor({1, "", "p"}, kFp).has_value());
    CHECK_FALSE(encode_cursor({1, "a", ""}, kFp).has_value());
    CHECK_FALSE(encode_cursor({1, std::string("a\0b", 3), "p"}, kFp).has_value());
    CHECK_FALSE(encode_cursor({1, "a", "\xff\xfe"}, kFp).has_value());
    CHECK_FALSE(encode_cursor({1, std::string(257, 'x'), "p"}, kFp).has_value());
    CHECK_FALSE(encode_cursor({1, "a", std::string(3000, 'p')}, kFp).has_value()); // over the cap
}

TEST_CASE("parse_query_args: a cursor is decoded against this request's own filters",
          "[inventory_model][cursor]") {
    const auto fp = cursor_fingerprint("agent-1", "hw", 10, 20);
    const auto token = encode_cursor({15, "agent-1", "hw"}, fp);
    REQUIRE(token.has_value());
    const json same{{"agent_id", "agent-1"}, {"plugin", "hw"}, {"since", 10}, {"until", 20},
                    {"cursor", *token}};
    const auto ok = parse_query_args(same);
    REQUIRE(ok.has_value());
    REQUIRE(ok->after.has_value());
    CHECK(ok->after->collected_at == 15);
    CHECK(ok->after->agent_id == "agent-1");
    CHECK(ok->after->plugin == "hw");
    CHECK(ok->cursor_fp == fp);

    for (const json& changed : {json{{"agent_id", "agent-2"}, {"plugin", "hw"}, {"since", 10}, {"until", 20}},
                                json{{"agent_id", "agent-1"}, {"plugin", "x"}, {"since", 10}, {"until", 20}},
                                json{{"agent_id", "agent-1"}, {"plugin", "hw"}, {"since", 11}, {"until", 20}},
                                json{{"agent_id", "agent-1"}, {"plugin", "hw"}, {"since", 10}},
                                json{{"plugin", "hw"}, {"since", 10}, {"until", 20}}}) {
        json body = changed;
        body["cursor"] = *token;
        const auto r = parse_query_args(body);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().field == "cursor");
        CHECK(r.error().message.find("does not match this query") != std::string::npos);
    }
    // limit is NOT part of the binding: a client may change its page size mid-walk.
    json resized = same;
    resized["limit"] = 7;
    CHECK(parse_query_args(resized).has_value());
}

TEST_CASE("parse_query_args: a cursor must be a string, empty and oversized are refused",
          "[inventory_model][cursor]") {
    for (const json& bad : {json(5), json(1.5), json(true), json(nullptr), json::array(),
                            json::object()}) {
        const auto r = parse_query_args(json{{"cursor", bad}});
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().field == "cursor");
        CHECK(r.error().message == "cursor must be a string");
    }
    for (const std::string& bad : {std::string(), std::string("not-a-cursor"),
                                   std::string(kMaxCursorChars + 1, 'A')}) {
        const auto r = parse_query_args(json{{"cursor", bad}});
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().field == "cursor");
        CHECK(r.error().message == "cursor is not valid; restart from the first page");
    }
}

TEST_CASE("parse_get_args: a cursor is bound to agent_id and plugin", "[inventory_model][cursor]") {
    const auto fp = cursor_fingerprint("agent-1", "", std::nullopt, std::nullopt);
    const auto token = encode_cursor({15, "agent-1", "zz"}, fp);
    REQUIRE(token.has_value());
    const auto ok = parse_get_args(json{{"agent_id", "agent-1"}, {"cursor", *token}});
    REQUIRE(ok.has_value());
    REQUIRE(ok->after.has_value());
    CHECK(ok->after->plugin == "zz");
    const auto other = parse_get_args(json{{"agent_id", "agent-2"}, {"cursor", *token}});
    REQUIRE_FALSE(other.has_value());
    CHECK(other.error().field == "cursor");
    const auto plug = parse_get_args(json{{"agent_id", "agent-1"}, {"plugin", "zz"}, {"cursor", *token}});
    REQUIRE_FALSE(plug.has_value());
    // A cursor minted on a query_inventory request (with since/until) does not fit a get.
    const auto q_fp = cursor_fingerprint("agent-1", "", 1, std::nullopt);
    const auto q_token = encode_cursor({15, "agent-1", "zz"}, q_fp);
    REQUIRE(q_token.has_value());
    CHECK_FALSE(parse_get_args(json{{"agent_id", "agent-1"}, {"cursor", *q_token}}).has_value());
}

// ── project_page: counts and next_cursor ─────────────────────────────────────

namespace {
// The key `project_page` is expected to name, as a decoded cursor.
std::optional<InventoryRowKey> cursor_key(const Page& page) {
    if (!page.next_cursor)
        return std::nullopt;
    const auto k = decode_cursor(*page.next_cursor, kFp);
    REQUIRE(k.has_value());
    return *k;
}
} // namespace

TEST_CASE("project_page: a complete page has no next_cursor and no truncation",
          "[inventory_model]") {
    const std::vector<InventoryRecord> rows{rec("a", "p", "{}", 3), rec("b", "p", "{}", 2)};
    const auto page = project_page(rows, info(false, false, 2, 2), kFp);
    CHECK(page.count == 2);
    CHECK(page_records(page).size() == 2);
    CHECK(page.excluded_by_poison == 0);
    CHECK(page.excluded_by_size == 0);
    CHECK_FALSE(page.truncated);
    CHECK_FALSE(page.next_cursor.has_value());
    CHECK(page.records_json ==
          R"([{"agent_id":"a","plugin":"p","data":{},"collected_at":3},)"
          R"({"agent_id":"b","plugin":"p","data":{},"collected_at":2}])");
}

TEST_CASE("project_page: a full page names the last row it returned", "[inventory_model]") {
    const std::vector<InventoryRecord> rows{rec("a", "p", "{}", 3), rec("b", "q", "{}", 2)};
    const auto first = project_page(rows, info(true, false, 2, 2), kFp);
    CHECK(first.truncated);
    const auto key = cursor_key(first);
    REQUIRE(key.has_value());
    CHECK(*key == InventoryRowKey{2, "b", "q"});
}

TEST_CASE("project_page: a byte-capped short page resumes after the rows it returned",
          "[inventory_model]") {
    // Four rows were selected for a limit of 10, the byte cap kept two.
    const std::vector<InventoryRecord> rows{rec("a", "p", "{}", 4), rec("b", "p", "{}", 3)};
    const auto page = project_page(rows, info(false, true, 4, 2), kFp);
    CHECK(page.count == 2);
    CHECK(page.truncated);
    CHECK(page.excluded_by_size == 0);
    const auto key = cursor_key(page);
    REQUIRE(key.has_value());
    CHECK(*key == InventoryRowKey{3, "b", "p"}); // after the last RETURNED row, not the last selected
}

TEST_CASE("project_page: a page whose first row exceeds the byte budget skips it and advances",
          "[inventory_model]") {
    auto i = info(false, true, 3, 0);
    i.first_candidate = InventoryRowKey{9, "huge", "blob"};
    const auto page = project_page({}, i, kFp);
    CHECK(page.count == 0);
    CHECK(page.truncated);
    CHECK(page.excluded_by_size == 1);
    const auto key = cursor_key(page);
    REQUIRE(key.has_value());
    CHECK(*key == InventoryRowKey{9, "huge", "blob"}); // the skipped row itself: progress
}

TEST_CASE("project_page: a poison-shortened page still advances past the excluded rows",
          "[inventory_model]") {
    const std::vector<InventoryRecord> rows{rec("a", "p", "{}", 5),
                                            rec("poisoned", "p", nested(33), 4),
                                            rec("c", "p", "{}", 3)};
    const auto page = project_page(rows, info(true, false, 3, 3), kFp);
    CHECK(page.count == 2);
    CHECK(page.excluded_by_poison == 1);
    const auto kept = page_records(page);
    CHECK(kept.size() == 2);
    CHECK(page.truncated);
    const auto key = cursor_key(page);
    REQUIRE(key.has_value());
    CHECK(*key == InventoryRowKey{3, "c", "p"});
    for (const auto& r : kept)
        CHECK(r["agent_id"].get<std::string>() != "poisoned");
}

TEST_CASE("project_page: a page whose every row is poisoned is empty yet carries a cursor",
          "[inventory_model]") {
    // All three selected rows nest too deeply: nothing is projected, but the store consumed them,
    // so the cursor must name the last of them or a paging client would stop (or loop).
    const std::vector<InventoryRecord> rows{rec("a", "p", nested(33), 5),
                                            rec("b", "p", nested(33), 4),
                                            rec("c", "p", nested(33), 3)};
    const auto page = project_page(rows, info(true, false, 3, 3), kFp);
    CHECK(page.count == 0);
    CHECK(page.excluded_by_poison == 3);
    CHECK(page.records_json == "[]");
    const auto key = cursor_key(page);
    REQUIRE(key.has_value());
    CHECK(*key == InventoryRowKey{3, "c", "p"});
}

TEST_CASE("project_page: a last row with a control byte or a negative time is still named",
          "[inventory_model]") {
    const std::vector<InventoryRecord> rows{rec("a", "p", "{}", 3), rec("bad\nid", "p", "{}", -2)};
    const auto page = project_page(rows, info(true, false, 2, 2), kFp);
    CHECK(page.truncated);
    const auto key = cursor_key(page);
    REQUIRE(key.has_value());
    CHECK(*key == InventoryRowKey{-2, "bad\nid", "p"});
}

TEST_CASE("project_page: a row stored before the ingest bound that no cursor can name ends the walk "
          "loudly",
          "[inventory_model]") {
    const std::vector<InventoryRecord> rows{rec("a", "p", "{}", 3),
                                            rec("b", std::string(1600, 'p'), "{}", 2)};
    const auto page = project_page(rows, info(true, false, 2, 2), kFp);
    CHECK(page.truncated);                      // the client is told more may exist ...
    CHECK_FALSE(page.next_cursor.has_value()); // ... and that no cursor can name where
}

TEST_CASE("project_page: an empty permitted set is an empty, complete page", "[inventory_model]") {
    const auto page = project_page({}, InventoryPageInfo{}, kFp);
    CHECK(page.count == 0);
    CHECK(page.records_json == "[]");
    CHECK_FALSE(page.truncated);
    CHECK_FALSE(page.next_cursor.has_value());
}

// ── classify_cap: exact row / byte cap verdicts ──────────────────────────────

TEST_CASE("cap_refusal_message: the stable token, the reason word and the cap in words",
          "[inventory_model][cap]") {
    const auto row = cap_refusal_message(CapReason::kRowCap);
    CHECK(row.starts_with("INVENTORY_QUERY_TRUNCATED: row_cap. "));
    CHECK(row.find("row cap (more than 5000 rows)") != std::string::npos);
    CHECK(row.find("byte") == std::string::npos);
    const auto byte = cap_refusal_message(CapReason::kByteCap);
    CHECK(byte.starts_with("INVENTORY_QUERY_TRUNCATED: byte_cap. "));
    CHECK(byte.find("byte cap") != std::string::npos);
    CHECK(byte.find("row cap") == std::string::npos);
}

TEST_CASE("classify_cap: a read of exactly the cap is not cut, one more row is",
          "[inventory_model][cap]") {
    // The read asks for cap+1 rows (here cap 5): 5 selected = exactly at the cap = complete.
    CHECK(classify_cap(info(false, false, 5, 5), 5) == CapReason::kNone);
    CHECK(classify_cap(info(false, false, 0, 0), 5) == CapReason::kNone);
    CHECK(classify_cap(info(false, false, 4, 4), 5) == CapReason::kNone);
    // 6 selected (the probe row exists): the cap cut the result.
    CHECK(classify_cap(info(true, false, 6, 6), 5) == CapReason::kRowCap);
}

TEST_CASE("classify_cap: the byte cap is named when it drops a row from within the cap",
          "[inventory_model][cap]") {
    CHECK(classify_cap(info(false, true, 4, 2), 5) == CapReason::kByteCap);
    CHECK(classify_cap(info(false, true, 3, 0), 5) == CapReason::kByteCap); // first row too big
    CHECK(classify_cap(info(true, true, 6, 3), 5) == CapReason::kByteCap);  // both bind: byte named
    // Only the probe row was dropped by bytes: the five that count all came back, so it is the
    // row cap that cut the result.
    CHECK(classify_cap(info(true, true, 6, 5), 5) == CapReason::kRowCap);
    // Exactly the cap, the byte cap dropped the last: a real row was lost.
    CHECK(classify_cap(info(false, true, 5, 4), 5) == CapReason::kByteCap);
}

TEST_CASE("cap_reason_text: the wire words", "[inventory_model][cap]") {
    CHECK(cap_reason_text(CapReason::kRowCap) == "row_cap");
    CHECK(cap_reason_text(CapReason::kByteCap) == "byte_cap");
    CHECK(cap_reason_text(CapReason::kNone).empty());
}
