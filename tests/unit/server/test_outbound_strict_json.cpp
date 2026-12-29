/**
 * test_outbound_strict_json.cpp — the outbound engine's strict JSON parser (PR 1.1, gold plan
 * section 6.3; build plan T13 and T14): duplicate keys refused at any depth, depth 32 accepted and
 * 33 refused, the value-count and byte caps at their boundaries, UTF-8 and surrogate refusals,
 * trailing garbage, the number policy, `pointer_get`, and a corpus of malformed inputs that must
 * never throw. Pure: no store, no network.
 *
 * Expected outcomes are written out by hand, never derived from nlohmann's own parse, so a change
 * that loosens the parser toward nlohmann's defaults (last duplicate wins, BOM skipped, integers
 * rounded to doubles) shows up here as a failure.
 */

#include "outbound_strict_json.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <set>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

using nlohmann::json;
using yuzu::server::outbound::json_fault_name;
using yuzu::server::outbound::JsonFault;
using yuzu::server::outbound::kMaxJsonDepth;
using yuzu::server::outbound::kMaxJsonValues;
using yuzu::server::outbound::parse_strict;
using yuzu::server::outbound::pointer_get;
using yuzu::server::outbound::zero_strings;

namespace {

constexpr std::size_t kTestCap = 4u * 1024 * 1024;

/// "accepted", or the snake_case name of the fault, so a failure prints a readable outcome.
std::string outcome(std::string_view body, std::size_t max_bytes = kTestCap) {
    const auto r = parse_strict(body, max_bytes);
    return r.has_value() ? std::string("accepted") : std::string(json_fault_name(r.error()));
}

/// `n` nested arrays: "[[...]]".
std::string nested_arrays(std::size_t n) {
    return std::string(n, '[') + std::string(n, ']');
}

/// `n` nested objects: {"k":{"k":...{}...}}, `n` containers in all.
std::string nested_objects(std::size_t n) {
    std::string s;
    for (std::size_t i = 1; i < n; ++i)
        s += "{\"k\":";
    s += "{}";
    s += std::string(n - 1, '}');
    return s;
}

/// An array whose raw text holds exactly `count` structural values: '[' plus count-1 commas.
std::string array_with_values(std::size_t count) {
    std::string s = "[";
    for (std::size_t i = 1; i < count; ++i)
        s += "0,";
    s += "0]";
    return s;
}

const json* at(const json& doc, const char* ptr) {
    return pointer_get(doc, json::json_pointer(ptr));
}

} // namespace

// ── Duplicate keys (T13) ────────────────────────────────────────────────────

TEST_CASE("strict json: a duplicate key at the top level is refused", "[outbound_strict_json]") {
    CHECK(outcome(R"({"a":1,"a":2})") == "duplicate_key");
    // The same value twice is still a duplicate: the rule is about the key, not the value.
    CHECK(outcome(R"({"a":1,"a":1})") == "duplicate_key");
    // nlohmann's default (last wins) would read this as success: the case the rule exists for.
    CHECK(outcome(R"({"status":"failed","status":"ok"})") == "duplicate_key");
    // Not adjacent.
    CHECK(outcome(R"({"a":1,"b":2,"c":3,"a":4})") == "duplicate_key");
    // The empty key is a key like any other.
    CHECK(outcome(R"({"":1,"":2})") == "duplicate_key");
}

TEST_CASE("strict json: a duplicate key in a nested object is refused", "[outbound_strict_json]") {
    CHECK(outcome(R"({"x":{"b":1,"b":2}})") == "duplicate_key");
    CHECK(outcome(R"({"x":{"y":{"z":{"b":1,"b":2}}}})") == "duplicate_key");
    // A duplicate in the parent after a child object has closed.
    CHECK(outcome(R"({"a":{"z":1},"a":2})") == "duplicate_key");
    CHECK(outcome(R"({"a":[1,2],"a":[1,2]})") == "duplicate_key");
}

TEST_CASE("strict json: a duplicate key inside an array of objects is refused",
          "[outbound_strict_json]") {
    CHECK(outcome(R"([{"a":1},{"a":1,"a":2}])") == "duplicate_key");
    CHECK(outcome(R"({"result":[{"ref_id":"1"},{"ref_id":"2","ref_id":"3"}]})") == "duplicate_key");
    CHECK(outcome(R"([[[{"k":1,"k":2}]]])") == "duplicate_key");
}

TEST_CASE("strict json: keys that differ only by escaping are the same key",
          "[outbound_strict_json]") {
    // "\u0061" decodes to "a".
    CHECK(outcome(R"({"a":1,"\u0061":2})") == "duplicate_key");
    CHECK(outcome(R"({"\u0061":1,"a":2})") == "duplicate_key");
    // "\/" decodes to "/".
    CHECK(outcome(R"({"/":1,"\/":2})") == "duplicate_key");
    // A non-ASCII key written raw and as an escape: "é" (C3 A9) and "\u00e9".
    CHECK(outcome("{\"caf\xc3\xa9\":1,\"caf\\u00e9\":2}") == "duplicate_key");
    // A surrogate pair and the raw 4-byte form of U+1F600.
    CHECK(outcome("{\"\\ud83d\\ude00\":1,\"\xf0\x9f\x98\x80\":2}") == "duplicate_key");
}

TEST_CASE("strict json: the key set is per object, not per document", "[outbound_strict_json]") {
    // The same key in sibling objects and in parent and child is not a duplicate.
    const auto siblings = parse_strict(R"([{"a":1},{"a":2}])", kTestCap);
    REQUIRE(siblings.has_value());
    CHECK(*siblings == json::array({json{{"a", 1}}, json{{"a", 2}}}));
    CHECK(outcome(R"({"a":{"a":{"a":1}}})") == "accepted");
    CHECK(outcome(R"({"o":{"k":1},"k":2})") == "accepted");
    // Keys are compared byte for byte: case differs, so these are distinct.
    CHECK(outcome(R"({"a":1,"A":2})") == "accepted");
}

TEST_CASE("strict json: a duplicate key at the deepest accepted depth is refused",
          "[outbound_strict_json]") {
    std::string body;
    for (int i = 1; i < kMaxJsonDepth; ++i)
        body += "{\"k\":";
    body += R"({"d":1,"d":2})";
    body += std::string(static_cast<std::size_t>(kMaxJsonDepth - 1), '}');
    CHECK(outcome(body) == "duplicate_key");
}

// ── Depth (T14) ─────────────────────────────────────────────────────────────

TEST_CASE("strict json: depth 32 is accepted and 33 refused", "[outbound_strict_json]") {
    REQUIRE(kMaxJsonDepth == 32);
    CHECK(outcome(nested_arrays(32)) == "accepted");
    CHECK(outcome(nested_arrays(33)) == "too_deep");
    CHECK(outcome(nested_objects(32)) == "accepted");
    CHECK(outcome(nested_objects(33)) == "too_deep");

    // Mixed arrays and objects count the same.
    std::string mixed;
    for (int i = 0; i < 16; ++i)
        mixed += "[{\"k\":";
    mixed += "1";
    for (int i = 0; i < 16; ++i)
        mixed += "}]";
    CHECK(outcome(mixed) == "accepted"); // 32 containers
    CHECK(outcome("[" + mixed + "]") == "too_deep");

    // Width at an allowed depth is not depth.
    CHECK(outcome("[" + nested_arrays(31) + "," + nested_arrays(31) + "]") == "accepted");
}

TEST_CASE("strict json: brackets inside strings are not depth", "[outbound_strict_json]") {
    const std::string body = "[\"" + std::string(100, '[') + std::string(100, '{') + "\"]";
    const auto r = parse_strict(body, kTestCap);
    REQUIRE(r.has_value());
    CHECK((*r)[0] == std::string(100, '[') + std::string(100, '{'));
}

TEST_CASE("strict json: a very deep body is refused without being built",
          "[outbound_strict_json]") {
    // Far past any recursion limit, and under the value cap (one value per '['), so the refusal
    // is the depth pre-scan's.
    CHECK(outcome(std::string(90'000, '[')) == "too_deep");
    CHECK(outcome(nested_arrays(kMaxJsonValues)) == "too_deep");
}

// ── Value count (T14) ───────────────────────────────────────────────────────

TEST_CASE("strict json: the value cap is exact at its boundary", "[outbound_strict_json]") {
    const auto at_cap = array_with_values(kMaxJsonValues);
    const auto over_cap = array_with_values(kMaxJsonValues + 1);
    const auto r = parse_strict(at_cap, kTestCap);
    REQUIRE(r.has_value());
    CHECK(r->size() == kMaxJsonValues);
    CHECK(outcome(over_cap) == "too_many_values");
}

TEST_CASE("strict json: the value count is checked before the parse", "[outbound_strict_json]") {
    // Not JSON at all, but over the count: the pre-scan answers first, so no parse is attempted.
    CHECK(outcome(std::string(kMaxJsonValues + 1, ',')) == "too_many_values");
    // Over the count AND too deep: the count is checked first.
    CHECK(outcome(std::string(kMaxJsonValues + 1, '[')) == "too_many_values");
    // Commas inside a string are not structure.
    const std::string in_string = "[\"" + std::string(kMaxJsonValues + 10, ',') + "\"]";
    CHECK(outcome(in_string) == "accepted");
}

// ── Byte cap ────────────────────────────────────────────────────────────────

TEST_CASE("strict json: the byte cap is exact at its boundary", "[outbound_strict_json]") {
    const std::string body = R"({"a":"0123456789"})";
    CHECK(outcome(body, body.size()) == "accepted");
    CHECK(outcome(body, body.size() - 1) == "too_large");
    CHECK(outcome(body, 0) == "too_large");
    // An empty body is within any cap, and then malformed.
    CHECK(outcome("", 0) == "malformed");
}

TEST_CASE("strict json: the byte cap is checked first", "[outbound_strict_json]") {
    // Each of these would be refused for another reason under a large cap.
    CHECK(outcome(std::string(kMaxJsonValues + 1, ','), 16) == "too_large");
    CHECK(outcome(nested_arrays(40), 16) == "too_large");
    CHECK(outcome(R"({"a":1,"a":2})", 4) == "too_large");
    CHECK(outcome("[\"\xff\"]", 2) == "too_large");
}

// ── UTF-8 ───────────────────────────────────────────────────────────────────

TEST_CASE("strict json: invalid UTF-8 in a key is refused", "[outbound_strict_json]") {
    CHECK(outcome("{\"\xff\":1}") == "not_utf8");
    CHECK(outcome("{\"a\xc3\":1}") == "not_utf8");        // truncated 2-byte sequence
    CHECK(outcome("{\"\xc0\xaf\":1}") == "not_utf8");     // overlong '/'
    CHECK(outcome("{\"\xed\xa0\x80\":1}") == "not_utf8"); // a surrogate encoded as UTF-8
}

TEST_CASE("strict json: invalid UTF-8 in a value is refused", "[outbound_strict_json]") {
    CHECK(outcome("[\"\xc3\x28\"]") == "not_utf8");                // bad continuation
    CHECK(outcome("[\"\x80\"]") == "not_utf8");                    // stray continuation
    CHECK(outcome("[\"\xe2\x82\"]") == "not_utf8");                // truncated 3-byte sequence
    CHECK(outcome("[\"\xe0\x80\xaf\"]") == "not_utf8");            // overlong 3-byte
    CHECK(outcome("[\"\xf4\x90\x80\x80\"]") == "not_utf8");        // above U+10FFFF
    CHECK(outcome("[\"\xf5\x80\x80\x80\"]") == "not_utf8");        // 0xF5 lead
    CHECK(outcome("{\"a\":\"ok\",\"b\":\"\xfe\"}") == "not_utf8"); // nested in an object
    // Outside any string.
    CHECK(outcome("[1,\xff]") == "not_utf8");
}

TEST_CASE("strict json: well-formed UTF-8 is accepted and preserved", "[outbound_strict_json]") {
    const std::string body = "{\"caf\xc3\xa9\":\"\xe2\x82\xac \xf0\x9f\x98\x80\"}";
    const auto r = parse_strict(body, kTestCap);
    REQUIRE(r.has_value());
    CHECK(r->at("caf\xc3\xa9") == "\xe2\x82\xac \xf0\x9f\x98\x80");
    // Well-formed non-ASCII outside a string is not UTF-8's fault: it is malformed JSON.
    CHECK(outcome("[\xc3\xa9]") == "malformed");
}

TEST_CASE("strict json: a lone surrogate escape is refused", "[outbound_strict_json]") {
    CHECK(outcome(R"(["\ud800"])") == "not_utf8");       // high, end of string
    CHECK(outcome(R"(["\udc00"])") == "not_utf8");       // low, alone
    CHECK(outcome(R"(["\ud800\u0041"])") == "not_utf8"); // high, then not a low
    CHECK(outcome(R"(["\ud800x"])") == "not_utf8");      // high, then a plain character
    CHECK(outcome(R"(["\ud800\ud800"])") == "not_utf8"); // high, high
    CHECK(outcome(R"(["\udc00\ud800"])") == "not_utf8"); // reversed pair
    CHECK(outcome(R"({"\uDBFF":1})") == "not_utf8");     // in a key, upper-case hex
}

TEST_CASE("strict json: a surrogate pair escape is accepted", "[outbound_strict_json]") {
    const auto r = parse_strict(R"(["\ud83d\ude00","\uD83D\uDE00"])", kTestCap);
    REQUIRE(r.has_value());
    CHECK((*r)[0] == "\xf0\x9f\x98\x80");
    CHECK((*r)[1] == "\xf0\x9f\x98\x80");
    // An escaped backslash followed by "ud800" is text, not an escape.
    const auto text = parse_strict(R"(["\\ud800"])", kTestCap);
    REQUIRE(text.has_value());
    CHECK((*text)[0] == "\\ud800");
}

TEST_CASE("strict json: an escaped NUL in a string is refused", "[outbound_strict_json]") {
    // In a value.
    CHECK(outcome(R"(["\u0000"])") == "malformed");
    CHECK(outcome(R"(["a\u0000b"])") == "malformed");
    CHECK(outcome(R"(["\u0000x"])") == "malformed");
    CHECK(outcome(R"(["x\u0000"])") == "malformed");
    CHECK(outcome(R"({"a":"x\u0000y"})") == "malformed");
    // In a key.
    CHECK(outcome(R"({"\u0000":1})") == "malformed");
    CHECK(outcome(R"({"a\u0000b":1})") == "malformed");
    // At depth, in a key and in a value.
    CHECK(outcome(R"({"a":[{"b":["\u0000"]}]})") == "malformed");
    CHECK(outcome(R"({"a":{"b":{"c\u0000":1}}})") == "malformed");
    CHECK(outcome(R"([[[{"k":"v\u0000"}]]])") == "malformed");
    // After a valid surrogate pair or another escape.
    CHECK(outcome(R"(["\ud83d\ude00\u0000"])") == "malformed");
    CHECK(outcome(R"(["\n\u0000"])") == "malformed");
    // Two escaped NULs, and an escaped NUL beside a raw NUL.
    CHECK(outcome(R"(["\u0000\u0000"])") == "malformed");
    CHECK(outcome(std::string("[\"\\u0000\0\"]", 11)) == "malformed");
    // A bad sequence wins over an escaped NUL wherever each sits.
    CHECK(outcome(R"(["\u0000\ud800"])") == "not_utf8");
    CHECK(outcome(R"(["\ud800\u0000"])") == "not_utf8");
    CHECK(outcome("[\"\\u0000\xff\"]") == "not_utf8");
    // Only \u0000 is refused: other escapes, including other control escapes, are accepted.
    CHECK(outcome(R"(["\u0041"])") == "accepted");
    CHECK(outcome(R"(["\u0001","\u001f","\u007f"])") == "accepted");
    CHECK(outcome(R"(["\n\t\r\b\f\/\"\\"])") == "accepted");
    CHECK(outcome(R"(["\u00e9\uD83D\uDE00"])") == "accepted");
    CHECK(outcome(R"({"k\u0041":"v\u0042"})") == "accepted");
    // An escaped backslash followed by "u0000" is text, not an escape.
    const auto text = parse_strict(R"(["\\u0000"])", kTestCap);
    REQUIRE(text.has_value());
    CHECK((*text)[0] == "\\u0000");
    // A "u0000" outside any escape is text.
    CHECK(outcome(R"(["u0000"])") == "accepted");
}

// ── Framing ─────────────────────────────────────────────────────────────────

TEST_CASE("strict json: trailing garbage is refused", "[outbound_strict_json]") {
    CHECK(outcome("{} x") == "malformed");
    CHECK(outcome("[]]") == "malformed");
    CHECK(outcome("1 2") == "malformed");
    CHECK(outcome("{}{}") == "malformed");
    CHECK(outcome("{},") == "malformed");
    // A NUL byte anywhere in the text is refused.
    CHECK(outcome(std::string("{}\0", 3)) == "malformed");
    CHECK(outcome(std::string("{}\0garbage", 10)) == "malformed");
    CHECK(outcome(std::string("[1]\0[2]", 8)) == "malformed");
    CHECK(outcome(std::string("[1,\0", 4)) == "malformed");
    // Trailing whitespace is not garbage.
    CHECK(outcome("{} \t\r\n") == "accepted");
    CHECK(outcome(" \n[1]") == "accepted");
}

TEST_CASE("strict json: empty input is refused", "[outbound_strict_json]") {
    CHECK(outcome("") == "malformed");
    CHECK(outcome("   ") == "malformed");
    CHECK(outcome("\n") == "malformed");
}

TEST_CASE("strict json: a byte-order mark, comments and trailing commas are refused",
          "[outbound_strict_json]") {
    CHECK(outcome("\xef\xbb\xbf{}") == "malformed");
    CHECK(outcome("/*c*/{}") == "malformed");
    CHECK(outcome("{} // c") == "malformed");
    CHECK(outcome("[1,]") == "malformed");
    CHECK(outcome(R"({"a":1,})") == "malformed");
}

TEST_CASE("strict json: any single JSON value is accepted at the top level",
          "[outbound_strict_json]") {
    CHECK(outcome("null") == "accepted");
    CHECK(outcome("true") == "accepted");
    CHECK(outcome("0") == "accepted");
    CHECK(outcome(R"("s")") == "accepted");
    CHECK(outcome("[]") == "accepted");
    CHECK(outcome("{}") == "accepted");
    const std::string body = R"({"a":[1,-2,3.5,true,false,null,"x",{"b":{}}],"c":"d"})";
    const auto r = parse_strict(body, kTestCap);
    REQUIRE(r.has_value());
    CHECK(*r == json{{"a", json::array({1, -2, 3.5, true, false, nullptr, "x",
                                        json{{"b", json::object()}}})},
                     {"c", "d"}});
}

// ── Numbers ─────────────────────────────────────────────────────────────────
// Policy: integers are held exactly in 64 bits or refused; a number with a fraction or exponent
// is a double; a double overflow is refused. Never a silent rounding of an integer.

TEST_CASE("strict json: integers at the 64-bit limits are held exactly", "[outbound_strict_json]") {
    const auto u = parse_strict("18446744073709551615", kTestCap);
    REQUIRE(u.has_value());
    CHECK(u->is_number_unsigned());
    CHECK(u->get<std::uint64_t>() == UINT64_MAX);
    const auto s = parse_strict("-9223372036854775808", kTestCap);
    REQUIRE(s.has_value());
    CHECK(s->is_number_integer());
    CHECK(s->get<std::int64_t>() == INT64_MIN);
}

TEST_CASE("strict json: an integer beyond 64 bits is refused, not rounded",
          "[outbound_strict_json]") {
    CHECK(outcome("18446744073709551616") == "malformed");
    CHECK(outcome("-9223372036854775809") == "malformed");
    CHECK(outcome("123456789012345678901234567890") == "malformed");
    CHECK(outcome(R"({"ref_id":99999999999999999999})") == "malformed");
}

TEST_CASE("strict json: a non-finite number is refused", "[outbound_strict_json]") {
    CHECK(outcome("1e400") == "malformed");
    CHECK(outcome("-1e400") == "malformed");
    CHECK(outcome("[1.7976931348623157e309]") == "malformed");
    CHECK(outcome("NaN") == "malformed");
    CHECK(outcome("Infinity") == "malformed");
}

TEST_CASE("strict json: a fraction or exponent is a double", "[outbound_strict_json]") {
    const auto r = parse_strict("[1e2,1.5e300,123456789012345678901234567890.0,-0.0]", kTestCap);
    REQUIRE(r.has_value());
    CHECK((*r)[0].is_number_float());
    CHECK((*r)[0].get<double>() == 100.0);
    CHECK((*r)[1].is_number_float());
    CHECK((*r)[2].is_number_float());
    CHECK((*r)[3].is_number_float());
}

// ── pointer_get ─────────────────────────────────────────────────────────────

TEST_CASE("strict json: pointer_get finds present values", "[outbound_strict_json]") {
    const json doc = json::parse(R"({"a":{"b":[10,20,{"c":null}]},"s":"x","a/b":1,"m~n":2,"":3})");
    CHECK(at(doc, "") == &doc);
    REQUIRE(at(doc, "/a/b/1") != nullptr);
    CHECK(*at(doc, "/a/b/1") == 20);
    CHECK(at(doc, "/a/b/1") == &doc.at("a").at("b").at(1));
    REQUIRE(at(doc, "/a/b/0") != nullptr);
    CHECK(*at(doc, "/a/b/0") == 10);
    // A present null is present.
    REQUIRE(at(doc, "/a/b/2/c") != nullptr);
    CHECK(at(doc, "/a/b/2/c")->is_null());
    // RFC 6901 escapes: ~1 is '/', ~0 is '~'; "/" is the empty key.
    REQUIRE(at(doc, "/a~1b") != nullptr);
    CHECK(*at(doc, "/a~1b") == 1);
    REQUIRE(at(doc, "/m~0n") != nullptr);
    CHECK(*at(doc, "/m~0n") == 2);
    REQUIRE(at(doc, "/") != nullptr);
    CHECK(*at(doc, "/") == 3);
}

TEST_CASE("strict json: pointer_get returns nullptr for absent values", "[outbound_strict_json]") {
    const json doc = json::parse(R"({"a":{"b":[10,20,{"c":null}]}})");
    CHECK(at(doc, "/zz") == nullptr);
    CHECK(at(doc, "/a/zz") == nullptr);
    CHECK(at(doc, "/a/b/2/d") == nullptr);
    CHECK(at(doc, "/A") == nullptr); // keys are case-sensitive
}

TEST_CASE("strict json: pointer_get returns nullptr through the wrong type",
          "[outbound_strict_json]") {
    const json doc = json::parse(R"({"s":"text","n":5,"t":true,"z":null,"arr":[1]})");
    CHECK(at(doc, "/s/0") == nullptr); // into a string
    CHECK(at(doc, "/s/x") == nullptr);
    CHECK(at(doc, "/n/0") == nullptr);   // into a number
    CHECK(at(doc, "/t/x") == nullptr);   // into a boolean
    CHECK(at(doc, "/z/x") == nullptr);   // into null
    CHECK(at(doc, "/arr/x") == nullptr); // a name on an array
    const json scalar = 5;
    CHECK(at(scalar, "/x") == nullptr);
    CHECK(at(scalar, "") == &scalar);
}

TEST_CASE("strict json: pointer_get returns nullptr for an out-of-range or non-canonical index",
          "[outbound_strict_json]") {
    const json doc = json::parse(R"({"b":[10,20,30]})");
    CHECK(at(doc, "/b/3") == nullptr);
    CHECK(at(doc, "/b/1000") == nullptr);
    CHECK(at(doc, "/b/18446744073709551615") == nullptr);
    CHECK(at(doc, "/b/18446744073709551616") == nullptr); // past size_t
    CHECK(at(doc, "/b/99999999999999999999999999") == nullptr);
    CHECK(at(doc, "/b/-") == nullptr);  // one past the end, never a value
    CHECK(at(doc, "/b/01") == nullptr); // leading zero
    CHECK(at(doc, "/b/+1") == nullptr);
    CHECK(at(doc, "/b/-1") == nullptr);
    CHECK(at(doc, "/b/ 1") == nullptr);
    CHECK(at(doc, "/b/1x") == nullptr);
    CHECK(at(doc, "/b/") == nullptr); // the empty token on an array
    const json empty = json::array();
    CHECK(at(empty, "/0") == nullptr);
}

TEST_CASE("strict json: pointer_get is not declared noexcept", "[outbound_strict_json]") {
    const json doc = json::object();
    const json::json_pointer ptr("/a");
    STATIC_REQUIRE(!noexcept(pointer_get(doc, ptr)));
}

// ── Faults ──────────────────────────────────────────────────────────────────

TEST_CASE("strict json: every fault has a distinct stable name", "[outbound_strict_json]") {
    CHECK(json_fault_name(JsonFault::TooLarge) == "too_large");
    CHECK(json_fault_name(JsonFault::TooManyValues) == "too_many_values");
    CHECK(json_fault_name(JsonFault::TooDeep) == "too_deep");
    CHECK(json_fault_name(JsonFault::DuplicateKey) == "duplicate_key");
    CHECK(json_fault_name(JsonFault::NotUtf8) == "not_utf8");
    CHECK(json_fault_name(JsonFault::Malformed) == "malformed");
    CHECK(json_fault_name(JsonFault::kCount) == "unknown");
    std::set<std::string_view> names;
    for (std::size_t i = 0; i < static_cast<std::size_t>(JsonFault::kCount); ++i)
        names.insert(json_fault_name(static_cast<JsonFault>(i)));
    CHECK(names.size() == static_cast<std::size_t>(JsonFault::kCount));
    CHECK(names.count("unknown") == 0);
}

// ── No exception escapes ────────────────────────────────────────────────────

TEST_CASE("strict json: no exception escapes on malformed input", "[outbound_strict_json]") {
    const std::string corpus[] = {
        "{",
        "}",
        "[",
        "]",
        "{]",
        "[}",
        "{\"a\"}",
        "{\"a\":}",
        "{\"a\" 1}",
        "{a:1}",
        "{'a':1}",
        "'a'",
        "nul",
        "tru",
        "fals",
        "nulll",
        "-",
        "--1",
        "01",
        "1.",
        ".1",
        "+1",
        "0x10",
        "1e",
        "1e+",
        "\"abc",
        "\"\\x\"",
        "\"\\u12\"",
        "\"\\uZZZZ\"",
        "\"\\ud800\\uZZZZ\"",
        "\"tab\there\"",
        "\"nl\nhere\"",
        "[1 2]",
        "{,}",
        "[,1]",
        "[1,,2]",
        "{\"a\":1,,\"b\":2}",
        "{\"a\":1 \"b\":2}",
        "[\"a\" \"b\"]",
        "\"\\\"",
        std::string("\0", 1),
        std::string("[\0]", 3),
        std::string("\"\0\"", 3),
        "\xff",
        "\xef\xbb",
        "\xef\xbb\xbf",
        "[\"\\ud800\"]",
        "1e400",
        "18446744073709551616",
        "]]]]",
        "}}}}",
        "{{}}",
        "[[]",
        "[]]",
        "{\"a\":[}",
        "{\"a\":{]}",
        "\"\\uDC00\"",
        "[\"\xc0\x80\"]",
        "{\"\":}",
        "{\"a\":1,\"a\":2",
        "[{\"a\":1,\"a\":2}",
        nested_arrays(33),
        std::string(1000, '{'),
        std::string(1000, ']'),
        "[" + std::string(1000, ',') + "]",
    };
    for (const auto& body : corpus) {
        INFO("body: " << body);
        std::expected<json, JsonFault> r;
        REQUIRE_NOTHROW(r = parse_strict(body, kTestCap));
        CHECK_FALSE(r.has_value());
    }
}

TEST_CASE("strict json: no exception escapes on any single byte or any prefix",
          "[outbound_strict_json]") {
    for (int b = 0; b < 256; ++b) {
        const std::string body(1, static_cast<char>(b));
        INFO("byte: " << b);
        REQUIRE_NOTHROW((void)parse_strict(body, kTestCap));
        // Only a digit is a whole JSON document in one byte.
        CHECK(parse_strict(body, kTestCap).has_value() == (b >= '0' && b <= '9'));
    }
    // Every proper prefix of a document is refused, and none throws.
    const std::string doc =
        R"({"a":[1,-2.5e3,true,null,"x\u00e9\ud83d\ude00"],"b":{"c":{}}, "d":"caf)"
        "\xc3\xa9\"}";
    REQUIRE(parse_strict(doc, kTestCap).has_value());
    for (std::size_t n = 0; n < doc.size(); ++n) {
        const std::string prefix = doc.substr(0, n);
        INFO("prefix: " << prefix);
        std::expected<json, JsonFault> r;
        REQUIRE_NOTHROW(r = parse_strict(prefix, kTestCap));
        CHECK_FALSE(r.has_value());
    }
}

// -- zero_strings ------------------------------------------------------------------------------

namespace {

/// `tree` with every string value replaced by NUL bytes of the same length; keys, numbers, bools,
/// nulls and the shape are as they were. Written out here, not taken from the code under test.
json with_blank_strings(const json& tree) {
    if (tree.is_string())
        return json(std::string(tree.get_ref<const std::string&>().size(), '\0'));
    if (tree.is_object()) {
        json out = json::object();
        for (auto it = tree.begin(); it != tree.end(); ++it)
            out[it.key()] = with_blank_strings(it.value());
        return out;
    }
    if (tree.is_array()) {
        json out = json::array();
        for (const auto& v : tree)
            out.push_back(with_blank_strings(v));
        return out;
    }
    return tree;
}

constexpr std::string_view kLongSecret = "long-secret-value-0123456789-abcdefghij";

} // namespace

TEST_CASE("strict json: zero_strings cannot throw", "[outbound_strict_json]") {
    static_assert(noexcept(zero_strings(std::declval<json&>())));
    SUCCEED();
}

TEST_CASE("strict json: zero_strings zeroes every string at any depth and keeps the shape",
          "[outbound_strict_json]") {
    const std::string body =
        R"({"top":"long-secret-value-0123456789-abcdefghij","short":"ab","empty":"",)"
        R"("n":12,"f":1.5,"t":true,"z":null,)"
        R"("list":["x","long-secret-value-0123456789-abcdefghij",7,["deep-string-in-a-nested-array-0123456789"]],)"
        R"("obj":{"inner":"another-long-string-value-0123456789-abcdefgh","o2":{"o3":"s"}}})";
    auto parsed = parse_strict(body, kTestCap);
    REQUIRE(parsed.has_value());
    const json before = *parsed;
    const json expected = with_blank_strings(before);
    // The control: the expected tree really differs from the original.
    REQUIRE(expected != before);

    zero_strings(*parsed);
    CHECK(*parsed == expected);
    // Keys are not zeroed.
    CHECK(parsed->contains("top"));
    CHECK(parsed->at("obj").contains("inner"));
    // Lengths are kept, and every byte is zero.
    const std::string& top = parsed->at("top").get_ref<const std::string&>();
    CHECK(top.size() == kLongSecret.size());
    CHECK(top == std::string(kLongSecret.size(), '\0'));
    const std::string& deep = parsed->at("list").at(3).at(0).get_ref<const std::string&>();
    CHECK(deep == std::string(deep.size(), '\0'));
    CHECK_FALSE(deep.empty());

    // A second run changes nothing.
    zero_strings(*parsed);
    CHECK(*parsed == expected);
}

TEST_CASE("strict json: zero_strings clears the bytes in place, short and long strings alike",
          "[outbound_strict_json]") {
    // A long string owns a heap block and a short one lives inside the string object. The bytes
    // are read back through the data pointers taken before the call, which stay as they were, so
    // the strings were cleared in place and not replaced.
    json tree = json::array({std::string{kLongSecret}, std::string{"ab"}});
    auto& a = tree[0].get_ref<std::string&>();
    auto& b = tree[1].get_ref<std::string&>();
    const char* a_data = a.data();
    const char* b_data = b.data();
    zero_strings(tree);
    REQUIRE(a.data() == a_data);
    REQUIRE(b.data() == b_data);
    for (std::size_t i = 0; i < kLongSecret.size(); ++i)
        CHECK(a_data[i] == '\0');
    CHECK(b_data[0] == '\0');
    CHECK(b_data[1] == '\0');
}

TEST_CASE("strict json: zero_strings reaches a string at the deepest accepted depth",
          "[outbound_strict_json]") {
    const auto nest = [](std::size_t levels, std::string_view leaf) {
        return std::string(levels, '[') + "\"" + std::string{leaf} + "\"" +
               std::string(levels, ']');
    };
    auto parsed =
        parse_strict(nest(static_cast<std::size_t>(kMaxJsonDepth), kLongSecret), kTestCap);
    REQUIRE(parsed.has_value());
    json* at = &*parsed;
    for (int i = 0; i < kMaxJsonDepth - 1; ++i)
        at = &at->at(0);
    REQUIRE(at->at(0).is_string());
    REQUIRE_NOTHROW(zero_strings(*parsed));
    CHECK(at->at(0).get_ref<const std::string&>() == std::string(kLongSecret.size(), '\0'));

    // The same for objects, the other container.
    std::string objects;
    for (int i = 1; i < kMaxJsonDepth; ++i)
        objects += "{\"k\":";
    objects += "{\"k\":\"" + std::string{kLongSecret} + "\"}";
    objects += std::string(static_cast<std::size_t>(kMaxJsonDepth - 1), '}');
    auto o = parse_strict(objects, kTestCap);
    REQUIRE(o.has_value());
    json* cur = &*o;
    for (int i = 0; i < kMaxJsonDepth - 1; ++i)
        cur = &cur->at("k");
    REQUIRE(cur->at("k").is_string());
    REQUIRE_NOTHROW(zero_strings(*o));
    CHECK(cur->at("k").get_ref<const std::string&>() == std::string(kLongSecret.size(), '\0'));
}

TEST_CASE("strict json: zero_strings leaves a scalar root and a tree without strings alone",
          "[outbound_strict_json]") {
    for (const char* text : {"null", "true", "12", "1.5", "[]", "{}", "[1,[2,{\"a\":3}]]"}) {
        INFO(text);
        auto parsed = parse_strict(text, kTestCap);
        REQUIRE(parsed.has_value());
        const json before = *parsed;
        REQUIRE_NOTHROW(zero_strings(*parsed));
        CHECK(*parsed == before);
    }
    auto root_string = parse_strict("\"abcdefghijklmnopqrstuvwxyz\"", kTestCap);
    REQUIRE(root_string.has_value());
    zero_strings(*root_string);
    CHECK(*root_string == json(std::string(26, '\0')));
}
