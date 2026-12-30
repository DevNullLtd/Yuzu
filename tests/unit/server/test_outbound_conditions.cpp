/**
 * test_outbound_conditions.cpp -- outbound REST engine: the response condition evaluator of
 * outbound_conditions.hpp. A condition compares a value of a vendor's response, or the number of
 * list elements that match, with literals of a pack. The answer is true, false or doubt, and
 * doubt must never be read as either of the other two: a response of an unexpected shape must not
 * settle whether a request took effect. Each case is one shape, with its answer written out.
 *
 * Pure: no I/O, no network, no clock. Fixtures are neutral and hand-written.
 */
#include "outbound_conditions.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <iterator>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "outbound_request_definition.hpp"
#include "outbound_sweep_support.hpp"

using namespace yuzu::server::outbound;
using nlohmann::json;
using namespace std::string_literals;
using Op = ConditionOp;

namespace {

PackPointer ptr(std::string_view text) {
    auto p = parse_pack_pointer(text);
    REQUIRE(p.has_value());
    return *p;
}

RuleLiteral num(std::int64_t n) {
    return n;
}
const RuleLiteral kNull = std::monostate{};

/// `pointer op values`.
Condition on(std::string_view pointer, Op op, std::vector<RuleLiteral> values) {
    Condition c;
    c.pointer = ptr(pointer);
    c.op = op;
    c.values = std::move(values);
    return c;
}

ElementMatch match(std::string_view list, std::string_view field, RuleLiteral equals) {
    return ElementMatch{ptr(list), ptr(field), std::move(equals)};
}

/// `count(list, field == equals) op n`.
Condition count(ElementMatch m, Op op, std::int64_t n) {
    Condition c;
    c.count = std::move(m);
    c.op = op;
    c.values = {n};
    return c;
}

Truth eval(const std::vector<Condition>& when, const json& doc,
           std::size_t visits = kMaxConditionVisits) {
    VisitBudget budget{visits};
    return conditions_hold(when, doc, budget);
}
Truth eval(const Condition& c, const char* body) {
    return eval(std::vector{c}, json::parse(body));
}

/// A document {"items":[{"s":"a"}, ...]} with `n` elements, the last of which has the state "b".
json items(std::size_t n) {
    json list = json::array();
    for (std::size_t i = 0; i < n; ++i)
        list.push_back(json{{"s", i + 1 == n ? "b" : "a"}});
    return json{{"items", std::move(list)}};
}

} // namespace

TEST_CASE("T-SWEEP condition op: every operator compares", "[outbound_conditions]") {
    // Each operator against a value below, equal to and above the literal 5.
    const auto failed = yuzu::server::outbound::test::sweep_failures<Op>([](Op op) {
        Truth below = Truth::Doubt;
        Truth same = Truth::Doubt;
        Truth above = Truth::Doubt;
        constexpr auto F = Truth::False;
        constexpr auto T = Truth::True;
        const auto want = [&](Truth b, Truth s, Truth a) {
            below = b, same = s, above = a;
        };
        switch (op) {
        case Op::Equal:
            want(F, T, F);
            break;
        case Op::NotEqual:
            want(T, F, T);
            break;
        case Op::Less:
            want(T, F, F);
            break;
        case Op::LessOrEqual:
            want(T, T, F);
            break;
        case Op::Greater:
            want(F, F, T);
            break;
        case Op::GreaterOrEqual:
            want(F, T, T);
            break;
        case Op::InSet:
            want(F, T, F);
            break;
        case Op::kCount:
            return false;
        }
        const auto c = on("/n", op, {num(5)});
        return eval(c, R"({"n":4})") == below && eval(c, R"({"n":5})") == same &&
               eval(c, R"({"n":6})") == above;
    });
    CHECK(failed.empty());
}

TEST_CASE("T-COND condition op: missing is false and another type is doubt",
          "[outbound_conditions]") {
    for (std::uint8_t v = 0; v < static_cast<std::uint8_t>(Op::kCount); ++v) {
        const auto op = static_cast<Op>(v);
        const auto c = on("/n", op, {num(5)});
        INFO(name(op));
        CHECK(eval(c, "{}") == Truth::False);
        CHECK(eval(c, R"({"m":5})") == Truth::False);
        CHECK(eval(c, R"({"n":null})") == Truth::False);
        CHECK(eval(c, "null") == Truth::False);
        for (const char* body : {R"({"n":"5"})", R"({"n":5.0})", R"({"n":5.5})", R"({"n":true})",
                                 R"({"n":{}})", R"({"n":[]})", R"({"n":[5]})"}) {
            INFO(body);
            CHECK(eval(c, body) == Truth::Doubt);
        }
    }
    // An operator outside the enum answers nothing.
    for (const auto bad : {Op::kCount, static_cast<Op>(77)}) {
        for (const char* body : {R"({"n":5})", R"({"n":null})", "{}"}) {
            INFO(body);
            CHECK(eval(on("/n", bad, {num(5)}), body) == Truth::Doubt);
            CHECK(eval(count(match("/items", "/s", "b"s), bad, 0), body) == Truth::Doubt);
        }
    }
}

TEST_CASE("condition: a path the document does not have is false or doubt by its shape",
          "[outbound_conditions]") {
    const auto at = [](std::string_view p, const char* body) {
        return eval(on(p, Op::NotEqual, {"x"s}), body);
    };
    // An object without the key, at any depth, and a null on the way: no value there.
    CHECK(at("/a/b/c", "{}") == Truth::False);
    CHECK(at("/a/b/c", R"({"a":{}})") == Truth::False);
    CHECK(at("/a/b", R"({"a":null})") == Truth::False);
    CHECK(at("/a/b/c", R"({"a":{"b":null}})") == Truth::False);
    // An array without the index.
    CHECK(at("/a/0", R"({"a":[]})") == Truth::False);
    CHECK(at("/a/2", R"({"a":["p","q"]})") == Truth::False);
    CHECK(at("/a/1", R"({"a":["p","q"]})") == Truth::True);
    CHECK(at("/a/0/b", R"({"a":[]})") == Truth::False);
    // A value that cannot hold the step: another shape than the pack expects.
    for (const char* body : {R"({"a":"text"})", R"({"a":7})", R"({"a":1.5})", R"({"a":false})",
                             R"({"a":[]})", R"({"a":[{"b":"y"}]})"}) {
        INFO(body);
        CHECK(at("/a/b", body) == Truth::Doubt);
        CHECK(at("/a/b/c", body) == Truth::Doubt);
    }
    // "-" and a number with a leading zero are not indexes.
    for (const char* p : {"/a/-", "/a/01", "/a/00", "/a/1x", "/a/"}) {
        INFO(p);
        CHECK(at(p, R"({"a":["p","q"]})") == Truth::Doubt);
    }
    CHECK(at("/a", R"("text")") == Truth::Doubt);
    CHECK(at("/a", "[1]") == Truth::Doubt);
}

TEST_CASE("condition: eq and ne with every literal type", "[outbound_conditions]") {
    struct Row {
        RuleLiteral literal;
        const char* body;
        Truth eq;
        Truth ne;
    };
    constexpr auto F = Truth::False;
    constexpr auto T = Truth::True;
    constexpr auto D = Truth::Doubt;
    const Row rows[] = {
        {"done"s, R"({"v":"done"})", T, F},
        {"done"s, R"({"v":"Done"})", F, T},
        {"done"s, R"({"v":"done "})", F, T},
        {""s, R"({"v":""})", T, F},
        {""s, R"({"v":null})", F, F},
        {"1"s, R"({"v":1})", D, D},
        {true, R"({"v":true})", T, F},
        {true, R"({"v":false})", F, T},
        {false, R"({"v":0})", D, D},
        {false, R"({"v":"false"})", D, D},
        {num(0), R"({"v":0})", T, F},
        {num(0), R"({"v":-0.0})", D, D},
        {num(1), R"({"v":true})", D, D},
        // The null literal asks whether there is a value, so any other value is a clear answer.
        {kNull, R"({"v":null})", T, F},
        {kNull, R"({"v":"x"})", F, T},
        {kNull, R"({"v":0})", F, T},
        {kNull, R"({"v":[]})", F, T},
        {kNull, "{}", F, F},
    };
    for (const auto& r : rows) {
        INFO(r.body);
        CHECK(eval(on("/v", Op::Equal, {r.literal}), r.body) == r.eq);
        CHECK(eval(on("/v", Op::NotEqual, {r.literal}), r.body) == r.ne);
    }
}

TEST_CASE("condition: integers compare by value over int64 and uint64", "[outbound_conditions]") {
    constexpr auto kMin = std::numeric_limits<std::int64_t>::min();
    constexpr auto kMax = std::numeric_limits<std::int64_t>::max();
    const auto body = [](auto v) {
        return json{{"n", v}};
    };
    const auto holds = [&](auto v, Op op, std::int64_t literal) {
        return eval(std::vector{on("/n", op, {num(literal)})}, body(v)) == Truth::True;
    };
    // Above int64: greater than every literal, never equal to its wrapped value.
    constexpr auto kTop = std::numeric_limits<std::uint64_t>::max();
    CHECK(holds(kTop, Op::Greater, kMax));
    CHECK(holds(kTop, Op::NotEqual, -1));
    CHECK_FALSE(holds(kTop, Op::Equal, -1));
    CHECK_FALSE(holds(kTop, Op::Less, 0));
    CHECK(holds(static_cast<std::uint64_t>(kMax) + 1, Op::Greater, kMax));
    CHECK_FALSE(holds(static_cast<std::uint64_t>(kMax) + 1, Op::Equal, kMin));
    CHECK(holds(static_cast<std::uint64_t>(kMax), Op::Equal, kMax));
    // Below zero, and an unsigned value with a negative literal.
    CHECK(holds(kMin, Op::Equal, kMin));
    CHECK(holds(kMin, Op::Less, 0));
    CHECK(holds(-1, Op::Greater, -2));
    CHECK(holds(std::uint64_t{0}, Op::Greater, -1));
    CHECK(holds(std::uint64_t{3}, Op::Equal, 3));
    CHECK(holds(std::int64_t{3}, Op::Equal, 3));
}

TEST_CASE("condition: in matches any literal of the set", "[outbound_conditions]") {
    const auto states = on("/s", Op::InSet, {"new"s, "open"s, "held"s});
    CHECK(eval(states, R"({"s":"new"})") == Truth::True);
    CHECK(eval(states, R"({"s":"held"})") == Truth::True);
    CHECK(eval(states, R"({"s":"closed"})") == Truth::False);
    CHECK(eval(states, R"({"s":3})") == Truth::Doubt);
    const auto codes = on("/s", Op::InSet, {num(1), num(2)});
    CHECK(eval(codes, R"({"s":2})") == Truth::True);
    CHECK(eval(codes, R"({"s":3})") == Truth::False);
    CHECK(eval(codes, R"({"s":"2"})") == Truth::Doubt);
    CHECK(eval(on("/s", Op::InSet, {true}), R"({"s":true})") == Truth::True);
}

TEST_CASE("condition: a count of matching elements", "[outbound_conditions]") {
    const auto rejected = [](Op op, std::int64_t n) {
        return count(match("/items", "/s", "rejected"s), op, n);
    };
    const char* two = R"({"items":[{"s":"rejected"},{"s":"ok"},{"s":"rejected"}]})";
    CHECK(eval(rejected(Op::Equal, 2), two) == Truth::True);
    CHECK(eval(rejected(Op::Equal, 1), two) == Truth::False);
    CHECK(eval(rejected(Op::NotEqual, 0), two) == Truth::True);
    CHECK(eval(rejected(Op::Greater, 1), two) == Truth::True);
    CHECK(eval(rejected(Op::GreaterOrEqual, 3), two) == Truth::False);
    CHECK(eval(rejected(Op::Less, 3), two) == Truth::True);
    CHECK(eval(rejected(Op::LessOrEqual, 1), two) == Truth::False);

    // An empty list is a count of zero. No list, and a null, are not.
    const auto none = rejected(Op::Equal, 0);
    CHECK(eval(none, R"({"items":[]})") == Truth::True);
    CHECK(eval(none, R"({"items":[{"s":"ok"},{"s":null}]})") == Truth::True);
    CHECK(eval(none, "{}") == Truth::False);
    CHECK(eval(none, R"({"items":null})") == Truth::False);

    // A list this evaluator cannot read in full decides nothing, wherever the bad element is.
    for (const char* body :
         {R"({"items":{}})", R"({"items":"none"})", R"({"items":0})", R"({"items":["ok"]})",
          R"({"items":[null]})", R"({"items":[{}]})", R"({"items":[{"s":1}]})",
          R"({"items":[{"s":"ok"},{"t":"ok"}]})", R"({"items":[{"s":"rejected"},[]]})",
          R"({"items":[{"s":{"v":"ok"}}]})"}) {
        INFO(body);
        CHECK(eval(none, body) == Truth::Doubt);
        CHECK(eval(rejected(Op::GreaterOrEqual, 1), body) == Truth::Doubt);
    }

    // The body itself may be the list, and the field may be deeper than one step.
    CHECK(eval(count(match("", "/a/s", num(3)), Op::Equal, 1),
               R"([{"a":{"s":3}},{"a":{"s":4}}])") == Truth::True);
    // The null literal counts the elements whose field is null; any other value is not one.
    CHECK(eval(count(match("/items", "/s", kNull), Op::Equal, 1),
               R"({"items":[{"s":null},{"s":"x"},{"s":7}]})") == Truth::True);
    CHECK(eval(count(match("/items", "/s", true), Op::Equal, 1),
               R"({"items":[{"s":true},{"s":false}]})") == Truth::True);
}

TEST_CASE("condition: a list of 1,000 elements is read and one of 1,001 is doubt",
          "[outbound_conditions]") {
    STATIC_REQUIRE(kMaxConditionListElements == 1000);
    const auto one = std::vector{count(match("/items", "/s", "b"s), Op::Equal, 1)};
    CHECK(eval(one, items(1000)) == Truth::True);
    CHECK(eval(one, items(1001)) == Truth::Doubt);
    VisitBudget budget;
    CHECK(first_match(match("/items", "/s", "b"s), items(1000), budget).found == Truth::True);
    CHECK(first_match(match("/items", "/s", "a"s), items(1001), budget).found == Truth::Doubt);
}

TEST_CASE("condition: every element read takes from one visit budget", "[outbound_conditions]") {
    STATIC_REQUIRE(kMaxConditionVisits == 10'000);
    const auto c = count(match("/items", "/s", "b"s), Op::Equal, 1);
    const auto doc = items(5);
    CHECK(eval(std::vector{c}, doc, 5) == Truth::True);
    CHECK(eval(std::vector{c}, doc, 4) == Truth::Doubt);
    // Two conditions share it.
    CHECK(eval(std::vector{c, c}, doc, 10) == Truth::True);
    CHECK(eval(std::vector{c, c}, doc, 9) == Truth::Doubt);
    // So do a condition and a first match after it, which reads only up to its element.
    VisitBudget budget{8};
    CHECK(conditions_hold(std::vector{c}, doc, budget) == Truth::True);
    CHECK(first_match(match("/items", "/s", "a"s), doc, budget).found == Truth::True);
    CHECK(first_match(match("/items", "/s", "b"s), doc, budget).found == Truth::Doubt);
    // The default budget is the whole of it.
    VisitBudget whole;
    std::size_t taken = 0;
    while (whole.take())
        ++taken;
    CHECK(taken == 10'000);
    CHECK_FALSE(whole.take());
}

TEST_CASE("conditions: false wins over doubt, doubt over true, in any order",
          "[outbound_conditions]") {
    const json doc = json::parse(R"({"n":1})");
    const auto t = on("/n", Op::Equal, {num(1)});
    const auto f = on("/n", Op::Equal, {num(2)});
    const auto d = on("/n", Op::Equal, {"1"s});
    REQUIRE(eval(std::vector{t}, doc) == Truth::True);
    REQUIRE(eval(std::vector{f}, doc) == Truth::False);
    REQUIRE(eval(std::vector{d}, doc) == Truth::Doubt);
    CHECK(eval(std::vector<Condition>{}, doc) == Truth::True);
    CHECK(eval(std::vector{t, t}, doc) == Truth::True);
    CHECK(eval(std::vector{t, f}, doc) == Truth::False);
    CHECK(eval(std::vector{f, t}, doc) == Truth::False);
    CHECK(eval(std::vector{t, d}, doc) == Truth::Doubt);
    CHECK(eval(std::vector{d, t}, doc) == Truth::Doubt);
    CHECK(eval(std::vector{d, f}, doc) == Truth::False);
    CHECK(eval(std::vector{f, d}, doc) == Truth::False);
    CHECK(eval(std::vector{t, d, f}, doc) == Truth::False);
}

TEST_CASE("condition: no subject or two, or a literal the operator does not take, is doubt",
          "[outbound_conditions]") {
    const char* body = R"({"n":5,"items":[]})";
    auto both = on("/n", Op::Equal, {num(5)});
    both.count = match("/items", "/s", "b"s);
    CHECK(eval(both, body) == Truth::Doubt);
    auto neither = on("/n", Op::Equal, {num(5)});
    neither.pointer.reset();
    CHECK(eval(neither, body) == Truth::Doubt);
    CHECK(eval(on("/n", Op::Equal, {}), body) == Truth::Doubt);
    CHECK(eval(on("/n", Op::InSet, {}), body) == Truth::Doubt);
    CHECK(eval(on("/n", Op::Less, {"9"s}), body) == Truth::Doubt);
}

TEST_CASE("first_match: the first element in order, or why there is none",
          "[outbound_conditions]") {
    const auto find = [](const json& doc, RuleLiteral equals = "b"s) {
        VisitBudget budget;
        return first_match(match("/items", "/s", std::move(equals)), doc, budget);
    };
    const json doc =
        json::parse(R"({"items":[{"s":"a","id":1},{"s":"b","id":2},{"s":"b","id":3}]})");
    const auto hit = find(doc);
    CHECK(hit.found == Truth::True);
    REQUIRE(hit.element != nullptr);
    CHECK(hit.element == &doc["items"][1]);

    const auto none = [&](const char* body, Truth why) {
        INFO(body);
        const json d = json::parse(body);
        const auto r = find(d);
        CHECK(r.found == why);
        CHECK(r.element == nullptr);
    };
    none(R"({"items":[{"s":"a"}]})", Truth::False);
    none(R"({"items":[]})", Truth::False);
    none(R"({"items":null})", Truth::False);
    none("{}", Truth::False);
    none(R"({"items":{"s":"b"}})", Truth::Doubt);
    // An element before the match that cannot be read could have been the first match.
    none(R"({"items":[{"id":1},{"s":"b"}]})", Truth::Doubt);
    none(R"({"items":[7,{"s":"b"}]})", Truth::Doubt);
    none(R"({"items":[{"s":2},{"s":"b"}]})", Truth::Doubt);

    // One after it is not looked at, and a null field is a readable element that does not match.
    const json after = json::parse(R"({"items":[{"s":null},{"s":"b"},7]})");
    CHECK(find(after).element == &after["items"][1]);
    CHECK(find(after, kNull).element == &after["items"][0]);
}

TEST_CASE("condition op: the contract rows name their tests", "[outbound_conditions]") {
    CHECK(std::size(kRowsConditionOp) == 7);
    for (const auto& r : kRowsConditionOp) {
        CHECK(r.positive_test == "T-SWEEP condition op: every operator compares");
        CHECK(r.negative_test == "T-COND condition op: missing is false and another type is doubt");
    }
}
