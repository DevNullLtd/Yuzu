/**
 * test_outbound_extraction.cpp -- PR 1.1c-2 (outbound REST engine): extract_one() of
 * outbound_outcome_rules.hpp, the one place a value is read out of a vendor response to be kept
 * (a record id, a reference). A value that is kept must be one scalar of clean text: each fault
 * below is a response that must not put an object, a control byte, a huge string or bytes that
 * are not UTF-8 into stored data. Each case has a positive twin.
 *
 * Pure: no I/O, no network, no clock. Fixtures are neutral and hand-written; every expected value
 * and fault code is written out.
 */
#include "outbound_outcome_rules.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iterator>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "outbound_request_definition.hpp"
#include "outbound_sweep_support.hpp"

using namespace yuzu::server::outbound;
using nlohmann::json;
using namespace std::string_literals;
using Hdrs = std::vector<std::pair<std::string, std::string>>;

namespace {

PackPointer ptr(std::string_view text) {
    auto p = parse_pack_pointer(text);
    REQUIRE(p.has_value());
    return *p;
}

ExtractionSpec json_spec(std::string_view p) {
    ExtractionSpec e;
    e.name = "value";
    e.source = ExtractionSource::JsonPointer;
    e.pointer = ptr(p);
    return e;
}

/// The field at `p` of the first element of /items whose /s is "b".
ExtractionSpec first_spec(std::string_view p) {
    ExtractionSpec e = json_spec(p);
    e.source = ExtractionSource::FirstElement;
    e.first = ElementMatch{ptr("/items"), ptr("/s"), "b"s};
    return e;
}

ExtractionSpec header_spec(std::string header) {
    ExtractionSpec e;
    e.name = "value";
    e.source = ExtractionSource::ResponseHeader;
    e.header = std::move(header);
    return e;
}

/// The value of `p` in the parsed `body`, or the fault.
std::expected<std::string, ExtractFault> from_body(std::string_view p, const char* body) {
    const json doc = json::parse(body);
    return extract_one(json_spec(p), &doc, {});
}

std::expected<std::string, ExtractFault> from_header(std::string header, const Hdrs& headers) {
    return extract_one(header_spec(std::move(header)), nullptr, HeaderView{headers});
}

} // namespace

TEST_CASE("T29 extract_one: string, integer, bool", "[outbound_extraction]") {
    CHECK(from_body("/v", R"({"v":"abc"})") == std::expected<std::string, ExtractFault>{"abc"});
    CHECK(from_body("/v", R"({"v":""})") == std::expected<std::string, ExtractFault>{""});
    CHECK(from_body("/v", R"({"v":"a b/c?d=e"})") ==
          std::expected<std::string, ExtractFault>{"a b/c?d=e"});
    CHECK(from_body("/v", R"({"v":"é"})") == std::expected<std::string, ExtractFault>{"\xC3\xA9"});
    CHECK(from_body("/v", R"({"v":42})") == std::expected<std::string, ExtractFault>{"42"});
    CHECK(from_body("/v", R"({"v":0})") == std::expected<std::string, ExtractFault>{"0"});
    CHECK(from_body("/v", R"({"v":-7})") == std::expected<std::string, ExtractFault>{"-7"});
    CHECK(from_body("/v", R"({"v":9223372036854775807})") ==
          std::expected<std::string, ExtractFault>{"9223372036854775807"});
    CHECK(from_body("/v", R"({"v":-9223372036854775808})") ==
          std::expected<std::string, ExtractFault>{"-9223372036854775808"});
    CHECK(from_body("/v", R"({"v":18446744073709551615})") ==
          std::expected<std::string, ExtractFault>{"18446744073709551615"});
    CHECK(from_body("/v", R"({"v":true})") == std::expected<std::string, ExtractFault>{"true"});
    CHECK(from_body("/v", R"({"v":false})") == std::expected<std::string, ExtractFault>{"false"});
    // At depth, through an array.
    CHECK(from_body("/a/1/b", R"({"a":[0,{"b":"x"}]})") ==
          std::expected<std::string, ExtractFault>{"x"});
}

TEST_CASE("T29 extract_one: a reference of empty text or a boolean is unreadable",
          "[outbound_extraction]") {
    // A reference must name a record: "" names nothing and true or false is not an identifier.
    // Only a spec marked as the reference is held to this; the same values stay readable for any
    // other spec (the case above).
    auto ref_spec = [](std::string_view p) {
        ExtractionSpec e = json_spec(p);
        e.is_reference = true;
        return e;
    };
    const auto read_ref = [&](const char* body) {
        const json doc = json::parse(body);
        return extract_one(ref_spec("/v"), &doc, {});
    };
    const auto empty = read_ref(R"({"v":""})");
    REQUIRE_FALSE(empty.has_value());
    CHECK(empty.error() == ExtractFault::Absent);
    for (const char* body : {R"({"v":true})", R"({"v":false})"}) {
        INFO(body);
        const auto r = read_ref(body);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ExtractFault::NotScalar);
    }
    // Positive twins: any other string, and the integer 0, name a record.
    CHECK(read_ref(R"({"v":"0"})") == std::expected<std::string, ExtractFault>{"0"});
    CHECK(read_ref(R"({"v":" "})") == std::expected<std::string, ExtractFault>{" "});
    CHECK(read_ref(R"({"v":0})") == std::expected<std::string, ExtractFault>{"0"});
    CHECK(read_ref(R"({"v":"false"})") == std::expected<std::string, ExtractFault>{"false"});
    // A header reference with an empty value names nothing either; a non-reference header spec
    // keeps the empty value.
    ExtractionSpec header_ref = header_spec("Location");
    header_ref.is_reference = true;
    const Hdrs empty_header = {{"Location", ""}};
    const auto h = extract_one(header_ref, nullptr, HeaderView{empty_header});
    REQUIRE_FALSE(h.has_value());
    CHECK(h.error() == ExtractFault::Absent);
    CHECK(from_header("Location", empty_header) == std::expected<std::string, ExtractFault>{""});
}

TEST_CASE("T29 extract_one: float, null, object, array give NotScalar", "[outbound_extraction]") {
    for (const char* body : {R"({"v":1.5})", R"({"v":5.0})", R"({"v":1e3})", R"({"v":null})",
                             R"({"v":{}})", R"({"v":{"a":1}})", R"({"v":[]})", R"({"v":[1]})"}) {
        INFO(body);
        const auto r = from_body("/v", body);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ExtractFault::NotScalar);
    }
}

TEST_CASE("T29 extract_one: missing pointer and null scope give Absent", "[outbound_extraction]") {
    for (const auto& [p, body] :
         std::vector<std::pair<const char*, const char*>>{{"/missing", R"({"v":1})"},
                                                          {"/v/x", R"({"v":1})"},
                                                          {"/v/0", R"({"v":"s"})"},
                                                          {"/a/5", R"({"a":[1]})"},
                                                          {"/a/-", R"({"a":[1]})"},
                                                          {"/a/01", R"({"a":[1,2]})"}}) {
        INFO(p << " in " << body);
        const auto r = from_body(p, body);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ExtractFault::Absent);
    }
    // A null scope (the body was unusable): a pointer spec is Absent.
    const auto none = extract_one(json_spec("/v"), nullptr, {});
    REQUIRE_FALSE(none.has_value());
    CHECK(none.error() == ExtractFault::Absent);
    // The root pointer reads the whole document, which is not a scalar unless it is one.
    const json scalar = json::parse("7");
    CHECK(extract_one(json_spec(""), &scalar, {}) == std::expected<std::string, ExtractFault>{"7"});
    const json obj = json::parse("{}");
    CHECK(extract_one(json_spec(""), &obj, {}).error() == ExtractFault::NotScalar);
}

TEST_CASE("T29 extract_one: 1 KiB accepted, 1 KiB + 1 TooLong", "[outbound_extraction]") {
    STATIC_REQUIRE(kMaxExtractedBytes == 1024);
    const json at_cap = json{{"v", std::string(kMaxExtractedBytes, 'a')}};
    const json over = json{{"v", std::string(kMaxExtractedBytes + 1, 'a')}};
    const auto ok = extract_one(json_spec("/v"), &at_cap, {});
    REQUIRE(ok.has_value());
    CHECK(ok->size() == kMaxExtractedBytes);
    const auto bad = extract_one(json_spec("/v"), &over, {});
    REQUIRE_FALSE(bad.has_value());
    CHECK(bad.error() == ExtractFault::TooLong);
    // A header value too: and the length check comes first, before the byte checks.
    const Hdrs long_header = {{"X-Ref", std::string(kMaxExtractedBytes, 'a')}};
    CHECK(from_header("X-Ref", long_header).has_value());
    const Hdrs too_long = {{"X-Ref", std::string(kMaxExtractedBytes + 1, 'a')}};
    CHECK(from_header("X-Ref", too_long).error() == ExtractFault::TooLong);
    const Hdrs long_and_bad = {{"X-Ref", std::string(kMaxExtractedBytes, 'a') + "\x01\xff"}};
    CHECK(from_header("X-Ref", long_and_bad).error() == ExtractFault::TooLong);
}

TEST_CASE("T29 extract_one: control byte and decoded \\u0000 refused", "[outbound_extraction]") {
    // Strict JSON refuses an escaped NUL, so a value holding one is built by hand here.
    json nul = json::object();
    nul["v"] = std::string("a\0b", 3);
    const auto n = extract_one(json_spec("/v"), &nul, {});
    REQUIRE_FALSE(n.has_value());
    CHECK(n.error() == ExtractFault::ControlByte);
    for (const char* body : {R"({"v":"a\nb"})", R"({"v":"a\tb"})", R"({"v":"\u0001"})",
                             R"({"v":"\u001f"})", R"({"v":"\u007f"})", R"({"v":"\r"})"}) {
        INFO(body);
        const auto r = from_body("/v", body);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ExtractFault::ControlByte);
    }
    // 0x20 (space) and 0x7e (tilde) are not control bytes.
    CHECK(from_body("/v", R"({"v":" ~ "})") == std::expected<std::string, ExtractFault>{" ~ "});
    // A header value: a control byte is refused before the UTF-8 check.
    for (const char* v : {"a\x01z", "a\x7f", "\xff\x01"}) {
        const Hdrs h = {{"X-Ref", v}};
        INFO(v);
        CHECK(from_header("X-Ref", h).error() == ExtractFault::ControlByte);
    }
}

TEST_CASE("T29 extract_one: header first occurrence, ignoring case, URL kept as text, non-UTF-8 "
          "refused",
          "[outbound_extraction]") {
    const Hdrs h = {
        {"X-Other", "no"}, {"LOCATION", "https://host.example/a?b=c#d"}, {"location", "second"}};
    // The first occurrence of the name, compared ignoring case; kept byte for byte.
    CHECK(from_header("Location", h) ==
          std::expected<std::string, ExtractFault>{"https://host.example/a?b=c#d"});
    CHECK(from_header("location", h) ==
          std::expected<std::string, ExtractFault>{"https://host.example/a?b=c#d"});
    CHECK(from_header("X-Other", h) == std::expected<std::string, ExtractFault>{"no"});
    // Not found, and a prefix or a longer name is not the name.
    CHECK(from_header("X-Missing", h).error() == ExtractFault::Absent);
    CHECK(from_header("Locatio", h).error() == ExtractFault::Absent);
    CHECK(from_header("Location2", h).error() == ExtractFault::Absent);
    CHECK(from_header("X-Any", {}).error() == ExtractFault::Absent);
    // A date or a number is not parsed or normalised: it is text.
    const Hdrs d = {{"X-Date", "Sun, 06 Nov 1994 08:49:37 GMT"}, {"X-N", "007"}, {"X-E", ""}};
    CHECK(from_header("X-Date", d) ==
          std::expected<std::string, ExtractFault>{"Sun, 06 Nov 1994 08:49:37 GMT"});
    CHECK(from_header("X-N", d) == std::expected<std::string, ExtractFault>{"007"});
    CHECK(from_header("X-E", d) == std::expected<std::string, ExtractFault>{""});
    // Well-formed UTF-8 passes; bytes that are not UTF-8 are refused.
    const Hdrs ok = {{"X-U", "caf\xC3\xA9"}};
    CHECK(from_header("X-U", ok) == std::expected<std::string, ExtractFault>{"caf\xC3\xA9"});
    for (const char* bad : {"\xC3\x28", "\xFF", "\xC0\xAF", "\xED\xA0\x80", "ab\x80"}) {
        const Hdrs b = {{"X-U", bad}};
        INFO(bad);
        CHECK(from_header("X-U", b).error() == ExtractFault::NotUtf8);
    }
    // A header spec reads headers only, never the scope; a JSON spec never reads headers.
    const json doc = json::parse(R"({"Location":"from-body"})");
    CHECK(extract_one(header_spec("Location"), &doc, HeaderView{h}) ==
          std::expected<std::string, ExtractFault>{"https://host.example/a?b=c#d"});
    CHECK(extract_one(header_spec("Location"), &doc, {}).error() == ExtractFault::Absent);
    CHECK(extract_one(json_spec("/Location"), &doc, HeaderView{h}) ==
          std::expected<std::string, ExtractFault>{"from-body"});
    CHECK(extract_one(json_spec("/Other"), &doc, HeaderView{h}).error() == ExtractFault::Absent);
}

TEST_CASE("T-SWEEP extraction source: every source extracts", "[outbound_extraction]") {
    const json doc = json::parse(
        R"({"v":"from-body","items":[{"s":"a","v":"no"},{"s":"b","v":"from-element"}]})");
    const Hdrs headers = {{"X-V", "from-header"}};
    const auto failed =
        yuzu::server::outbound::test::sweep_failures<ExtractionSource>([&](ExtractionSource s) {
            ExtractionSpec e;
            e.name = "value";
            e.source = s;
            std::string want;
            switch (s) {
            case ExtractionSource::JsonPointer:
                e.pointer = ptr("/v");
                want = "from-body";
                break;
            case ExtractionSource::ResponseHeader:
                e.header = "x-v";
                want = "from-header";
                break;
            case ExtractionSource::FirstElement:
                e = first_spec("/v");
                want = "from-element";
                break;
            case ExtractionSource::kCount:
                return false;
            }
            const auto r = extract_one(e, &doc, HeaderView{headers});
            return r.has_value() && *r == want;
        });
    CHECK(failed.empty());
}

TEST_CASE("T-EXT extraction source: faults per source", "[outbound_extraction]") {
    const json doc = json::parse(
        R"({"n":null,"o":{},"s":"a\nb","items":[{"s":"b","n":null,"o":{},"c":"a\nb"}]})");
    const Hdrs headers = {{"X-Bad", "\xFF"}, {"X-Ctl", "a\x01"}};
    struct Case {
        ExtractionSource source;
        const char* where; // a pointer or a header name
        ExtractFault fault;
    };
    const Case cases[] = {
        {ExtractionSource::JsonPointer, "/missing", ExtractFault::Absent},
        {ExtractionSource::JsonPointer, "/n", ExtractFault::NotScalar},
        {ExtractionSource::JsonPointer, "/o", ExtractFault::NotScalar},
        {ExtractionSource::JsonPointer, "/s", ExtractFault::ControlByte},
        {ExtractionSource::FirstElement, "/missing", ExtractFault::Absent},
        {ExtractionSource::FirstElement, "/n", ExtractFault::NotScalar},
        {ExtractionSource::FirstElement, "/o", ExtractFault::NotScalar},
        {ExtractionSource::FirstElement, "/c", ExtractFault::ControlByte},
        {ExtractionSource::ResponseHeader, "X-Missing", ExtractFault::Absent},
        {ExtractionSource::ResponseHeader, "X-Bad", ExtractFault::NotUtf8},
        {ExtractionSource::ResponseHeader, "X-Ctl", ExtractFault::ControlByte},
    };
    for (const auto& c : cases) {
        ExtractionSpec e;
        e.name = "value";
        e.source = c.source;
        if (c.source == ExtractionSource::JsonPointer)
            e.pointer = ptr(c.where);
        else if (c.source == ExtractionSource::FirstElement)
            e = first_spec(c.where);
        else
            e.header = c.where;
        INFO(c.where);
        const auto r = extract_one(e, &doc, HeaderView{headers});
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == c.fault);
    }
    // A source outside the enum reads nothing: Absent, never a value.
    for (const auto bad : {ExtractionSource::kCount, static_cast<ExtractionSource>(77)}) {
        ExtractionSpec e;
        e.name = "value";
        e.source = bad;
        e.pointer = ptr("/s");
        e.header = "X-Bad";
        const auto r = extract_one(e, &doc, HeaderView{headers});
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ExtractFault::Absent);
    }
}

TEST_CASE("T-EXT first element: no match and a match in doubt are Absent, never a later element",
          "[outbound_extraction]") {
    const auto read = [](const char* body) {
        const json doc = json::parse(body);
        return extract_one(first_spec("/id"), &doc, {});
    };
    using Got = std::expected<std::string, ExtractFault>;
    CHECK(read(R"({"items":[{"s":"a","id":1},{"s":"b","id":2},{"s":"b","id":3}]})") == Got{"2"});
    for (const char* body :
         {R"({"items":[]})", R"({"items":[{"s":"a","id":1}]})", "{}", R"({"items":null})",
          R"({"items":{"s":"b","id":1}})", R"({"items":[{"id":1},{"s":"b","id":2}]})",
          R"({"items":[{"s":"b"},{"s":"b","id":2}]})"}) {
        INFO(body);
        CHECK(read(body) == Got{std::unexpected(ExtractFault::Absent)});
    }
    // No body, no match declared, and a spent budget.
    CHECK(extract_one(first_spec("/id"), nullptr, {}) ==
          Got{std::unexpected(ExtractFault::Absent)});
    const json doc = json::parse(R"({"items":[{"s":"a"},{"s":"b","id":2}]})");
    auto undeclared = first_spec("/id");
    undeclared.first.reset();
    CHECK(extract_one(undeclared, &doc, {}) == Got{std::unexpected(ExtractFault::Absent)});
    VisitBudget two{2};
    CHECK(extract_one(first_spec("/id"), &doc, {}, two) == Got{"2"});
    VisitBudget one{1};
    CHECK(extract_one(first_spec("/id"), &doc, {}, one) ==
          Got{std::unexpected(ExtractFault::Absent)});
}

TEST_CASE("extraction splits values from the reference", "[outbound_extraction]") {
    RequestDefinition d;
    d.id = "create_item";
    d.effect = Effect::Mutation;
    d.method = HttpMethod::Post;
    d.path_segments = {Constant{"items"}};
    d.guarantee = NoGuaranteeDecl{};
    d.rules = {OutcomeRule{200, 299, std::nullopt, std::nullopt, RuleOutcome::Delivered}};
    ExtractionSpec a = json_spec("/a");
    a.name = "first";
    ExtractionSpec ref = header_spec("Location");
    ref.name = "where";
    ref.is_reference = true;
    ExtractionSpec b = json_spec("/b");
    b.name = "second";
    d.extraction = {a, ref, b};
    REQUIRE_FALSE(validate_definition(d).has_value());

    const Hdrs headers = {{"Location", "/items/1"}};
    const std::string body = R"({"a":"one","b":2})";
    const auto v = evaluate_response(d, CompleteResponse{200, HeaderView{headers}, body, false},
                                     EvalContext{std::chrono::system_clock::time_point{},
                                                 std::chrono::system_clock::time_point{}});
    CHECK(v.evaluation.outcome == ContractOutcome::Delivered);
    // Definition order, the reference not repeated among the values.
    const std::vector<std::pair<std::string, std::string>> values = {{"first", "one"},
                                                                     {"second", "2"}};
    CHECK(v.extracted.values == values);
    CHECK(v.extracted.reference == std::optional<std::string>{"/items/1"});
    CHECK(v.extracted.faults.empty());
}

TEST_CASE(
    "T29 probe reference: read from the one matching row by the reference rules of extract_one",
    "[outbound_extraction]") {
    RequestDefinition d;
    d.id = "find_record";
    d.effect = Effect::Read;
    d.method = HttpMethod::Get;
    d.path_segments = {Constant{"records"}};
    d.query = {QueryParam{"filter", KeyFilter{"ref"}}, QueryParam{"limit", Constant{"2"}}};
    d.matches = ProbeMatch{ptr("/result"), ptr("/ref"), ptr("/meta/id")};
    REQUIRE_FALSE(validate_definition(d).has_value());

    const EvalContext ctx{std::chrono::system_clock::time_point{},
                          std::chrono::system_clock::time_point{}};
    const auto probe_row = [&](const std::string& value) {
        const std::string body = R"({"result":[{"ref":"k1","meta":{"id":)" + value + R"(}}]})";
        return evaluate_probe(d, "k1", CompleteResponse{200, {}, body, false}, ctx);
    };
    // The same value, as extract_one would read it from the row as a reference spec.
    ExtractionSpec spec;
    spec.name = "reference";
    spec.source = ExtractionSource::JsonPointer;
    spec.pointer = ptr("/meta/id");
    spec.is_reference = true;

    const std::string long_text = "\"" + std::string(kMaxExtractedBytes + 1, 'x') + "\"";
    const std::string exact_text = "\"" + std::string(kMaxExtractedBytes, 'x') + "\"";
    for (const std::string& value :
         {std::string(R"("r-1")"), std::string("7"), std::string("-7"), std::string(R"("")"),
          std::string("true"), std::string("false"), std::string("null"), std::string("1.5"),
          std::string("{}"), std::string("[]"), std::string(R"("a\u0001b")"),
          std::string(R"("a\u0000b")"), long_text, exact_text}) {
        INFO(value);
        const json row = json::parse(R"({"meta":{"id":)" + value + "}}", nullptr, false);
        const auto want =
            row.is_discarded()
                ? std::expected<std::string, ExtractFault>{std::unexpected(ExtractFault::NotUtf8)}
                : extract_one(spec, &row, {});
        const auto v = probe_row(value);
        if (!v.finding.has_value()) {
            // The row itself did not parse as strict JSON: no finding, nothing read.
            CHECK_FALSE(want.has_value());
            continue;
        }
        CHECK(*v.finding == ProbeFinding::One);
        CHECK(v.reference.has_value() == want.has_value());
        if (want.has_value())
            CHECK(v.reference == std::optional<std::string>{*want});
        else
            CHECK(v.reference_fault == std::optional<ExtractFault>{want.error()});
    }
}
