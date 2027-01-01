/**
 * test_outbound_render.cpp -- PR 1.1c-1 (outbound REST engine): the request renderer of
 * outbound_render.hpp. render() turns a request definition and the values of its variables into
 * the bytes of one request: the path and query, the headers, the JSON body. Every variable goes
 * through the encoder for the place it lands in, so each refusal below is a value (or a
 * definition) that must not reach the wire, and many have a positive twin that still renders.
 * canonical_variable_bytes() is the digest input for the payload binding of a later PR.
 *
 * Pure: no I/O, no network, no clock. Fixtures are neutral and hand-written; every expected
 * request, fault code and byte string is written out, except that a few checks compare two
 * outputs of the code under test with each other.
 */
#include "outbound_render.hpp"

#include "outbound_encoders.hpp"
#include "outbound_header_names.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <iterator>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include "outbound_request_definition.hpp"
#include "outbound_sweep_support.hpp"

using namespace yuzu::server::outbound;
using nlohmann::json;
using namespace std::string_literals;
using namespace std::string_view_literals;
using Fault = RenderFault;

namespace {

VariableSpec string_var(std::string name, std::size_t max_len = 64) {
    VariableSpec v;
    v.name = std::move(name);
    v.type = VariableType::String;
    v.max_len = max_len;
    return v;
}

VariableSpec int_var(std::string name, std::int64_t lo = std::numeric_limits<std::int64_t>::min(),
                     std::int64_t hi = std::numeric_limits<std::int64_t>::max()) {
    VariableSpec v;
    v.name = std::move(name);
    v.type = VariableType::Integer;
    v.min = lo;
    v.max = hi;
    return v;
}

VariableSpec bool_var(std::string name) {
    VariableSpec v;
    v.name = std::move(name);
    v.type = VariableType::Boolean;
    return v;
}

/// A valid class D mutation: POST /records/{item}?mode=strict, one header, a JSON body.
RequestDefinition mutation_d() {
    RequestDefinition d;
    d.id = "create_item";
    d.effect = Effect::Mutation;
    d.method = HttpMethod::Post;
    d.path_segments = {Constant{"records"}, VariableRef{"item"}};
    d.query = {QueryParam{"mode", Constant{"strict"}}};
    d.headers = {HeaderTemplate{"X-Request-Id", {Constant{"req-"}, VariableRef{"item"}}}};
    d.body_template = json::parse(R"({"name":{"$var":"item"},"kind":"fixed","n":3})");
    d.variables = {string_var("item")};
    d.rules = {OutcomeRule{200, 299, std::nullopt, std::nullopt, RuleOutcome::Delivered}};
    d.guarantee = NoGuaranteeDecl{};
    return d;
}

/// A mutation with nothing in it but a method: the base the bound tests build on.
RequestDefinition bare() {
    RequestDefinition d = mutation_d();
    d.path_segments.clear();
    d.query.clear();
    d.headers.clear();
    d.body_template.reset();
    d.variables.clear();
    return d;
}

/// A plain read: GET /records/{item}?mode=strict, no body.
RequestDefinition read_plain() {
    RequestDefinition d = mutation_d();
    d.id = "get_item";
    d.effect = Effect::Read;
    d.method = HttpMethod::Get;
    d.body_template.reset();
    d.guarantee.reset();
    return d;
}

PackPointer ptr(std::string_view text) {
    auto p = parse_pack_pointer(text);
    REQUIRE(p.has_value());
    return *p;
}

/// A class A mutation whose key rides in the body at /ref and is also the last path segment.
RequestDefinition mutation_a_body() {
    RequestDefinition d = mutation_d();
    d.id = "create_keyed";
    d.path_segments = {Constant{"records"}, VariableRef{"item"}, WireKeyRef{}};
    d.body_template = json::parse(R"({"ref":{"$wire_key":true},"name":{"$var":"item"}})");
    ReceiverDedupDecl a;
    a.carrier = KeyCarrier::BodyPointer;
    a.body_pointer = ptr("/ref");
    a.scope = DedupScope::Account;
    a.same_key_diff = SameKeyDifferentPayload::Refused;
    a.window = std::chrono::hours{24};
    d.guarantee = a;
    return d;
}

/// A class A mutation whose key rides in a header the renderer adds.
RequestDefinition mutation_a_header() {
    RequestDefinition d = mutation_d();
    d.id = "create_keyed_h";
    ReceiverDedupDecl a;
    a.carrier = KeyCarrier::Header;
    a.header = "Idempotency-Key";
    a.scope = DedupScope::Credential;
    a.same_key_diff = SameKeyDifferentPayload::ReturnsOriginal;
    a.window = std::chrono::seconds{1};
    d.guarantee = a;
    return d;
}

/// A class C mutation: the key rides in the body at /ref and is also the last path segment. The
/// check request is `probe_read()`.
RequestDefinition probe_mutation() {
    RequestDefinition d = mutation_d();
    d.id = "create_probed";
    d.path_segments = {Constant{"records"}, VariableRef{"item"}, WireKeyRef{}};
    d.body_template = json::parse(R"({"ref":{"$wire_key":true},"name":{"$var":"item"}})");
    ProbeReconcileDecl c;
    c.body_pointer = ptr("/ref");
    c.probe = "find_record";
    c.settle_delay = std::chrono::seconds{30};
    c.on_absent = OnAbsent::Hold;
    d.guarantee = c;
    return d;
}

/// The check request of a class C mutation: GET /records?filter=ref%3D<key>&limit=2, no variables.
RequestDefinition probe_read() {
    RequestDefinition d = bare();
    d.id = "find_record";
    d.effect = Effect::Read;
    d.method = HttpMethod::Get;
    d.guarantee.reset();
    d.path_segments = {Constant{"records"}};
    d.query = {QueryParam{"filter", KeyFilter{"ref"}}, QueryParam{"limit", Constant{"2"}}};
    d.rules = {OutcomeRule{200, 299, std::nullopt, std::nullopt, RuleOutcome::Delivered}};
    d.matches = ProbeMatch{ptr("/result"), ptr("/ref"), ptr("/id")};
    return d;
}

using Vals = VariableValues;

/// render() with the inputs spelled out one by one.
std::expected<RenderedRequest, RenderFault>
go(const RequestDefinition& d, const Vals& v, std::string_view prefix = "",
   std::string_view key = "", const AuthInjection& auth = {}, std::string_view request_id = "") {
    return render(d, RenderInput{prefix, auth, v, key, request_id});
}

std::optional<RenderFault> fault_of(const RequestDefinition& d, const Vals& v,
                                    std::string_view prefix = "", std::string_view key = "",
                                    const AuthInjection& auth = {},
                                    std::string_view request_id = "") {
    const auto r = go(d, v, prefix, key, auth, request_id);
    return r ? std::nullopt : std::optional<RenderFault>{r.error()};
}

const Vals kHello{{"item", "hello"}};

/// The fault the variable checks give for `text` as the value of one variable `spec`.
std::optional<RenderFault> value_fault(const VariableSpec& spec, std::string_view text) {
    RequestDefinition d = bare();
    d.variables = {spec};
    const auto r = canonical_variable_bytes(d, Vals{{spec.name, std::string(text)}});
    return r ? std::nullopt : std::optional<RenderFault>{r.error()};
}

bool has_header(const HeaderList& h, std::string_view name) {
    for (const auto& kv : h) {
        if (kv.first == name)
            return true;
    }
    return false;
}

} // namespace

// ---------------------------------------------------------------------------------------------
// Path
// ---------------------------------------------------------------------------------------------

TEST_CASE("T6r render path: constants and variables join under any prefix", "[outbound_render]") {
    RequestDefinition d = bare();
    d.path_segments = {Constant{"records"}, VariableRef{"item"}};
    d.variables = {string_var("item")};

    for (const std::string_view prefix : {""sv, "/"sv}) {
        INFO("prefix " << prefix);
        const auto r = go(d, kHello, prefix);
        REQUIRE(r.has_value());
        CHECK(r->path_and_query == "/records/hello");
        CHECK(r->method == HttpMethod::Post);
    }
    CHECK(go(d, kHello, "/api/v1")->path_and_query == "/api/v1/records/hello");
    CHECK(go(d, kHello, "/api/v1/")->path_and_query == "/api/v1/records/hello");
    CHECK(go(d, kHello, "/api")->path_and_query == "/api/records/hello");

    // A variable is encoded as one segment.
    CHECK(go(d, Vals{{"item", "a b"}})->path_and_query == "/records/a%20b");
    CHECK(go(d, Vals{{"item", "caf\xC3\xA9"}})->path_and_query == "/records/caf%C3%A9");
    CHECK(go(d, Vals{{"item", "a+b"}})->path_and_query == "/records/a%2Bb");
    CHECK(go(d, Vals{{"item", "a.b-c_d~e"}})->path_and_query == "/records/a.b-c_d~e");

    // Integer and Boolean variables land as their canonical text.
    RequestDefinition n = bare();
    n.path_segments = {VariableRef{"n"}, VariableRef{"b"}};
    n.variables = {int_var("n"), bool_var("b")};
    CHECK(go(n, Vals{{"n", "-5"}, {"b", "true"}})->path_and_query == "/-5/true");
    CHECK(go(n, Vals{{"n", "0"}, {"b", "false"}})->path_and_query == "/0/false");

    // No segments: the prefix itself, or the root.
    RequestDefinition none = bare();
    CHECK(go(none, {}, "")->path_and_query == "/");
    CHECK(go(none, {}, "/")->path_and_query == "/");
    CHECK(go(none, {}, "/api")->path_and_query == "/api");
    CHECK(go(none, {}, "/api/")->path_and_query == "/api");
}

TEST_CASE("T6r render path: constants . .. ... a..b refused, variable segments refused",
          "[outbound_render]") {
    // A path constant that is a dot segment or holds ".." is refused before the join (the join
    // itself accepts "..." and "a..b").
    for (const char* bad : {".", "..", "...", "a..b", "..a", "a..", "....", "a...b"}) {
        RequestDefinition d = bare();
        d.path_segments = {Constant{bad}};
        INFO("constant " << bad);
        CHECK(fault_of(d, {}) == Fault::Path);
    }
    // Constants the join refuses: empty, a separator, a percent triplet, a space.
    for (const char* bad : {"", "a/b", "a\\b", "%41", "%2e", "%2E%2E", "a b", "a%", "a?b", "a#b"}) {
        RequestDefinition d = bare();
        d.path_segments = {Constant{"ok"}, Constant{bad}};
        INFO("constant " << bad);
        CHECK(fault_of(d, {}) == Fault::Path);
    }
    // Ordinary constants with dots pass.
    for (const char* good : {"a.b", "v1.2", ".hidden", "a.", "x-y_z~w"}) {
        RequestDefinition d = bare();
        d.path_segments = {Constant{good}};
        INFO("constant " << good);
        const auto r = go(d, {});
        REQUIRE(r.has_value());
        CHECK(r->path_and_query == "/"s + good);
    }
    // A prefix that is not a canonical path is refused.
    RequestDefinition d = bare();
    d.path_segments = {Constant{"a"}};
    for (const char* bad : {"api", "/a//b", "/a/../b", "/a b", "/%41"})
        CHECK(fault_of(d, {}, bad) == Fault::Path);

    // A variable segment the path encoder refuses gives Encode.
    RequestDefinition v = bare();
    v.path_segments = {Constant{"records"}, VariableRef{"item"}};
    v.variables = {string_var("item")};
    for (const std::string& bad : {"/"s, "a/b"s, "\\"s, "."s, ".."s, "a..b"s, "%41"s, "a%2Fb"s, ""s,
                                   "\x01"s, "a\nb"s, "a\r\nb"s, "a\x7F"s}) {
        INFO("value of " << bad.size() << " bytes");
        CHECK(fault_of(v, Vals{{"item", bad}}) == Fault::Encode);
    }
    // Text that is not UTF-8 or holds NUL is not a value at all (BadValue), before any position.
    CHECK(fault_of(v, Vals{{"item", "\xC0\xAF"s}}) == Fault::BadValue);
    CHECK(fault_of(v, Vals{{"item", "a\xFF"s}}) == Fault::BadValue);
    CHECK(fault_of(v, Vals{{"item", "a\0b"s}}) == Fault::BadValue);
}

// ---------------------------------------------------------------------------------------------
// Query
// ---------------------------------------------------------------------------------------------

TEST_CASE("T7r render query: values encoded, names constant, order kept", "[outbound_render]") {
    RequestDefinition d = bare();
    d.path_segments = {Constant{"r"}};
    d.query = {QueryParam{"mode", Constant{"strict"}}, QueryParam{"q", VariableRef{"q"}},
               QueryParam{"a", Constant{"x y"}}};
    d.variables = {string_var("q")};
    const auto q = [&](const std::string& value) {
        const auto r = go(d, Vals{{"q", value}});
        REQUIRE(r.has_value());
        return r->path_and_query;
    };
    CHECK(q("v") == "/r?mode=strict&q=v&a=x%20y");
    CHECK(q("a&b") == "/r?mode=strict&q=a%26b&a=x%20y");
    CHECK(q("a=b") == "/r?mode=strict&q=a%3Db&a=x%20y");
    CHECK(q("a#b") == "/r?mode=strict&q=a%23b&a=x%20y");
    CHECK(q("a+b") == "/r?mode=strict&q=a%2Bb&a=x%20y");
    CHECK(q("a b") == "/r?mode=strict&q=a%20b&a=x%20y");
    CHECK(q("100%") == "/r?mode=strict&q=100%25&a=x%20y");
    CHECK(q("%41") == "/r?mode=strict&q=%2541&a=x%20y");
    CHECK(q("a?b/c") == "/r?mode=strict&q=a%3Fb%2Fc&a=x%20y");
    CHECK(q("caf\xC3\xA9") == "/r?mode=strict&q=caf%C3%A9&a=x%20y");
    CHECK(q("") == "/r?mode=strict&q=&a=x%20y"); // an empty value gives "name="
    // Order is the definition's, not the name's.
    RequestDefinition rev = bare();
    rev.query = {QueryParam{"z", Constant{"1"}}, QueryParam{"a", Constant{"2"}}};
    CHECK(go(rev, {})->path_and_query == "/?z=1&a=2");
    // No query: no "?".
    RequestDefinition no = bare();
    no.path_segments = {Constant{"r"}};
    CHECK(go(no, {})->path_and_query == "/r");
    // Integer and Boolean as canonical text.
    RequestDefinition t = bare();
    t.query = {QueryParam{"n", VariableRef{"n"}}, QueryParam{"f", VariableRef{"f"}}};
    t.variables = {int_var("n"), bool_var("f")};
    CHECK(go(t, Vals{{"n", "-7"}, {"f", "true"}})->path_and_query == "/?n=-7&f=true");
    // A control byte in a value is refused where the query refuses it.
    CHECK(fault_of(d, Vals{{"q", "a\nb"}}) == Fault::Encode);
    CHECK(fault_of(d, Vals{{"q", "\x01"}}) == Fault::Encode);
    CHECK(fault_of(d, Vals{{"q", "a\x7F"}}) == Fault::Encode);
    // A query name that is not unreserved text is not rendered (an unvalidated definition).
    RequestDefinition bad = bare();
    bad.query = {QueryParam{"a&b", Constant{"1"}}};
    CHECK(fault_of(bad, {}) == Fault::BadDefinition);
    bad.query = {QueryParam{"", Constant{"1"}}};
    CHECK(fault_of(bad, {}) == Fault::BadDefinition);
}

// ---------------------------------------------------------------------------------------------
// Headers
// ---------------------------------------------------------------------------------------------

TEST_CASE("T8r render headers: parts concatenate and the whole value is checked",
          "[outbound_render]") {
    const auto hdr = [](std::vector<TemplatePart> parts, const std::string& value) {
        RequestDefinition d = bare();
        d.headers = {HeaderTemplate{"X-H", std::move(parts)}};
        d.variables = {string_var("v", 4096)};
        return go(d, Vals{{"v", value}});
    };
    // Parts concatenate; an interior space at a part boundary is fine.
    CHECK(hdr({Constant{"req-"}, VariableRef{"v"}}, "abc")->headers ==
          HeaderList{{"X-H", "req-abc"}});
    CHECK(hdr({Constant{"a "}, VariableRef{"v"}, Constant{" z"}}, "b")->headers ==
          HeaderList{{"X-H", "a b z"}});
    CHECK(hdr({VariableRef{"v"}}, "a b")->headers == HeaderList{{"X-H", "a b"}});
    // The whole value is checked: an empty constant in front does not hide an edge space.
    CHECK(hdr({Constant{""}, VariableRef{"v"}}, " a").error() == Fault::HeaderValue);
    CHECK(hdr({VariableRef{"v"}}, " a").error() == Fault::HeaderValue);
    CHECK(hdr({VariableRef{"v"}}, "a ").error() == Fault::HeaderValue);
    CHECK(hdr({VariableRef{"v"}, Constant{""}}, "a ").error() == Fault::HeaderValue);
    CHECK(hdr({Constant{"a"}, VariableRef{"v"}}, " ").error() == Fault::HeaderValue);
    CHECK(hdr({VariableRef{"v"}}, " ").error() == Fault::HeaderValue);
    CHECK(hdr({Constant{"a"}, VariableRef{"v"}, Constant{" "}}, "b").error() == Fault::HeaderValue);
    CHECK(hdr({Constant{" a"}, VariableRef{"v"}}, "b").error() == Fault::HeaderValue);
    // Control bytes (CR, LF, HTAB, DEL) and every byte >= 0x80. NUL is refused earlier, as
    // BadValue.
    CHECK(hdr({Constant{"a"}, VariableRef{"v"}}, "b\r\nX-Evil: 1").error() == Fault::HeaderValue);
    CHECK(hdr({VariableRef{"v"}}, "a\nb").error() == Fault::HeaderValue);
    CHECK(hdr({VariableRef{"v"}}, "a\tb").error() == Fault::HeaderValue);
    CHECK(hdr({VariableRef{"v"}}, "a\x7F").error() == Fault::HeaderValue);
    CHECK(hdr({VariableRef{"v"}}, "caf\xC3\xA9").error() == Fault::HeaderValue); // valid UTF-8
    CHECK(hdr({Constant{"caf\xC3\xA9"}}, "x").error() == Fault::HeaderValue);
    CHECK(hdr({Constant{"a\r\nb"}}, "x").error() == Fault::HeaderValue);
    // An empty value is allowed.
    CHECK(hdr({}, "x")->headers == HeaderList{{"X-H", ""}});
    CHECK(hdr({Constant{""}}, "x")->headers == HeaderList{{"X-H", ""}});
    CHECK(hdr({VariableRef{"v"}}, "")->headers == HeaderList{{"X-H", ""}});
    // 4096 bytes accepted, 4097 refused.
    CHECK(hdr({Constant{std::string(256, 'c')}, VariableRef{"v"}}, std::string(3840, 'a'))
              ->headers[0]
              .second.size() == 4096);
    CHECK(
        hdr({Constant{std::string(257, 'c')}, VariableRef{"v"}}, std::string(3840, 'a')).error() ==
        Fault::HeaderValue);
    CHECK(hdr({VariableRef{"v"}}, std::string(4096, 'a'))->headers[0].second.size() == 4096);
    CHECK(hdr({Constant{"x"}, VariableRef{"v"}}, std::string(4096, 'a')).error() ==
          Fault::HeaderValue);
    CHECK(hdr({Constant{std::string(4097, 'a')}}, "x").error() == Fault::HeaderValue);
    // Integer and Boolean as canonical text.
    RequestDefinition t = bare();
    t.headers = {HeaderTemplate{"X-N", {VariableRef{"n"}}},
                 HeaderTemplate{"X-B", {VariableRef{"b"}}}};
    t.variables = {int_var("n"), bool_var("b")};
    CHECK(go(t, Vals{{"n", "-12"}, {"b", "false"}})->headers ==
          HeaderList{{"X-N", "-12"}, {"X-B", "false"}});
    // Names are the definition's, in its order and its letter case.
    RequestDefinition order = bare();
    order.headers = {HeaderTemplate{"x-second", {Constant{"2"}}},
                     HeaderTemplate{"X-First", {Constant{"1"}}}};
    CHECK(go(order, {})->headers == HeaderList{{"x-second", "2"}, {"X-First", "1"}});
    // A header name or part an unvalidated definition could use to break out is not rendered.
    for (const char* bad : {"Bad Name", "X:Y", "X\r\nY", "", "Host", "Authorization", "cookie",
                            "Proxy-Foo", "Content-Type", "X-Api-Key"}) {
        RequestDefinition h = bare();
        h.headers = {HeaderTemplate{bad, {Constant{"1"}}}};
        INFO("name " << bad);
        CHECK(fault_of(h, {}) == Fault::BadDefinition);
    }
    RequestDefinition k = bare();
    k.headers = {HeaderTemplate{"X-H", {WireKeyRef{}}}};
    CHECK(fault_of(k, {}, "", "abc") == Fault::BadDefinition);
}

TEST_CASE("T8r render headers: a request header name with an underscore is refused",
          "[outbound_render]") {
    // The validator refuses a request header name containing `_` (is_request_header_name);
    // render() applies the same rule to a definition it was not given validated.
    for (const char* bad : {"X_Api_Key", "X_Custom", "a_b", "_", "X-Custom_"}) {
        RequestDefinition h = bare();
        h.headers = {HeaderTemplate{bad, {Constant{"1"}}}};
        INFO("header name " << bad);
        CHECK(validate_definition(h).has_value());
        CHECK(fault_of(h, {}) == Fault::BadDefinition);
    }
    // The twin without `_` still renders, in the definition's letter case.
    RequestDefinition ok = bare();
    ok.headers = {HeaderTemplate{"X-Custom", {Constant{"1"}}}};
    REQUIRE_FALSE(validate_definition(ok).has_value());
    CHECK(go(ok, {})->headers == HeaderList{{"X-Custom", "1"}});

    // The same rule holds for the header that carries the wire key.
    for (const char* bad : {"Idempotency_Key", "X_Idem", "_"}) {
        RequestDefinition c = mutation_a_header();
        std::get<ReceiverDedupDecl>(*c.guarantee).header = bad;
        INFO("carrier name " << bad);
        CHECK(validate_definition(c).has_value());
        CHECK(fault_of(c, kHello, "", "abc") == Fault::BadDefinition);
    }
}

// ---------------------------------------------------------------------------------------------
// Body
// ---------------------------------------------------------------------------------------------

TEST_CASE("T9r render body: JSON leaves by type", "[outbound_render]") {
    RequestDefinition d = bare();
    d.body_template = json::parse(
        R"({"b":{"$var":"flag"},"a":{"$var":"item"},"n":{"$var":"count"},"fixed":"x","k":3,)"
        R"("nested":{"z":[1,{"$var":"item"},null,true,1.5]}})");
    d.variables = {string_var("item", 256), int_var("count"), bool_var("flag")};
    const Vals v{{"item", "hello"}, {"count", "42"}, {"flag", "true"}};
    const auto r = go(d, v);
    REQUIRE(r.has_value());
    // Keys sorted, compact, an Integer a number and a Boolean a bool, never strings.
    CHECK(r->body == R"({"a":"hello","b":true,"fixed":"x","k":3,"n":42,)"
                     R"("nested":{"z":[1,"hello",null,true,1.5]}})");
    CHECK(r->content_type == "application/json");
    CHECK_FALSE(has_header(r->headers, "Content-Type"));
    CHECK(r->headers.empty());
    // Byte-identical on repeat.
    CHECK(go(d, v)->body == r->body);
    CHECK(go(d, v)->body == r->body);
    // Integer limits and a false Boolean.
    CHECK(go(d, Vals{{"item", "x"}, {"count", "-9223372036854775808"}, {"flag", "false"}})->body ==
          R"({"a":"x","b":false,"fixed":"x","k":3,"n":-9223372036854775808,)"
          R"("nested":{"z":[1,"x",null,true,1.5]}})");
    CHECK(go(d, Vals{{"item", ""}, {"count", "0"}, {"flag", "true"}})->body ==
          R"({"a":"","b":true,"fixed":"x","k":3,"n":0,"nested":{"z":[1,"",null,true,1.5]}})");

    // Escapes in a String leaf: quote, backslash, the short controls, a \u00XX control, DEL and
    // non-ASCII text pass; the solidus is not escaped.
    RequestDefinition e = bare();
    e.body_template = json::parse(R"({"v":{"$var":"item"}})");
    e.variables = {string_var("item", 256)};
    const auto esc = go(e, Vals{{"item", "q\"\\\n\t\r\x08\x0c\x01\x1f"
                                         "\xC3\xA9/\x7F"}});
    REQUIRE(esc.has_value());
    CHECK(esc->body == "{\"v\":\"q\\\"\\\\\\n\\t\\r\\b\\f\\u0001\\u001f\xC3\xA9/\x7F\"}");

    // A whole body that is one placeholder.
    RequestDefinition root = bare();
    root.body_template = json::parse(R"({"$var":"item"})");
    root.variables = {string_var("item")};
    CHECK(go(root, kHello)->body == R"("hello")");
    root.body_template = json::parse(R"({"$var":"n"})");
    root.variables = {int_var("n")};
    CHECK(go(root, Vals{{"n", "7"}})->body == "7");
    root.body_template = json::parse(R"({"$var":"b"})");
    root.variables = {bool_var("b")};
    CHECK(go(root, Vals{{"b", "false"}})->body == "false");

    // A template of constants only; its numbers are already in the canonical form of the JSON
    // library, so they come out as written.
    RequestDefinition consts = bare();
    consts.body_template =
        json::parse(R"({"x":[],"y":{},"z":18446744073709551615,"w":-1,"f":3.0})");
    CHECK(go(consts, {})->body == R"({"f":3.0,"w":-1,"x":[],"y":{},"z":18446744073709551615})");

    // content_type is set only with a body, and the headers never carry one.
    RequestDefinition nobody = mutation_d();
    nobody.body_template.reset();
    const auto nb = go(nobody, kHello);
    REQUIRE(nb.has_value());
    CHECK(nb->body.empty());
    CHECK(nb->content_type.empty());
    const auto with = go(mutation_d(), kHello);
    REQUIRE(with.has_value());
    CHECK(with->body == R"({"kind":"fixed","n":3,"name":"hello"})");
    CHECK(with->content_type == "application/json");
    CHECK_FALSE(has_header(with->headers, "Content-Type"));
    CHECK_FALSE(has_header(with->headers, "content-type"));
}

TEST_CASE("T9r render body: bad text refused without a throw", "[outbound_render]") {
    RequestDefinition d = bare();
    d.body_template = json::parse(R"({"v":{"$var":"item"}})");
    d.variables = {string_var("item", 256)};
    for (const std::string& bad :
         {"\xC0\xAF"s, "a\xFF"s, "\xED\xA0\x80"s, "\xF4\x90\x80\x80"s, "\xC3"s, "a\0b"s, "\0"s}) {
        INFO("value of " << bad.size() << " bytes");
        std::optional<RenderFault> f;
        REQUIRE_NOTHROW(f = fault_of(d, Vals{{"item", bad}}));
        CHECK(f == Fault::BadValue);
    }
    // Text that is not UTF-8, or holds NUL, in the template itself (an unvalidated definition).
    for (const std::string& bad : {"\xC0\xAF"s, "a\xFF"s, "a\0b"s}) {
        RequestDefinition c = bare();
        c.body_template = json::array({json(bad)});
        INFO("constant of " << bad.size() << " bytes");
        std::optional<RenderFault> f;
        REQUIRE_NOTHROW(f = fault_of(c, {}));
        CHECK(f == Fault::BadDefinition);
        RequestDefinition k = bare();
        k.body_template = json::object({{bad, 1}});
        REQUIRE_NOTHROW(f = fault_of(k, {}));
        CHECK(f == Fault::BadDefinition);
    }
    // A body on a method that takes none is not rendered.
    RequestDefinition g = read_plain();
    g.body_template = json::parse(R"({"a":1})");
    CHECK(fault_of(g, kHello) == Fault::BadDefinition);
}

// ---------------------------------------------------------------------------------------------
// Bounds
// ---------------------------------------------------------------------------------------------

TEST_CASE("T17r render bounds: rendered body, path and query", "[outbound_render]") {
    // The cap is on the RENDERED bytes: exactly 256 KiB is accepted, one more is refused.
    constexpr std::size_t kCap = std::size_t{256} * 1024;
    const auto padded = [](std::size_t pad) {
        RequestDefinition d = bare();
        d.body_template = json::array({json(std::string(pad, 'a'))}); // ["<pad>"] is pad + 4 bytes
        return d;
    };
    const auto exact = go(padded(kCap - 4), {});
    REQUIRE(exact.has_value());
    CHECK(exact->body.size() == kCap);
    CHECK(fault_of(padded(kCap - 3), {}) == Fault::BodyTooLarge);
    CHECK(fault_of(padded(kCap + 1000), {}) == Fault::BodyTooLarge);

    // A template that repeats a 4096-byte value 20,000 times: refused (the validator accepts
    // this template; only render refuses it, on the rendered size).
    RequestDefinition rep = bare();
    json one = json::parse(R"({"$var":"v"})");
    json arr = json::array();
    for (int i = 0; i < 20000; ++i)
        arr.push_back(one);
    rep.body_template = arr;
    rep.variables = {string_var("v", 4096)};
    const Vals big{{"v", std::string(4096, 'x')}};
    CHECK(fault_of(rep, big) == Fault::BodyTooLarge);
    // 63 repeats render to 63 * 4098 + 62 + 2 = 258,238 bytes, under the cap; 64 would be
    // 64 * 4098 + 63 + 2 = 262,337, over it.
    const auto repeats = [&](int n) {
        RequestDefinition d = bare();
        json a = json::array();
        for (int i = 0; i < n; ++i)
            a.push_back(one);
        d.body_template = a;
        d.variables = {string_var("v", 4096)};
        return go(d, big);
    };
    CHECK(repeats(63).has_value());
    CHECK(repeats(63)->body.size() == 63 * 4098 + 62 + 2);
    CHECK(repeats(64).error() == Fault::BodyTooLarge);
    CHECK(repeats(65).error() == Fault::BodyTooLarge);

    // Escaped size counts, not raw size: a control byte becomes six bytes.
    RequestDefinition esc = bare();
    json a10 = json::array();
    for (int i = 0; i < 10; ++i)
        a10.push_back(one);
    esc.variables = {string_var("v", 4096)};
    esc.body_template = a10;
    const Vals ctl{{"v", std::string(4096, '\x01')}};
    const auto ten = go(esc, ctl);
    REQUIRE(ten.has_value());
    CHECK(ten->body.size() == 10 * (4096 * 6 + 2) + 9 + 2);
    a10.push_back(one);
    esc.body_template = a10;
    CHECK(fault_of(esc, ctl) == Fault::BodyTooLarge);

    // Path and query together: 8192 accepted, 8193 refused.
    const auto pq = [](std::size_t path_len, std::size_t query_len) {
        RequestDefinition d = bare();
        d.path_segments = {Constant{std::string(path_len, 'p')}};
        if (query_len > 0)
            d.query = {QueryParam{"q", Constant{std::string(query_len, 'v')}}};
        return d;
    };
    CHECK(go(pq(8191, 0), {})->path_and_query.size() == 8192);
    CHECK(fault_of(pq(8192, 0), {}) == Fault::PathAndQueryTooLong);
    // "/p?q=" is 5 bytes around the value.
    const std::size_t room = 8192 - (1 + 1 + 3); // path "/p" plus "?q="
    CHECK(go(pq(1, room), {})->path_and_query.size() == 8192);
    CHECK(fault_of(pq(1, room + 1), {}) == Fault::PathAndQueryTooLong);

    // A String variable is bound by its own max_len, and never by more than 4096.
    RequestDefinition s = bare();
    s.body_template = json::parse(R"({"v":{"$var":"v"}})");
    s.variables = {string_var("v", 4096)};
    CHECK(go(s, Vals{{"v", std::string(4096, 'a')}}).has_value());
    CHECK(fault_of(s, Vals{{"v", std::string(4097, 'a')}}) == Fault::BadValue);
    s.variables = {string_var("v", 100000)}; // an unvalidated bound is held to 4096
    CHECK(fault_of(s, Vals{{"v", std::string(4097, 'a')}}) == Fault::BadValue);
    CHECK(go(s, Vals{{"v", std::string(4096, 'a')}}).has_value());
    // Too many path segments, query parameters or headers for any definition.
    RequestDefinition many = bare();
    for (int i = 0; i < 33; ++i)
        many.path_segments.emplace_back(Constant{"a"});
    CHECK(fault_of(many, {}) == Fault::BadDefinition);
    RequestDefinition mq = bare();
    for (int i = 0; i < 33; ++i)
        mq.query.push_back(QueryParam{"q" + std::to_string(i), Constant{"1"}});
    CHECK(fault_of(mq, {}) == Fault::BadDefinition);
    RequestDefinition mh = bare();
    for (int i = 0; i < 33; ++i)
        mh.headers.push_back(HeaderTemplate{"X-H" + std::to_string(i), {Constant{"1"}}});
    CHECK(fault_of(mh, {}) == Fault::BadDefinition);
}

TEST_CASE("T-VAL render values: type and bound checks", "[outbound_render]") {
    // Integer: only canonical decimal that fits int64 and lies within min..max.
    const VariableSpec n = int_var("n");
    for (const char* ok : {"0", "1", "-1", "42", "9223372036854775807", "-9223372036854775808"}) {
        INFO("integer " << ok);
        CHECK_FALSE(value_fault(n, ok).has_value());
    }
    for (const char* bad : {"+1", "01", "-0", "00", " 1", "1 ", "1.0", "1e3", "", "-", "--1", "0x1",
                            "9223372036854775808", "-9223372036854775809", "99999999999999999999",
                            "1a", "a", "\xD9\xA1" /* Arabic-Indic one */}) {
        INFO("integer " << bad);
        CHECK(value_fault(n, bad) == Fault::BadValue);
    }
    const VariableSpec ranged = int_var("n", 5, 10);
    CHECK(value_fault(ranged, "4") == Fault::BadValue);
    CHECK_FALSE(value_fault(ranged, "5").has_value());
    CHECK_FALSE(value_fault(ranged, "10").has_value());
    CHECK(value_fault(ranged, "11") == Fault::BadValue);
    CHECK(value_fault(ranged, "-5") == Fault::BadValue);
    const VariableSpec neg = int_var("n", -3, -1);
    CHECK_FALSE(value_fault(neg, "-2").has_value());
    CHECK(value_fault(neg, "0") == Fault::BadValue);
    // Boolean: exactly true or false.
    const VariableSpec b = bool_var("b");
    CHECK_FALSE(value_fault(b, "true").has_value());
    CHECK_FALSE(value_fault(b, "false").has_value());
    for (const char* bad : {"True", "TRUE", "False", "1", "0", "", "yes", "true ", " true", "t"})
        CHECK(value_fault(b, bad) == Fault::BadValue);
    // String: UTF-8, no NUL, at most max_len bytes.
    const VariableSpec s = string_var("s", 3);
    CHECK_FALSE(value_fault(s, "").has_value());
    CHECK_FALSE(value_fault(s, "abc").has_value());
    CHECK(value_fault(s, "abcd") == Fault::BadValue);
    CHECK(value_fault(string_var("s", 1), "\xC3\xA9") == Fault::BadValue); // two bytes
    CHECK_FALSE(value_fault(string_var("s", 2), "\xC3\xA9").has_value());
    CHECK(value_fault(s, "a\0b"s) == Fault::BadValue);
    CHECK(value_fault(s, "\xFF") == Fault::BadValue);
    CHECK_FALSE(value_fault(s, "a\n").has_value()); // a control byte is a position's concern
    // A variable type outside the enum is not a variable.
    VariableSpec odd = string_var("s");
    odd.type = static_cast<VariableType>(9);
    CHECK(value_fault(odd, "a") == Fault::BadDefinition);
    odd.type = VariableType::kCount;
    CHECK(value_fault(odd, "a") == Fault::BadDefinition);

    // Unknown and missing variables.
    RequestDefinition d = bare();
    d.variables = {string_var("a"), string_var("b")};
    CHECK(canonical_variable_bytes(d, Vals{{"a", "1"}, {"b", "2"}}).has_value());
    CHECK(canonical_variable_bytes(d, Vals{{"a", "1"}}).error() == Fault::MissingVariable);
    CHECK(canonical_variable_bytes(d, Vals{}).error() == Fault::MissingVariable);
    CHECK(canonical_variable_bytes(d, Vals{{"a", "1"}, {"b", "2"}, {"c", "3"}}).error() ==
          Fault::UnknownVariable);
    CHECK(canonical_variable_bytes(d, Vals{{"a", "1"}, {"C", "2"}}).error() ==
          Fault::MissingVariable); // a declared one is missing before an undeclared one counts
    CHECK(fault_of(d, Vals{{"a", "1"}}) == Fault::MissingVariable);
    CHECK(fault_of(d, Vals{{"a", "1"}, {"b", "2"}, {"zz", "3"}}) == Fault::UnknownVariable);
    // A variable the template names but the definition does not declare is not rendered.
    RequestDefinition u = bare();
    u.path_segments = {VariableRef{"nope"}};
    CHECK(fault_of(u, {}) == Fault::BadDefinition);
    u.path_segments.clear();
    u.body_template = json::parse(R"({"v":{"$var":"nope"}})");
    CHECK(fault_of(u, {}) == Fault::BadDefinition);
    // Two variables with one name are not a definition.
    RequestDefinition dup = bare();
    dup.variables = {string_var("a"), string_var("a")};
    CHECK(fault_of(dup, Vals{{"a", "1"}}) == Fault::BadDefinition);
}

// ---------------------------------------------------------------------------------------------
// Wire key
// ---------------------------------------------------------------------------------------------

TEST_CASE("T33r render wire key: path, body pointer, header carrier", "[outbound_render]") {
    // Body carrier: the key is the last path segment and sits once in the body at /ref.
    const RequestDefinition a = mutation_a_body();
    REQUIRE_FALSE(validate_definition(a).has_value());
    const auto ra = go(a, kHello, "/api", "abc-123_X");
    REQUIRE(ra.has_value());
    CHECK(ra->path_and_query == "/api/records/hello/abc-123_X?mode=strict");
    CHECK(ra->body == R"({"name":"hello","ref":"abc-123_X"})");
    CHECK(ra->headers == HeaderList{{"X-Request-Id", "req-hello"}});

    // Header carrier: one header added after the definition's headers, the key as its value.
    const RequestDefinition h = mutation_a_header();
    REQUIRE_FALSE(validate_definition(h).has_value());
    const auto rh = go(h, kHello, "", "key_0-9");
    REQUIRE(rh.has_value());
    CHECK(rh->headers == HeaderList{{"X-Request-Id", "req-hello"}, {"Idempotency-Key", "key_0-9"}});
    CHECK(rh->path_and_query == "/records/hello?mode=strict");
    CHECK(rh->body == R"({"kind":"fixed","n":3,"name":"hello"})");
    // A 1-byte and a 64-byte key.
    CHECK(go(h, kHello, "", "k")->headers.back().second == "k");
    CHECK(go(h, kHello, "", std::string(64, 'K'))->headers.back().second == std::string(64, 'K'));

    // A header carrier with no definition headers.
    RequestDefinition only = mutation_a_header();
    only.headers.clear();
    CHECK(go(only, kHello, "", "kk")->headers == HeaderList{{"Idempotency-Key", "kk"}});

    // An unkeyed definition ignores the key and never echoes it, valid or not.
    const RequestDefinition d = mutation_d();
    const std::string sentinel = "ZZ-sentinel-key"; // a valid key
    for (const std::string& key : {""s, sentinel, "not a valid key!"s}) {
        const auto r = go(d, kHello, "", key);
        REQUIRE(r.has_value());
        CHECK(r->path_and_query == "/records/hello?mode=strict");
        CHECK(r->body == R"({"kind":"fixed","n":3,"name":"hello"})");
        CHECK(r->headers == HeaderList{{"X-Request-Id", "req-hello"}});
        const auto all = r->path_and_query + r->body + r->headers[0].first + r->headers[0].second;
        CHECK(all.find("sentinel") == std::string::npos);
    }
}

TEST_CASE("T33r render class C: the key rides in the body and the path, no carrier header",
          "[outbound_render]") {
    const RequestDefinition c = probe_mutation();
    REQUIRE_FALSE(validate_definition(c).has_value());
    // Rendered like a body-carried class A key, and with no extra header.
    const auto r = go(c, kHello, "/api", "abc-123_X");
    REQUIRE(r.has_value());
    CHECK(r->path_and_query == "/api/records/hello/abc-123_X?mode=strict");
    CHECK(r->body == R"({"name":"hello","ref":"abc-123_X"})");
    CHECK(r->headers == HeaderList{{"X-Request-Id", "req-hello"}});
    CHECK(r->content_type == "application/json");
    // No definition header: no header at all.
    RequestDefinition bare_c = c;
    bare_c.headers.clear();
    const auto rb = go(bare_c, kHello, "", "key_0-9");
    REQUIRE(rb.has_value());
    CHECK(rb->headers.empty());
    // The key in the body only (no path segment) renders too.
    RequestDefinition body_only = c;
    body_only.path_segments = {Constant{"records"}};
    REQUIRE_FALSE(validate_definition(body_only).has_value());
    CHECK(go(body_only, kHello, "", "k")->path_and_query == "/records?mode=strict");
    CHECK(go(body_only, kHello, "", "k")->body == R"({"name":"hello","ref":"k"})");
    // A 1-byte and a 64-byte key.
    CHECK(go(c, kHello, "", std::string(64, 'K'))->body ==
          R"({"name":"hello","ref":")" + std::string(64, 'K') + R"("})");
    // The key is needed whether or not the template holds it.
    for (const std::string& bad : {""s, std::string(65, 'a'), "a^b"s, "a b"s, "a/b"s, "a.b"s,
                                   "a\n"s, "caf\xC3\xA9"s, "a\0b"s}) {
        INFO("key of " << bad.size() << " bytes");
        CHECK(fault_of(c, kHello, "", bad) == Fault::BadWireKey);
        CHECK(fault_of(body_only, kHello, "", bad) == Fault::BadWireKey);
    }
    RequestDefinition no_template = bare_c;
    no_template.path_segments = {Constant{"records"}};
    no_template.body_template.reset();
    no_template.variables.clear();
    CHECK(fault_of(no_template, {}, "", "") == Fault::BadWireKey);
    CHECK_FALSE(fault_of(no_template, {}, "", "good").has_value());

    // Auth: a class C definition has no carrier header, so no auth header name can clash with one;
    // a clash with one of its own definition headers is still refused.
    const AuthInjection own{AuthScheme::ApiKeyHeader, "Idempotency-Key"};
    CHECK_FALSE(fault_of(c, kHello, "", "abc", own).has_value());
    CHECK(fault_of(c, kHello, "", "abc", {AuthScheme::ApiKeyHeader, "X-Request-Id"}) ==
          Fault::AuthHeaderClash);
    // A class A header carrier does clash with the same name.
    CHECK(fault_of(mutation_a_header(), kHello, "", "abc", own) == Fault::AuthHeaderClash);

    // The key is not echoed where a body-carried key may not go.
    RequestDefinition in_header = c;
    in_header.headers = {HeaderTemplate{"X-K", {WireKeyRef{}}}};
    CHECK(fault_of(in_header, kHello, "", "abc") == Fault::BadDefinition);
    RequestDefinition in_query = c;
    in_query.query = {QueryParam{"k", WireKeyRef{}}};
    CHECK(fault_of(in_query, kHello, "", "abc") == Fault::BadDefinition);
    RequestDefinition off = c;
    off.body_template = json::parse(R"({"ref":{"$wire_key":false},"name":{"$var":"item"}})");
    CHECK(fault_of(off, kHello, "", "abc") == Fault::BadDefinition);
}

TEST_CASE("T33r render probe read: the key filter is one encoded query value",
          "[outbound_render]") {
    const RequestDefinition d = probe_read();
    REQUIRE_FALSE(validate_definition(d).has_value());
    const auto r = go(d, {}, "/api", "abc-123_X");
    REQUIRE(r.has_value());
    CHECK(r->method == HttpMethod::Get);
    CHECK(r->path_and_query == "/api/records?filter=ref%3Dabc-123_X&limit=2");
    CHECK(r->headers.empty());
    CHECK(r->body.empty());
    CHECK(r->content_type.empty());
    // Byte-identical on repeat; a different key changes only the filter.
    CHECK(go(d, {}, "/api", "abc-123_X")->path_and_query == r->path_and_query);
    CHECK(go(d, {}, "", "other")->path_and_query == "/records?filter=ref%3Dother&limit=2");
    // The first and the last query parameter, a 1-byte key and a 64-byte key.
    RequestDefinition last = d;
    std::swap(last.query[0], last.query[1]);
    CHECK(go(last, {}, "", "k")->path_and_query == "/records?limit=2&filter=ref%3Dk");
    CHECK(go(d, {}, "", std::string(64, 'K'))->path_and_query ==
          "/records?filter=ref%3D" + std::string(64, 'K') + "&limit=2");
    // The field name is the pack's, as written.
    RequestDefinition other = d;
    other.query[0].value = KeyFilter{"u_Ref2"};
    CHECK(go(other, {}, "", "k")->path_and_query == "/records?filter=u_Ref2%3Dk&limit=2");
    // A key breakout never reaches the wire: a bad key is BadWireKey before anything is built.
    for (const std::string& bad : {""s, std::string(65, 'a'), "a&b=c"s, "a b"s, "a%3Db"s, "a#b"s,
                                   "a\n"s, "caf\xC3\xA9"s, "a\0b"s}) {
        INFO("key of " << bad.size() << " bytes");
        CHECK(fault_of(d, {}, "", bad) == Fault::BadWireKey);
    }
    // The key is needed even when the filter is missing from the template.
    RequestDefinition no_filter = d;
    no_filter.query = {QueryParam{"limit", Constant{"2"}}};
    CHECK(fault_of(no_filter, {}, "", "") == Fault::BadWireKey);
    // The auth header is applied by the transport, as for any read.
    CHECK_FALSE(fault_of(d, {}, "", "abc", {AuthScheme::ApiKeyHeader, "X-Token"}).has_value());
    // A read with no `matches` takes no key: the same definition without it ignores the key.
    RequestDefinition plain = d;
    plain.matches.reset();
    plain.query = {QueryParam{"limit", Constant{"2"}}};
    CHECK(go(plain, {}, "", "")->path_and_query == "/records?limit=2");
}

TEST_CASE("T33r render key filter: only in a query value of a read with matches",
          "[outbound_render]") {
    struct Row {
        const char* label;
        std::function<void(RequestDefinition&)> edit;
        bool validator_refuses = true;
    };
    const auto filter_in_query = [](RequestDefinition& d) {
        d.query = {QueryParam{"filter", KeyFilter{"ref"}}};
    };
    const std::vector<Row> rows = {
        {"a read with no matches",
         [](RequestDefinition& d) {
             d.matches.reset();
         }},
        {"a bad field: an equals sign",
         [](RequestDefinition& d) {
             d.query[0].value = KeyFilter{"a=b"};
         }},
        {"a bad field: empty",
         [](RequestDefinition& d) {
             d.query[0].value = KeyFilter{""};
         }},
        {"a bad field: a digit first",
         [](RequestDefinition& d) {
             d.query[0].value = KeyFilter{"1ref"};
         }},
        {"a bad field: too long",
         [](RequestDefinition& d) {
             d.query[0].value = KeyFilter{std::string(65, 'a')};
         }},
        {"a bad field: a percent triplet",
         [](RequestDefinition& d) {
             d.query[0].value = KeyFilter{"a%3D"};
         }},
        {"matches on a read that is not a GET",
         [](RequestDefinition& d) {
             d.method = HttpMethod::Post;
         }},
        {"matches on a mutation",
         [](RequestDefinition& d) {
             d.effect = Effect::Mutation;
             d.guarantee = NoGuaranteeDecl{};
         }},
        {"a path segment",
         [](RequestDefinition& d) {
             d.path_segments.emplace_back(KeyFilter{"ref"});
         }},
        {"a header value",
         [](RequestDefinition& d) {
             d.headers = {HeaderTemplate{"X-K", {KeyFilter{"ref"}}}};
         }},
        {"a header value beside a constant",
         [](RequestDefinition& d) {
             d.headers = {HeaderTemplate{"X-K", {Constant{"a"}, KeyFilter{"ref"}}}};
         }},
        {"a wire key as a query value",
         [](RequestDefinition& d) {
             d.query[0].value = WireKeyRef{};
         }},
        {"a wire key as a path segment",
         [](RequestDefinition& d) {
             d.path_segments.emplace_back(WireKeyRef{});
         }},
        {"a class A mutation",
         [&](RequestDefinition& d) {
             d = mutation_a_body();
             filter_in_query(d);
         }},
        {"a class A mutation with a header carrier",
         [&](RequestDefinition& d) {
             d = mutation_a_header();
             filter_in_query(d);
         }},
        {"a class C mutation",
         [&](RequestDefinition& d) {
             d = probe_mutation();
             filter_in_query(d);
         }},
        {"a mutation with no class",
         [&](RequestDefinition& d) {
             d = mutation_d();
             filter_in_query(d);
         }},
        {"a plain read",
         [&](RequestDefinition& d) {
             d = read_plain();
             filter_in_query(d);
         }},
    };
    for (const auto& row : rows) {
        RequestDefinition d = probe_read();
        row.edit(d);
        INFO(row.label);
        const Vals values = d.variables.empty() ? Vals{} : kHello;
        std::expected<RenderedRequest, RenderFault> r;
        REQUIRE_NOTHROW(r = go(d, values, "/api", "abc"));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == Fault::BadDefinition);
    }
    // The bad key comes first: phase 2 runs before the query.
    RequestDefinition bad_field = probe_read();
    bad_field.query[0].value = KeyFilter{"a=b"};
    CHECK(fault_of(bad_field, {}, "", "bad key") == Fault::BadWireKey);
    // The definition is refused by the validator too, so a pack never reaches render with it.
    CHECK(validate_definition(bad_field).has_value());
}

TEST_CASE("T33r render keyed: a class C or probe definition never reads a dedup declaration",
          "[outbound_render]") {
    // The wire key text appears only where the definition places it.
    const auto c = go(probe_mutation(), kHello, "", "ZZ-sentinel-key");
    REQUIRE(c.has_value());
    CHECK(c->path_and_query == "/records/hello/ZZ-sentinel-key?mode=strict");
    CHECK(c->body == R"({"name":"hello","ref":"ZZ-sentinel-key"})");
    CHECK(c->headers == HeaderList{{"X-Request-Id", "req-hello"}});
    const auto p = go(probe_read(), {}, "", "ZZ-sentinel-key");
    REQUIRE(p.has_value());
    CHECK(p->path_and_query == "/records?filter=ref%3DZZ-sentinel-key&limit=2");
    CHECK(p->headers.empty());
    CHECK(p->body.empty());
    // A class C declaration with every other field at its default still renders.
    RequestDefinition minimal = probe_mutation();
    ProbeReconcileDecl defaults;
    minimal.guarantee = defaults;
    CHECK(go(minimal, kHello, "", "abc").has_value());
    CHECK(fault_of(minimal, kHello, "", "") == Fault::BadWireKey);
}

TEST_CASE("T33r render key filter: a path segment of a body-carried key is BadDefinition",
          "[outbound_render]") {
    // The key of these definitions is allowed in the path, so only the part's kind keeps a key
    // filter out of it: it is never read as the wire key.
    for (RequestDefinition d : {probe_mutation(), mutation_a_body()}) {
        INFO(d.id);
        REQUIRE(go(d, kHello, "", "ZZ-sentinel-key").has_value());
        d.path_segments.emplace_back(KeyFilter{"ref"});
        const auto r = go(d, kHello, "", "ZZ-sentinel-key");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == Fault::BadDefinition);
    }
}

TEST_CASE("T33r render request id: a body leaf the server fills", "[outbound_render]") {
    const std::string id = "11111111-2222-3333-4444-555555555555"; // 36 bytes, a canonical id
    const auto with_trace = [] {
        RequestDefinition d = mutation_d();
        d.body_template =
            json::parse(R"({"name":{"$var":"item"},"trace":{"$request_id":true},"kind":"fixed"})");
        return d;
    };

    // The value is written as a JSON string at the declared leaf; keys are sorted.
    const RequestDefinition d = with_trace();
    REQUIRE_FALSE(validate_definition(d).has_value());
    const auto r = go(d, kHello, "", "", {}, id);
    REQUIRE(r.has_value());
    CHECK(r->body ==
          R"({"kind":"fixed","name":"hello","trace":"11111111-2222-3333-4444-555555555555"})");
    // Nowhere else: not the path, the query or a header.
    CHECK(r->path_and_query == "/records/hello?mode=strict");
    CHECK(r->headers == HeaderList{{"X-Request-Id", "req-hello"}});
    // Byte-identical on repeat.
    CHECK(go(d, kHello, "", "", {}, id)->body == r->body);

    // A whole body that is the placeholder alone.
    RequestDefinition root = bare();
    root.body_template = json::parse(R"({"$request_id":true})");
    CHECK(go(root, {}, "", "", {}, id)->body == R"("11111111-2222-3333-4444-555555555555")");

    // Twice: both leaves hold the same value.
    RequestDefinition twice = bare();
    twice.body_template = json::parse(R"({"a":{"$request_id":true},"b":{"$request_id":true}})");
    CHECK(go(twice, {}, "", "", {}, "abc")->body == R"({"a":"abc","b":"abc"})");

    // The accepted shapes: 1 to 64 bytes of A-Za-z0-9-_ (a wire key shape).
    for (const std::string& ok : {"a"s, std::string(64, 'Z'), "A-z_0-9"s, id}) {
        INFO("id of " << ok.size() << " bytes");
        const auto g = go(d, kHello, "", "", {}, ok);
        REQUIRE(g.has_value());
        CHECK(g->body.find("\"trace\":\"" + ok + "\"") != std::string::npos);
    }
    // Refused: empty (never an empty string written), too long, and any other byte.
    for (const std::string& bad : {""s, std::string(65, 'a'), "a/b"s, "a b"s, "a.b"s, "a\"b"s,
                                   "a\\b"s, "a\n"s, "caf\xC3\xA9"s, "a\0b"s}) {
        INFO("id of " << bad.size() << " bytes");
        CHECK(fault_of(d, kHello, "", "", {}, bad) == Fault::BadServerValue);
    }
    // The default input holds no id: a definition that uses the placeholder is refused, not
    // rendered with an empty value.
    CHECK(fault_of(d, kHello) == Fault::BadServerValue);

    // A definition without the placeholder ignores the id, valid or not, and never writes it.
    const RequestDefinition plain = mutation_d();
    for (const std::string& any : {""s, id, "not a valid id!"s}) {
        const auto g = go(plain, kHello, "", "", {}, any);
        REQUIRE(g.has_value());
        CHECK(g->body == R"({"kind":"fixed","n":3,"name":"hello"})");
        CHECK(g->path_and_query == "/records/hello?mode=strict");
        CHECK(g->headers == HeaderList{{"X-Request-Id", "req-hello"}});
    }

    // Beside a wire key: the two are separate values. A new wire key (a send again) leaves the
    // request id as it was.
    RequestDefinition keyed = mutation_a_body();
    keyed.body_template = json::parse(
        R"({"ref":{"$wire_key":true},"name":{"$var":"item"},"trace":{"$request_id":true}})");
    REQUIRE_FALSE(validate_definition(keyed).has_value());
    const auto first = go(keyed, kHello, "", "key-one", {}, id);
    const auto second = go(keyed, kHello, "", "key-two", {}, id);
    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    CHECK(first->body ==
          R"({"name":"hello","ref":"key-one","trace":"11111111-2222-3333-4444-555555555555"})");
    CHECK(second->body ==
          R"({"name":"hello","ref":"key-two","trace":"11111111-2222-3333-4444-555555555555"})");
    // A keyed definition still needs a valid wire key, and a valid wire key does not stand in for
    // the id.
    CHECK(fault_of(keyed, kHello, "", "bad key!", {}, id) == Fault::BadWireKey);
    CHECK(fault_of(keyed, kHello, "", "key-one", {}, "") == Fault::BadServerValue);

    // The id is not a variable: it is not part of the canonical variable bytes.
    CHECK(canonical_variable_bytes(d, kHello) == canonical_variable_bytes(plain, kHello));

    // The fault comes with the body phase: an earlier phase's fault wins.
    RequestDefinition bad_header = with_trace();
    bad_header.headers[0].value = {Constant{"bad "}};
    CHECK(fault_of(bad_header, kHello, "", "", {}, "") == Fault::HeaderValue);
    CHECK(fault_of(d, Vals{{"item", std::string(65, 'x')}}, "", "", {}, "") == Fault::BadValue);

    // An unvalidated definition: the placeholder with a value other than true is not rendered.
    for (const char* text : {R"({"a":{"$request_id":false}})", R"({"a":{"$request_id":"x"}})",
                             R"({"a":{"$request_id":true,"b":1}})"}) {
        RequestDefinition h = with_trace();
        h.body_template = json::parse(text);
        INFO(text);
        CHECK(fault_of(h, kHello, "", "", {}, id) == Fault::BadDefinition);
    }
}

TEST_CASE("T33r render wire key: refusals", "[outbound_render]") {
    // A keyed definition needs a well-formed key: 1 to 64 bytes of A-Za-z0-9-_.
    for (const RequestDefinition& d : {mutation_a_body(), mutation_a_header()}) {
        for (const std::string& bad : {""s, std::string(65, 'a'), "a^b"s, "a b"s, "a/b"s, "a.b"s,
                                       "a\n"s, "caf\xC3\xA9"s, "a\0b"s}) {
            INFO(d.id << " key of " << bad.size() << " bytes");
            CHECK(fault_of(d, kHello, "", bad) == Fault::BadWireKey);
        }
        CHECK(fault_of(d, kHello, "", "ok").has_value() == false);
        CHECK(fault_of(d, kHello, "", std::string(64, 'a')).has_value() == false);
    }
    // A header carrier whose template holds no wire key still needs a valid key.
    RequestDefinition only = mutation_a_header();
    only.path_segments = {Constant{"records"}};
    only.headers.clear();
    only.body_template.reset();
    only.variables.clear();
    CHECK(fault_of(only, {}, "", "") == Fault::BadWireKey);
    CHECK(fault_of(only, {}, "", "a b") == Fault::BadWireKey);
    CHECK_FALSE(fault_of(only, {}, "", "good").has_value());

    // A wire key where the validator would refuse it is not rendered, even with a valid key.
    RequestDefinition hp = mutation_a_header(); // header carrier: no wire key in the path
    hp.path_segments.emplace_back(WireKeyRef{});
    CHECK(validate_definition(hp).has_value());
    CHECK(fault_of(hp, kHello, "", "abc") == Fault::BadDefinition);
    RequestDefinition hb = mutation_a_header(); // header carrier: no wire key in the body
    hb.body_template = json::parse(R"({"ref":{"$wire_key":true}})");
    CHECK(validate_definition(hb).has_value());
    CHECK(fault_of(hb, kHello, "", "abc") == Fault::BadDefinition);
    RequestDefinition uq = mutation_d(); // unkeyed: no wire key anywhere
    uq.path_segments.emplace_back(WireKeyRef{});
    CHECK(fault_of(uq, kHello, "", "abc") == Fault::BadDefinition);
    RequestDefinition ub = mutation_d();
    ub.body_template = json::parse(R"({"ref":{"$wire_key":true}})");
    CHECK(fault_of(ub, kHello, "", "abc") == Fault::BadDefinition);
    RequestDefinition wq = mutation_a_body(); // never in a query value or a header value
    wq.query = {QueryParam{"k", WireKeyRef{}}};
    CHECK(fault_of(wq, kHello, "", "abc") == Fault::BadDefinition);
    RequestDefinition wh = mutation_a_body();
    wh.headers = {HeaderTemplate{"X-K", {WireKeyRef{}}}};
    CHECK(fault_of(wh, kHello, "", "abc") == Fault::BadDefinition);
    RequestDefinition wf = mutation_a_body(); // {"$wire_key":false} is not a placeholder
    wf.body_template = json::parse(R"({"ref":{"$wire_key":false},"name":{"$var":"item"}})");
    CHECK(fault_of(wf, kHello, "", "abc") == Fault::BadDefinition);
}

// ---------------------------------------------------------------------------------------------
// Which fault wins
// ---------------------------------------------------------------------------------------------

namespace {

/// A valid keyed mutation with one fault slot per phase of render().
struct Scenario {
    RequestDefinition def;
    Vals vals{{"item", "abc"}};
    std::string prefix = "/api";
    std::string key = "key-1";
    AuthInjection auth;
};

Scenario ord_base() {
    Scenario s;
    s.def = bare();
    s.def.path_segments = {Constant{"p"}, VariableRef{"item"}};
    s.def.query = {QueryParam{"q", Constant{"v"}}};
    s.def.headers = {HeaderTemplate{"X-H", {Constant{"ok"}}}};
    s.def.body_template = json::parse(R"({"a":"b"})");
    s.def.variables = {string_var("item", 8)};
    ReceiverDedupDecl a;
    a.carrier = KeyCarrier::Header;
    a.header = "Idempotency-Key";
    s.def.guarantee = a;
    return s;
}

using Mutator = void (*)(Scenario&);
constexpr std::size_t kPhases = 7;

const Mutator kBreak[kPhases] = {
    [](Scenario& s) { s.vals["item"] = "abcdefghi"; }, // variables
    [](Scenario& s) { s.key = "bad key!"; },           // wire key
    [](Scenario& s) {
        s.auth = {AuthScheme::ApiKeyHeader, "Authorization"};
    },                                                                          // auth
    [](Scenario& s) { s.prefix = "api"; },                                      // path
    [](Scenario& s) { s.def.query[0].value = Constant{"a\x01"}; },              // query
    [](Scenario& s) { s.def.headers[0].value = {Constant{"bad "}}; },           // headers
    [](Scenario& s) { s.def.body_template = json::array({json("\xC0\xAF")}); }, // body
};
const Fault kCodes[kPhases] = {Fault::BadValue,     Fault::BadWireKey, Fault::BadAuthHeader,
                               Fault::Path,         Fault::Encode,     Fault::HeaderValue,
                               Fault::BadDefinition};

std::optional<RenderFault> run(const Scenario& s) {
    return fault_of(s.def, s.vals, s.prefix, s.key, s.auth);
}

} // namespace

TEST_CASE("T-ORD render faults: the first failing phase wins", "[outbound_render]") {
    REQUIRE_FALSE(run(ord_base()).has_value());
    REQUIRE_FALSE(validate_definition(ord_base().def).has_value());
    // Each phase fails alone with its own code.
    for (std::size_t i = 0; i < kPhases; ++i) {
        Scenario s = ord_base();
        kBreak[i](s);
        INFO("phase " << i);
        CHECK(run(s) == kCodes[i]);
    }
    // Two phases failing at once give the earlier phase's code: every pair, adjacent or not.
    for (std::size_t i = 0; i < kPhases; ++i) {
        for (std::size_t j = i + 1; j < kPhases; ++j) {
            Scenario s = ord_base();
            kBreak[j](s);
            kBreak[i](s);
            INFO("phases " << i << " and " << j);
            CHECK(run(s) == kCodes[i]);
        }
    }
    // All seven at once.
    Scenario all = ord_base();
    for (std::size_t i = kPhases; i-- > 0;)
        kBreak[i](all);
    CHECK(run(all) == Fault::BadValue);

    // Inside phase 1: a declared variable first (a missing or a bad one, in declaration order),
    // then an undeclared name.
    Scenario v = ord_base();
    v.def.variables = {string_var("item", 8), string_var("other", 8)};
    v.vals = {{"item", "abcdefghi"}, {"zzz", "x"}}; // item bad, other missing, zzz undeclared
    CHECK(run(v) == Fault::BadValue);
    v.vals = {{"item", "ok"}, {"zzz", "x"}}; // other missing, zzz undeclared
    CHECK(run(v) == Fault::MissingVariable);
    v.vals = {{"item", "ok"}, {"other", "ok"}, {"zzz", "x"}, {"aaa", "y"}};
    CHECK(run(v) == Fault::UnknownVariable);
    // Inside phase 3: a clash with a definition header, and a name that is not a token.
    Scenario au = ord_base();
    au.auth = {AuthScheme::ApiKeyHeader, "X-H"};
    CHECK(run(au) == Fault::AuthHeaderClash);
    au.auth = {AuthScheme::ApiKeyHeader, "bad name"};
    CHECK(run(au) == Fault::BadAuthHeader);
    // Inside phase 4: the first failing segment, a path constant before an encode failure.
    Scenario p = ord_base();
    p.def.path_segments = {Constant{"p"}, VariableRef{"item"}, Constant{".."}};
    p.vals["item"] = "a/b";
    CHECK(run(p) == Fault::Encode);
    p.def.path_segments = {Constant{".."}, VariableRef{"item"}};
    CHECK(run(p) == Fault::Path);
    // Inside phase 5: an encode failure before the size of the whole.
    Scenario q = ord_base();
    q.def.query = {QueryParam{"q", Constant{"a\x01"}},
                   QueryParam{"r", Constant{std::string(9000, 'v')}}};
    CHECK(run(q) == Fault::Encode);
    q.def.query = {QueryParam{"r", Constant{std::string(9000, 'v')}}};
    CHECK(run(q) == Fault::PathAndQueryTooLong);
    // Inside phase 7: the first problem the walk meets.
    Scenario b = ord_base();
    b.def.body_template = json::array({json("\xC0\xAF"), json(std::string(300000, 'a'))});
    CHECK(run(b) == Fault::BadDefinition);
    b.def.body_template = json::array({json(std::string(300000, 'a')), json("\xC0\xAF")});
    CHECK(run(b) == Fault::BodyTooLarge);
    // canonical_variable_bytes runs phase 1 only: nothing after it can fail it.
    Scenario c = ord_base();
    for (std::size_t i = 1; i < kPhases; ++i)
        kBreak[i](c);
    CHECK(canonical_variable_bytes(c.def, c.vals).has_value());
}

// ---------------------------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------------------------

TEST_CASE("T8r render headers: override and hop names, and names with other bytes, are refused",
          "[outbound_render]") {
    const auto refused = [](const std::string& n) {
        INFO("name " << n);
        RequestDefinition h = bare();
        h.headers = {HeaderTemplate{n, {Constant{"1"}}}};
        CHECK(fault_of(h, {}) == Fault::BadDefinition);
        RequestDefinition c = mutation_a_header();
        std::get<ReceiverDedupDecl>(*c.guarantee).header = n;
        CHECK(fault_of(c, kHello, "", "abc") == Fault::BadDefinition);
        const auto a =
            go(mutation_a_header(), kHello, "", "abc", AuthInjection{AuthScheme::ApiKeyHeader, n});
        REQUIRE_FALSE(a.has_value());
        CHECK(a.error() == Fault::BadAuthHeader);
    };
    for (const auto n : yuzu::test::kOverrideAndHopHeaders)
        for (const bool upper : {false, true})
            refused(yuzu::test::header_in_case(n, upper));
    for (const auto n : yuzu::test::kNonAlnumHeaderNames)
        refused(std::string{n});
}

TEST_CASE("T-POS header byte rule agrees with check_header_value for all 256 bytes",
          "[outbound_render]") {
    for (int b = 0; b < 256; ++b) {
        const std::string text{'x', static_cast<char>(b), 'x'};
        INFO("byte " << b);
        CHECK(encode_for(EncoderPosition::HeaderValue, text).has_value() ==
              check_header_value(text).has_value());
    }
}

TEST_CASE("T12r render auth: checked, never applied", "[outbound_render]") {
    const RequestDefinition d =
        mutation_a_header(); // headers X-Request-Id, carrier Idempotency-Key
    const auto go_auth = [&](AuthScheme s, std::string name) {
        return go(d, kHello, "", "kk", AuthInjection{s, std::move(name)});
    };
    // ApiKeyHeader with a token that is neither reserved nor already used: accepted, echoed, and
    // no header is added for it.
    const auto ok = go_auth(AuthScheme::ApiKeyHeader, "X-Vendor-Key");
    REQUIRE(ok.has_value());
    CHECK(ok->auth.scheme == AuthScheme::ApiKeyHeader);
    CHECK(ok->auth.header_name == "X-Vendor-Key");
    CHECK(ok->headers == HeaderList{{"X-Request-Id", "req-hello"}, {"Idempotency-Key", "kk"}});
    // A name that is not a token or is reserved.
    for (const char* bad : {"", "Bad Name", "x\r\ny", "a:b", "Authorization", "authorization",
                            "Cookie", "Host", "Proxy-Foo", "Content-Type", "Via"}) {
        INFO("name " << bad);
        CHECK(go_auth(AuthScheme::ApiKeyHeader, bad).error() == Fault::BadAuthHeader);
    }
    // A name with `_` is refused as BadAuthHeader, the same rule as a definition header name
    // (is_request_header_name): a receiver may read `_` as `-`, so `X_Api_Key` would reach the
    // reserved X-Api-Key and `X_Request_Id` would reach a definition header.
    for (const char* bad : {"X_Api_Key", "x_api_key", "X_Vendor_Key", "X_Request_Id",
                            "Idempotency_Key", "a_b", "_", "X-Custom_"}) {
        INFO("name " << bad);
        CHECK(go_auth(AuthScheme::ApiKeyHeader, bad).error() == Fault::BadAuthHeader);
    }
    // A name of the request or the carrier header spelled with `-` is judged by the clash rule, and
    // the `_` spelling is refused before it: BadAuthHeader, not AuthHeaderClash and not accepted.
    CHECK(go_auth(AuthScheme::ApiKeyHeader, "X-Request-Id").error() == Fault::AuthHeaderClash);
    CHECK(go_auth(AuthScheme::ApiKeyHeader, "X_Request_Id").error() == Fault::BadAuthHeader);
    CHECK(go_auth(AuthScheme::ApiKeyHeader, "Idempotency-Key").error() == Fault::AuthHeaderClash);
    CHECK(go_auth(AuthScheme::ApiKeyHeader, "Idempotency_Key").error() == Fault::BadAuthHeader);
    // X-Api-Key is reserved for a definition and allowed as the connection's key header; the `_`
    // spelling is refused.
    for (const char* key : {"X-Api-Key", "x-api-key", "X-API-KEY"}) {
        INFO("name " << key);
        const auto r = go_auth(AuthScheme::ApiKeyHeader, key);
        REQUIRE(r.has_value());
        CHECK(r->auth.header_name == key);
    }
    CHECK(go_auth(AuthScheme::ApiKeyHeader, "X_Api_Key").error() == Fault::BadAuthHeader);
    // A name that clashes, ignoring case, with a definition header or the carrier header.
    CHECK(go_auth(AuthScheme::ApiKeyHeader, "x-request-id").error() == Fault::AuthHeaderClash);
    CHECK(go_auth(AuthScheme::ApiKeyHeader, "X-REQUEST-ID").error() == Fault::AuthHeaderClash);
    CHECK(go_auth(AuthScheme::ApiKeyHeader, "idempotency-key").error() == Fault::AuthHeaderClash);
    CHECK(go_auth(AuthScheme::ApiKeyHeader, "X-Request-Id2").has_value());
    // The other schemes carry no header name here: they use the reserved Authorization header,
    // which a later step sets.
    for (const AuthScheme s : {AuthScheme::None, AuthScheme::Basic, AuthScheme::BearerStatic,
                               AuthScheme::OAuth2ClientCredentials}) {
        const auto r = go_auth(s, "");
        REQUIRE(r.has_value());
        CHECK(r->auth.scheme == s);
        CHECK(r->auth.header_name.empty());
        CHECK(r->headers == HeaderList{{"X-Request-Id", "req-hello"}, {"Idempotency-Key", "kk"}});
        // A value result is an empty optional here, so it fails the check instead of reading
        // `.error()` of a value.
        const auto auth_fault = [&](std::string name) -> std::optional<Fault> {
            const auto a = go_auth(s, std::move(name));
            return a ? std::nullopt : std::optional<Fault>{a.error()};
        };
        CHECK(auth_fault("X-Vendor-Key") == Fault::BadAuthHeader);
        CHECK(auth_fault("Authorization") == Fault::BadAuthHeader);
    }
    // A scheme outside the enum.
    const auto count = go_auth(AuthScheme::kCount, "");
    REQUIRE_FALSE(count.has_value());
    CHECK(count.error() == Fault::Unimplemented);
    const auto unknown = go_auth(static_cast<AuthScheme>(200), "X-Vendor-Key");
    REQUIRE_FALSE(unknown.has_value());
    CHECK(unknown.error() == Fault::Unimplemented);
    // The default is no auth.
    const auto def = go(d, kHello, "", "kk");
    REQUIRE(def.has_value());
    CHECK(def->auth.scheme == AuthScheme::None);
    CHECK(def->auth.header_name.empty());
}

// ---------------------------------------------------------------------------------------------
// canonical_variable_bytes
// ---------------------------------------------------------------------------------------------

TEST_CASE("T32 canonical_variable_bytes: stable, typed, same refusals", "[outbound_render]") {
    RequestDefinition d = bare();
    d.variables = {string_var("item"), int_var("count")};
    // Per variable, sorted by name: u32be(len) name, u32be(len) type name, u32be(len) value.
    const std::string expected = "\x00\x00\x00\x05"s
                                 "count"
                                 "\x00\x00\x00\x07"s
                                 "integer"
                                 "\x00\x00\x00\x02"s
                                 "42"
                                 "\x00\x00\x00\x04"s
                                 "item"
                                 "\x00\x00\x00\x06"s
                                 "string"
                                 "\x00\x00\x00\x05"s
                                 "hello";
    const auto a = canonical_variable_bytes(d, Vals{{"item", "hello"}, {"count", "42"}});
    REQUIRE(a.has_value());
    CHECK(*a == expected);
    // Insertion order does not matter.
    Vals other;
    other.emplace("count", "42");
    other.emplace("item", "hello");
    CHECK(*canonical_variable_bytes(d, other) == expected);
    // The declaration order does not matter either.
    RequestDefinition rev = d;
    std::swap(rev.variables[0], rev.variables[1]);
    CHECK(*canonical_variable_bytes(rev, other) == expected);
    // The same text under another type is different bytes.
    RequestDefinition as_string = bare();
    as_string.variables = {string_var("item"), string_var("count")};
    const auto s = canonical_variable_bytes(as_string, other);
    REQUIRE(s.has_value());
    CHECK(*s != expected);
    CHECK(s->find("\x00\x00\x00\x06"s
                  "string"s
                  "\x00\x00\x00\x02"s
                  "42") != std::string::npos);
    // A Boolean, and a String holding a control byte kept as is.
    RequestDefinition mix = bare();
    mix.variables = {bool_var("b"), string_var("s")};
    CHECK(*canonical_variable_bytes(mix, Vals{{"b", "false"}, {"s", "a\x01 b"}}) ==
          "\x00\x00\x00\x01"s
          "b"
          "\x00\x00\x00\x07"s
          "boolean"
          "\x00\x00\x00\x05"s
          "false"
          "\x00\x00\x00\x01"s
          "s"
          "\x00\x00\x00\x06"s
          "string"
          "\x00\x00\x00\x04"s
          "a\x01 b");
    // No variables: no bytes.
    CHECK(canonical_variable_bytes(bare(), {})->empty());
    // The same refusals as render.
    CHECK(
        canonical_variable_bytes(d, Vals{{"item", "hello"}, {"count", "42"}, {"x", "1"}}).error() ==
        Fault::UnknownVariable);
    CHECK(canonical_variable_bytes(d, Vals{{"item", "hello"}}).error() == Fault::MissingVariable);
    CHECK(canonical_variable_bytes(d, Vals{{"item", "hello"}, {"count", "042"}}).error() ==
          Fault::BadValue);
    // The wire key, the key class, the auth, the id and the registry version are not in it: a
    // keyed and an unkeyed definition with the same variables give the same bytes.
    RequestDefinition keyed = mutation_a_header();
    RequestDefinition plain = mutation_d();
    plain.id = "another_id";
    CHECK(*canonical_variable_bytes(keyed, kHello) == *canonical_variable_bytes(plain, kHello));
    CHECK(canonical_variable_bytes(keyed, kHello)->find("Idempotency") == std::string::npos);
}

// ---------------------------------------------------------------------------------------------
// Types and faults
// ---------------------------------------------------------------------------------------------

TEST_CASE("T18 render holds no secret type", "[outbound_render]") {
    // The members of AuthInjection and RenderedRequest are standard types and registry enums.
    AuthInjection a;
    const auto& [scheme, header_name] = a;
    STATIC_REQUIRE(std::is_same_v<decltype(scheme), const AuthScheme>);
    STATIC_REQUIRE(std::is_same_v<decltype(header_name), const std::string>);
    RenderedRequest r;
    const auto& [method, path_and_query, headers, body, content_type, auth] = r;
    STATIC_REQUIRE(std::is_same_v<decltype(method), const HttpMethod>);
    STATIC_REQUIRE(std::is_same_v<decltype(path_and_query), const std::string>);
    STATIC_REQUIRE(
        std::is_same_v<decltype(headers), const std::vector<std::pair<std::string, std::string>>>);
    STATIC_REQUIRE(std::is_same_v<decltype(body), const std::string>);
    STATIC_REQUIRE(std::is_same_v<decltype(content_type), const std::string>);
    STATIC_REQUIRE(std::is_same_v<decltype(auth), const AuthInjection>);
    // The fault is a plain enum: it cannot hold text.
    STATIC_REQUIRE(std::is_enum_v<RenderFault>);
    STATIC_REQUIRE(sizeof(RenderFault) == 1);
}

TEST_CASE("T19 render faults carry no input", "[outbound_render]") {
    const std::vector<std::pair<RenderFault, std::string_view>> names = {
        {Fault::UnknownVariable, "unknown_variable"},
        {Fault::MissingVariable, "missing_variable"},
        {Fault::BadValue, "bad_value"},
        {Fault::Encode, "encode"},
        {Fault::Path, "path"},
        {Fault::PathAndQueryTooLong, "path_and_query_too_long"},
        {Fault::BadWireKey, "bad_wire_key"},
        {Fault::BodyTooLarge, "body_too_large"},
        {Fault::HeaderValue, "header_value"},
        {Fault::AuthHeaderClash, "auth_header_clash"},
        {Fault::BadAuthHeader, "bad_auth_header"},
        {Fault::BadServerValue, "bad_server_value"},
        {Fault::BadDefinition, "bad_definition"},
        {Fault::Unimplemented, "unimplemented"},
    };
    REQUIRE(names.size() == static_cast<std::size_t>(Fault::kCount));
    std::vector<std::string_view> seen;
    for (const auto& [f, n] : names) {
        CHECK(render_fault_name(f) == n);
        CHECK(render_fault_name(f) != "unknown");
        for (const auto s : seen)
            CHECK(s != render_fault_name(f));
        seen.push_back(render_fault_name(f));
    }
    CHECK(render_fault_name(Fault::kCount) == "unknown");
    CHECK(render_fault_name(static_cast<RenderFault>(99)) == "unknown");
    // A sentinel fed to paths that refuse a value, a wire key, an auth header name, a variable
    // name, text that is not UTF-8 and a header name: no fault name holds any of it.
    const std::string sentinel = "SENTINEL-4c1f!";
    std::vector<std::optional<RenderFault>> faults;
    faults.push_back(fault_of(mutation_d(), Vals{{"item", sentinel + "/"}}));    // path
    faults.push_back(fault_of(mutation_a_header(), kHello, sentinel, sentinel)); // key
    faults.push_back(fault_of(mutation_d(), kHello, "", "",
                              AuthInjection{AuthScheme::ApiKeyHeader, sentinel + " "})); // auth
    faults.push_back(fault_of(mutation_d(), Vals{{sentinel, "x"}, {"item", "x"}}));      // unknown
    faults.push_back(fault_of(mutation_d(), Vals{{"item", sentinel + "\xC0"}}));         // utf-8
    RequestDefinition h = bare();
    h.headers = {HeaderTemplate{sentinel + " ", {Constant{"x"}}}};
    faults.push_back(fault_of(h, {}));
    for (const auto& f : faults) {
        REQUIRE(f.has_value());
        const auto name = std::string{render_fault_name(*f)};
        CHECK(name.find("SENTINEL") == std::string::npos);
        CHECK(name.find("sentinel") == std::string::npos);
        CHECK(name.find("4c1f") == std::string::npos);
    }
}

// ---------------------------------------------------------------------------------------------
// Sweeps
// ---------------------------------------------------------------------------------------------

TEST_CASE("T-SWEEP encoder position: every position encodes", "[outbound_render]") {
    const auto failed = test::sweep_failures<EncoderPosition>([](EncoderPosition p) {
        const auto r = encode_for(p, "a b");
        switch (p) {
        case EncoderPosition::PathSegment:
        case EncoderPosition::QueryValue:
            return r == "a%20b";
        case EncoderPosition::HeaderValue:
            return r == "a b";
        case EncoderPosition::JsonValue:
            return r == "\"a b\"";
        case EncoderPosition::kCount:
            break;
        }
        return false;
    });
    CHECK(failed.empty());
    // A position outside the enum encodes nothing.
    CHECK(encode_for(EncoderPosition::kCount, "a").error() == Fault::Unimplemented);
    CHECK(encode_for(static_cast<EncoderPosition>(77), "a").error() == Fault::Unimplemented);
}

TEST_CASE("T-POS encoder position: refusals per position", "[outbound_render]") {
    // Path segment: a separator, a dot segment, a triplet, a control byte.
    for (const char* bad : {"a/b", "..", "%41", "\x01", ""})
        CHECK(encode_for(EncoderPosition::PathSegment, bad).error() == Fault::Encode);
    // Query value: a control byte, text that is not UTF-8; a triplet is data.
    CHECK(encode_for(EncoderPosition::QueryValue, "\n").error() == Fault::Encode);
    CHECK(encode_for(EncoderPosition::QueryValue, "\xC0\xAF").error() == Fault::Encode);
    CHECK(encode_for(EncoderPosition::QueryValue, "%41") == "%2541");
    CHECK(encode_for(EncoderPosition::QueryValue, "") == "");
    // Header value: a control byte, every byte >= 0x80; edge spaces are the caller's whole-value
    // check, so they pass here.
    for (const char* bad : {"\r", "a\nb", "\t", "\x7F", "\xC3\xA9", "\x80"})
        CHECK(encode_for(EncoderPosition::HeaderValue, bad).error() == Fault::Encode);
    CHECK(encode_for(EncoderPosition::HeaderValue, " a ") == " a ");
    CHECK(encode_for(EncoderPosition::HeaderValue, "") == "");
    // JSON value: the escaped string literal; control bytes are escaped, text that is not UTF-8
    // and NUL are refused.
    CHECK(encode_for(EncoderPosition::JsonValue, "") == "\"\"");
    CHECK(encode_for(EncoderPosition::JsonValue, "a\nb") == "\"a\\nb\"");
    CHECK(encode_for(EncoderPosition::JsonValue, "\x01") == "\"\\u0001\"");
    CHECK(encode_for(EncoderPosition::JsonValue, "q\"\\") == "\"q\\\"\\\\\"");
    CHECK(encode_for(EncoderPosition::JsonValue, "caf\xC3\xA9") == "\"caf\xC3\xA9\"");
    CHECK(encode_for(EncoderPosition::JsonValue, "\xC0\xAF").error() == Fault::Encode);
    CHECK(encode_for(EncoderPosition::JsonValue, "a\xFF").error() == Fault::Encode);
    CHECK(encode_for(EncoderPosition::JsonValue, "\xED\xA0\x80").error() == Fault::Encode);
    CHECK(encode_for(EncoderPosition::JsonValue, "a\0b"s).error() == Fault::Encode);
}

TEST_CASE("T-SWEEP body encoding: every encoding sets its content type", "[outbound_render]") {
    const auto failed = test::sweep_failures<BodyEncoding>([](BodyEncoding e) {
        switch (e) {
        case BodyEncoding::Json:
            return content_type_of(e) == "application/json";
        case BodyEncoding::kCount:
            break;
        }
        return false;
    });
    CHECK(failed.empty());
    // The renderer sets that content type for a body, from the same dispatch.
    const auto r = go(mutation_d(), kHello);
    REQUIRE(r.has_value());
    CHECK(r->content_type == content_type_of(BodyEncoding::Json));
    CHECK_FALSE(r->content_type.empty());
}

TEST_CASE("T-ENC body encoding: no body, no content type", "[outbound_render]") {
    CHECK(content_type_of(BodyEncoding::kCount).empty());
    CHECK(content_type_of(static_cast<BodyEncoding>(5)).empty());
    RequestDefinition d = mutation_d();
    d.body_template.reset();
    const auto r = go(d, kHello);
    REQUIRE(r.has_value());
    CHECK(r->body.empty());
    CHECK(r->content_type.empty());
    CHECK_FALSE(has_header(r->headers, "Content-Type"));
    // A read has no body and no content type.
    const auto g = go(read_plain(), kHello);
    REQUIRE(g.has_value());
    CHECK(g->method == HttpMethod::Get);
    CHECK(g->body.empty());
    CHECK(g->content_type.empty());
    CHECK(g->path_and_query == "/records/hello?mode=strict");
    // A body that is an empty JSON object is still a body.
    d.body_template = json::object();
    const auto e = go(d, kHello);
    REQUIRE(e.has_value());
    CHECK(e->body == "{}");
    CHECK(e->content_type == "application/json");
}

TEST_CASE("T-MUT sweep helper fails on a synthetic dispatch missing a case", "[outbound_render]") {
    // A dispatch that handles every position: nothing reported.
    const auto full = [](EncoderPosition p) {
        switch (p) {
        case EncoderPosition::PathSegment:
        case EncoderPosition::QueryValue:
        case EncoderPosition::HeaderValue:
        case EncoderPosition::JsonValue:
            return true;
        case EncoderPosition::kCount:
            break;
        }
        return false;
    };
    CHECK(test::sweep_failures<EncoderPosition>(full).empty());
    // The same dispatch with the last case left out: the helper names it.
    const auto missing_last = [](EncoderPosition p) {
        switch (p) {
        case EncoderPosition::PathSegment:
        case EncoderPosition::QueryValue:
        case EncoderPosition::HeaderValue:
            return true;
        case EncoderPosition::JsonValue:
        case EncoderPosition::kCount:
            break;
        }
        return false;
    };
    CHECK(test::sweep_failures<EncoderPosition>(missing_last) ==
          std::vector<std::size_t>{static_cast<std::size_t>(EncoderPosition::JsonValue)});
    // The first and a middle case left out as well.
    const auto missing_two = [](EncoderPosition p) {
        return p == EncoderPosition::QueryValue || p == EncoderPosition::JsonValue;
    };
    CHECK(test::sweep_failures<EncoderPosition>(missing_two) == std::vector<std::size_t>{0, 2});
    // A dispatch that answers nothing fails every enumerator, and the sweep stops at kCount.
    CHECK(test::sweep_failures<BodyEncoding>([](BodyEncoding) { return false; }) ==
          std::vector<std::size_t>{0});
    // A call counter shows the helper calls the dispatch once per enumerator, no more.
    std::size_t calls = 0;
    [[maybe_unused]] const auto none = test::sweep_failures<EncoderPosition>([&](EncoderPosition) {
        ++calls;
        return true;
    });
    CHECK(calls == static_cast<std::size_t>(EncoderPosition::kCount));
}

// ---------------------------------------------------------------------------------------------
// Totality
// ---------------------------------------------------------------------------------------------

TEST_CASE("render is total: hostile unvalidated definitions", "[outbound_render]") {
    struct Row {
        const char* label;
        std::function<void(RequestDefinition&)> edit;
        bool big_values = false; ///< render with 4 KiB values; otherwise with a one-byte value
    };
    const std::vector<Row> rows = {
        {"method out of range",
         [](RequestDefinition& d) {
             d.method = HttpMethod::kCount;
         }},
        {"method far out of range",
         [](RequestDefinition& d) {
             d.method = static_cast<HttpMethod>(200);
         }},
        {"variable type out of range",
         [](RequestDefinition& d) {
             d.variables[0].type = static_cast<VariableType>(9);
         }},
        {"two variables, one name",
         [](RequestDefinition& d) {
             d.variables.push_back(string_var("item"));
         }},
        {"header name with a CR LF",
         [](RequestDefinition& d) {
             d.headers[0].name = "X\r\nEvil: 1";
         }},
        {"reserved header name",
         [](RequestDefinition& d) {
             d.headers[0].name = "Host";
         }},
        {"empty header name",
         [](RequestDefinition& d) {
             d.headers[0].name = "";
         }},
        {"query name with an ampersand",
         [](RequestDefinition& d) {
             d.query[0].name = "a&b=c";
         }},
        {"path segment of the wire key with no class",
         [](RequestDefinition& d) {
             d.path_segments.emplace_back(WireKeyRef{});
         }},
        {"key filter in a path segment",
         [](RequestDefinition& d) {
             d.path_segments.emplace_back(KeyFilter{"ref"});
         }},
        {"key filter in a query value of a mutation",
         [](RequestDefinition& d) {
             d.query[0].value = KeyFilter{"ref"};
         }},
        {"key filter in a header value",
         [](RequestDefinition& d) {
             d.headers[0].value = {KeyFilter{"ref"}};
         }},
        {"body on a read",
         [](RequestDefinition& d) {
             d.effect = Effect::Read;
             d.method = HttpMethod::Get;
         }},
        {"body with a $var that is not a string",
         [](RequestDefinition& d) {
             d.body_template = json::parse(R"({"a":{"$var":5}})");
         }},
        {"body with an undeclared $var",
         [](RequestDefinition& d) {
             d.body_template = json::parse(R"({"a":{"$var":"zzz"}})");
         }},
        {"body with a $request_id that is false",
         [](RequestDefinition& d) {
             d.body_template = json::parse(R"({"a":{"$request_id":false}})");
         }},
        {"body with a $request_id that is a string",
         [](RequestDefinition& d) {
             d.body_template = json::parse(R"({"a":{"$request_id":"x"}})");
         }},
        {"body with a $request_id beside another key",
         [](RequestDefinition& d) {
             d.body_template = json::parse(R"({"a":{"$request_id":true,"b":1}})");
         }},
        {"body with an unknown $ key",
         [](RequestDefinition& d) {
             d.body_template = json::parse(R"({"a":{"$other":1}})");
         }},
        {"body with a $ key beside another key",
         [](RequestDefinition& d) {
             d.body_template = json::parse(R"({"a":{"$var":"item","b":1}})");
         }},
        {"body with a non-finite number",
         [](RequestDefinition& d) {
             d.body_template = json::array({json(std::numeric_limits<double>::quiet_NaN())});
         }},
        {"body 100 levels deep",
         [](RequestDefinition& d) {
             json j = 1;
             for (int i = 0; i < 100; ++i)
                 j = json::array({j});
             d.body_template = j;
         }},
        {"body of binary type",
         [](RequestDefinition& d) {
             d.body_template = json::array({json::binary({1, 2, 3})});
         }},
        {"carrier header that is not a token",
         [](RequestDefinition& d) {
             ReceiverDedupDecl a;
             a.carrier = KeyCarrier::Header;
             a.header = "bad name";
             d.guarantee = a;
         }},
        {"carrier header that is reserved",
         [](RequestDefinition& d) {
             ReceiverDedupDecl a;
             a.carrier = KeyCarrier::Header;
             a.header = "Authorization";
             d.guarantee = a;
         }},
        {"carrier header that repeats a definition header",
         [](RequestDefinition& d) {
             ReceiverDedupDecl a;
             a.carrier = KeyCarrier::Header;
             a.header = "x-request-id";
             d.guarantee = a;
         }},
        {"32 segments of 4 KiB values",
         [](RequestDefinition& d) {
             d.path_segments.clear();
             for (int i = 0; i < 32; ++i)
                 d.path_segments.emplace_back(VariableRef{"item"});
             d.variables = {string_var("item", 4096)};
         },
         true},
        {"100 repeats of a 4 KiB body value",
         [](RequestDefinition& d) {
             json a = json::array();
             for (int i = 0; i < 100; ++i)
                 a.push_back(json::parse(R"({"$var":"item"})"));
             d.body_template = a;
             d.variables = {string_var("item", 4096)};
         },
         true},
    };
    for (const auto& row : rows) {
        RequestDefinition d = mutation_d();
        row.edit(d);
        INFO(row.label);
        // The one-byte value is valid for every variable the rows leave alone, so the fault is the
        // row's own; the two size rows use 4 KiB values, which their variables allow.
        const Vals values{{"item", row.big_values ? std::string(4096, 'v') : "v"s}};
        std::expected<RenderedRequest, RenderFault> r;
        REQUIRE_NOTHROW(r = go(d, values, "/api", "abc"));
        CHECK_FALSE(r.has_value());
        std::expected<std::string, RenderFault> bytes;
        REQUIRE_NOTHROW(bytes = canonical_variable_bytes(d, values));
    }
}

// ---------------------------------------------------------------------------------------------
// Contract rows
// ---------------------------------------------------------------------------------------------

TEST_CASE("contract rows: render tables are complete and name real tests", "[outbound_render]") {
    STATIC_REQUIRE(rows_complete<EncoderPosition>(kRowsEncoderPosition));
    STATIC_REQUIRE(rows_complete<BodyEncoding>(kRowsBodyEncoding));
    REQUIRE(std::size(kRowsEncoderPosition) == 4);
    for (const auto& row : kRowsEncoderPosition) {
        CHECK(row.positive_test == "T-SWEEP encoder position: every position encodes");
        CHECK(row.negative_test == "T-POS encoder position: refusals per position");
    }
    REQUIRE(std::size(kRowsBodyEncoding) == 1);
    CHECK(kRowsBodyEncoding[0].positive_test ==
          "T-SWEEP body encoding: every encoding sets its content type");
    CHECK(kRowsBodyEncoding[0].negative_test == "T-ENC body encoding: no body, no content type");
}

TEST_CASE("decode_canonical_variables: the inverse of canonical_variable_bytes, strict",
          "[outbound_render]") {
    const std::string one = std::string{"\0\0\0\1a\0\0\0\6string\0\0\0\2hi", 21};
    const auto decoded = decode_canonical_variables(one);
    REQUIRE(decoded.has_value());
    CHECK(*decoded == VariableValues{{"a", "hi"}});
    CHECK(decode_canonical_variables("") == VariableValues{});
    CHECK_FALSE(decode_canonical_variables(one.substr(0, one.size() - 1)).has_value());
    CHECK_FALSE(decode_canonical_variables(one + "x").has_value());
    // names must strictly increase: the same name twice, or out of order, is refused
    CHECK_FALSE(decode_canonical_variables(one + one).has_value());
    const std::string b = std::string{"\0\0\0\1b\0\0\0\6string\0\0\0\2hi", 21};
    CHECK(decode_canonical_variables(one + b).has_value());
    CHECK_FALSE(decode_canonical_variables(b + one).has_value());
}

// ---------------------------------------------------------------------------------------------
// The job reference of a started job
// ---------------------------------------------------------------------------------------------

namespace {

/// The read that asks about a started job: GET /jobs/<reference>/state.
RequestDefinition poll_in_path() {
    RequestDefinition d = bare();
    d.id = "read_job";
    d.effect = Effect::Read;
    d.method = HttpMethod::Get;
    d.guarantee.reset();
    d.rules.clear();
    d.path_segments = {Constant{"jobs"}, JobRef{}, Constant{"state"}};
    return d;
}

/// The same read with the reference as a query value: GET /jobs?id=<reference>&v=2.
RequestDefinition poll_in_query() {
    RequestDefinition d = poll_in_path();
    d.path_segments = {Constant{"jobs"}};
    d.query = {QueryParam{"id", JobRef{}}, QueryParam{"v", Constant{"2"}}};
    return d;
}

/// render() of `d` with a job reference and nothing else to fill.
std::expected<RenderedRequest, RenderFault> go_ref(const RequestDefinition& d, std::string_view ref,
                                                   std::string_view prefix = "",
                                                   const AuthInjection& auth = {}) {
    const Vals none{};
    return render(d, RenderInput{prefix, auth, none, "", "", ref});
}

std::optional<RenderFault> ref_fault(const RequestDefinition& d, std::string_view ref) {
    const auto r = go_ref(d, ref);
    return r ? std::nullopt : std::optional<RenderFault>{r.error()};
}

} // namespace

TEST_CASE("T-JOB render: the job reference is one path segment or one query value",
          "[outbound_render]") {
    auto r = go_ref(poll_in_path(), "job-42");
    REQUIRE(r.has_value());
    CHECK(r->method == HttpMethod::Get);
    CHECK(r->path_and_query == "/jobs/job-42/state");
    CHECK(r->body.empty());
    CHECK(r->content_type.empty());
    CHECK(r->headers.empty());

    r = go_ref(poll_in_path(), "job-42", "/api/v1");
    REQUIRE(r.has_value());
    CHECK(r->path_and_query == "/api/v1/jobs/job-42/state");

    r = go_ref(poll_in_query(), "job-42");
    REQUIRE(r.has_value());
    CHECK(r->path_and_query == "/jobs?id=job-42&v=2");

    // Each byte the position's encoder does not pass is percent-encoded, so the reference cannot
    // add a slash, a query or a second value.
    r = go_ref(poll_in_path(), "a:b+c=d&e@f");
    REQUIRE(r.has_value());
    CHECK(r->path_and_query == "/jobs/a%3Ab%2Bc%3Dd%26e%40f/state");
    r = go_ref(poll_in_query(), "a:b+c=d&e@f");
    REQUIRE(r.has_value());
    CHECK(r->path_and_query == "/jobs?id=a%3Ab%2Bc%3Dd%26e%40f&v=2");

    // Dots inside a reference are plain bytes.
    r = go_ref(poll_in_path(), "a.b");
    REQUIRE(r.has_value());
    CHECK(r->path_and_query == "/jobs/a.b/state");
}

TEST_CASE("T-JOB render: a reference that is not a job reference is refused in both positions",
          "[outbound_render]") {
    const std::vector<std::pair<const char*, std::string>> bad = {
        {"empty", ""},
        {"one dot", "."},
        {"two dots", ".."},
        {"dots first", "..a"},
        {"dots last", "a.."},
        {"three dots", "..."},
        {"dots inside", "a..b"},
        {"a slash", "a/b"},
        {"an encoded slash", "a%2Fb"},
        {"a backslash", "a\\b"},
        {"a percent", "a%b"},
        {"a question mark", "a?b"},
        {"a hash", "a#b"},
        {"a space", "a b"},
        {"a tab", "a\tb"},
        {"a line feed", "a\nb"},
        {"a NUL", std::string("a\0b", 3)},
        {"a delete byte", "a\x7f"},
        {"a byte of 0x80 or above", "caf\xc3\xa9"},
        {"257 bytes", std::string(257, 'a')},
    };
    for (const auto& [label, ref] : bad) {
        INFO(label);
        CHECK(ref_fault(poll_in_path(), ref) == Fault::BadServerValue);
        CHECK(ref_fault(poll_in_query(), ref) == Fault::BadServerValue);
    }
    // The edges that pass: one byte, the longest, and the visible ASCII that is not refused.
    for (const std::string& ok : {std::string("a"), std::string(256, 'a'), std::string("0Az~"),
                                  std::string("!$'()*,;=:@-_.|")}) {
        INFO(ok);
        CHECK_FALSE(ref_fault(poll_in_path(), ok).has_value());
        CHECK_FALSE(ref_fault(poll_in_query(), ok).has_value());
    }
    // A reference at the cap makes a path and query that still fit.
    const auto longest = go_ref(poll_in_path(), std::string(256, 'a'));
    REQUIRE(longest.has_value());
    CHECK(longest->path_and_query == "/jobs/" + std::string(256, 'a') + "/state");
}

TEST_CASE("T-JOB render: a reference is rendered exactly when it is a job reference",
          "[outbound_render]") {
    // Every string of one to three bytes over an alphabet of the bytes that matter, and the
    // samples that name the dots. An accepted one is a path segment and a query value as it is
    // (after encoding) and leaves no ".." in the request target; a refused one is never rendered.
    std::vector<std::string> samples = {"..a",   "a..", "...", "a..b", "a.b",
                                        "a.b.c", ".a",  "a.",  ".."};
    const std::string alphabet = ".a%/ ~-";
    for (const char c1 : alphabet) {
        samples.emplace_back(1, c1);
        for (const char c2 : alphabet) {
            samples.push_back(std::string{c1, c2});
            for (const char c3 : alphabet)
                samples.push_back(std::string{c1, c2, c3});
        }
    }
    std::size_t accepted = 0;
    for (const auto& ref : samples) {
        INFO(ref);
        const bool allowed = is_job_reference(ref);
        const auto in_path = go_ref(poll_in_path(), ref);
        const auto in_query = go_ref(poll_in_query(), ref);
        CHECK(in_path.has_value() == allowed);
        CHECK(in_query.has_value() == allowed);
        if (!allowed) {
            CHECK(ref_fault(poll_in_path(), ref) == Fault::BadServerValue);
            CHECK(ref_fault(poll_in_query(), ref) == Fault::BadServerValue);
            continue;
        }
        ++accepted;
        REQUIRE(in_path.has_value());
        REQUIRE(in_query.has_value());
        CHECK(in_path->path_and_query.find("..") == std::string::npos);
        CHECK(in_query->path_and_query.find("..") == std::string::npos);
    }
    CHECK(accepted > 0);
    // The dot samples in particular: none that holds ".." renders, and the ones that do not do.
    for (const char* dotted : {"..a", "a..", "...", "a..b"}) {
        INFO(dotted);
        CHECK_FALSE(is_job_reference(dotted));
        CHECK(ref_fault(poll_in_path(), dotted) == Fault::BadServerValue);
        CHECK(ref_fault(poll_in_query(), dotted) == Fault::BadServerValue);
    }
    for (const char* plain : {"a.b", "a.b.c", ".a", "a."}) {
        INFO(plain);
        CHECK(is_job_reference(plain));
        CHECK_FALSE(ref_fault(poll_in_path(), plain).has_value());
        CHECK_FALSE(ref_fault(poll_in_query(), plain).has_value());
    }
}

TEST_CASE("T-JOB render: the reference is never a header value or a body leaf",
          "[outbound_render]") {
    auto header = poll_in_path();
    header.headers = {HeaderTemplate{"X-Job", {JobRef{}}}};
    CHECK(ref_fault(header, "job-42") == Fault::BadDefinition);
    header.headers = {HeaderTemplate{"X-Job", {Constant{"j-"}, JobRef{}}}};
    CHECK(ref_fault(header, "job-42") == Fault::BadDefinition);

    RequestDefinition body = bare();
    body.body_template = json::parse(R"({"id":{"$job_ref":true}})");
    CHECK(ref_fault(body, "job-42") == Fault::BadDefinition);
    body.body_template = json::parse(R"({"id":{"$job_ref":false}})");
    CHECK(ref_fault(body, "job-42") == Fault::BadDefinition);
}

TEST_CASE("T-JOB render: a definition with no job reference ignores the value",
          "[outbound_render]") {
    const auto plain = go(mutation_d(), kHello);
    REQUIRE(plain.has_value());
    for (const std::string_view ref : {std::string_view{"job-42"}, std::string_view{"a/b"}}) {
        const auto r = render(mutation_d(), RenderInput{"", {}, kHello, "", "", ref});
        REQUIRE(r.has_value());
        CHECK(r->path_and_query == plain->path_and_query);
        CHECK(r->body == plain->body);
        CHECK(r->headers == plain->headers);
    }
    // A poll renders with no other input: its variables are none.
    CHECK_FALSE(ref_fault(poll_in_path(), "job-42").has_value());
}

TEST_CASE("T-JOB render: the reference is checked where it is met, after the auth check",
          "[outbound_render]") {
    const AuthInjection wrong{AuthScheme::None, "X-Key"}; // a scheme that takes no header name
    CHECK(go_ref(poll_in_path(), "a/b", "", wrong).error() == Fault::BadAuthHeader);
    CHECK(go_ref(poll_in_path(), "a/b").error() == Fault::BadServerValue);
    // A path that fails first is the path's fault, not the reference's.
    auto d = poll_in_path();
    d.path_segments.insert(d.path_segments.begin() + 1, Constant{".."});
    CHECK(go_ref(d, "a/b").error() == Fault::Path);
}
