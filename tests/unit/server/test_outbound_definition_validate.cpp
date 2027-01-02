/**
 * test_outbound_definition_validate.cpp -- PR 1.1b (outbound REST engine): the request definition
 * model and its load-time validation (outbound_request_definition.hpp). A definition is pack data;
 * validation is the gate that keeps a bad one out: a wrong method for its effect, a variable that
 * could reach a header name or the body structure, a rule that would read a maybe-effect response
 * as no effect, a wire key in a place no guarantee class carries one. Each refusal below is one
 * way a pack could get a request wrong, and each has a positive twin that must still pass.
 *
 * Pure: no I/O, no network. Fixtures are neutral and hand-written; expected fault codes are
 * written out, never derived from the validator.
 */
#include "outbound_request_definition.hpp"

#include "outbound_header_names.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

using namespace yuzu::server::outbound;
using Code = DefinitionFaultCode;
using nlohmann::json;
using namespace std::string_literals;

namespace {

PackPointer ptr(std::string_view text) {
    auto p = parse_pack_pointer(text);
    REQUIRE(p.has_value());
    return *p;
}

VariableSpec string_var(std::string name, std::size_t max_len = 64) {
    VariableSpec v;
    v.name = std::move(name);
    v.type = VariableType::String;
    v.max_len = max_len;
    return v;
}

/// A valid class D mutation: POST /records/{item}, one header, one body leaf from a variable.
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

/// A valid plain read: GET /records/{item}?mode=strict.
RequestDefinition read_plain() {
    RequestDefinition d = mutation_d();
    d.id = "get_item";
    d.effect = Effect::Read;
    d.method = HttpMethod::Get;
    d.body_template.reset();
    d.guarantee.reset();
    return d;
}

/// A valid class A mutation whose key rides in the body at /ref.
RequestDefinition mutation_a_body() {
    RequestDefinition d = mutation_d();
    d.id = "create_keyed";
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

/// A valid class A mutation whose key rides in a header the renderer adds.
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

ReceiverDedupDecl& decl_of(RequestDefinition& d) {
    return std::get<ReceiverDedupDecl>(*d.guarantee);
}

/// A valid probe read: GET /records?filter=<ref filter>&limit=2, with the answer declared.
RequestDefinition probe_read() {
    RequestDefinition d;
    d.id = "find_record";
    d.effect = Effect::Read;
    d.method = HttpMethod::Get;
    d.path_segments = {Constant{"records"}};
    d.query = {QueryParam{"filter", KeyFilter{"ref"}}, QueryParam{"limit", Constant{"2"}}};
    d.rules = {OutcomeRule{200, 299, std::nullopt, std::nullopt, RuleOutcome::Delivered}};
    d.matches = ProbeMatch{ptr("/result"), ptr("/ref"), ptr("/id")};
    return d;
}

/// A valid class C mutation: the key rides in the body at /ref, the check is `find_record`.
RequestDefinition mutation_c() {
    RequestDefinition d = mutation_d();
    d.id = "create_probed";
    d.body_template = json::parse(R"({"ref":{"$wire_key":true},"name":{"$var":"item"}})");
    ProbeReconcileDecl c;
    c.body_pointer = ptr("/ref");
    c.probe = "find_record";
    c.settle_delay = std::chrono::seconds{30};
    c.on_absent = OnAbsent::Hold;
    d.guarantee = c;
    return d;
}

ProbeReconcileDecl& probe_decl_of(RequestDefinition& d) {
    return std::get<ProbeReconcileDecl>(*d.guarantee);
}

std::optional<Code> code_of(const RequestDefinition& d) {
    const auto f = validate_definition(d);
    return f ? std::optional<Code>{f->code} : std::nullopt;
}

struct Case {
    const char* label;
    std::function<void(RequestDefinition&)> edit;
    std::optional<Code> expect; ///< nullopt: the edited definition must validate
};

void run(const std::vector<Case>& cases, RequestDefinition (*base)()) {
    for (const auto& c : cases) {
        auto d = base();
        c.edit(d);
        INFO(c.label);
        CHECK(code_of(d) == c.expect);
    }
}

/// The place of the fault, or "" when the definition is valid.
std::string where_of(const RequestDefinition& d) {
    const auto f = validate_definition(d);
    return f ? f->where : std::string{};
}

OutcomeRule rule(std::uint16_t lo, std::uint16_t hi, RuleOutcome o, bool with_pointer = false) {
    OutcomeRule r{lo, hi, std::nullopt, std::nullopt, o};
    if (with_pointer)
        r.pointer = ptr("/status");
    return r;
}

json nested(int depth) {
    json j = 1;
    for (int i = 0; i < depth; ++i)
        j = json::array({j});
    return j;
}

} // namespace

// ---------------------------------------------------------------------------------------------
// Pointers
// ---------------------------------------------------------------------------------------------

TEST_CASE("parse_pack_pointer: well-formed pointers parse, malformed ones are a fault, not a throw",
          "[outbound_definition]") {
    for (const std::string_view ok : {"", "/a", "/a/b", "/a~1b", "/a~0b", "/0/x", "/"}) {
        const auto p = parse_pack_pointer(ok);
        INFO(ok);
        REQUIRE(p.has_value());
        CHECK(p->text == ok);
        CHECK(p->ptr.to_string() == ok);
    }
    for (const std::string_view bad : {"a", "a/b", "/a~", "/a~2", "/~", "x~1"}) {
        INFO(bad);
        const auto p = parse_pack_pointer(bad);
        REQUIRE_FALSE(p.has_value());
        CHECK(p.error() == Code::BadPointer);
    }
    CHECK(parse_pack_pointer("/" + std::string(255, 'a')).has_value());
    const auto too_long = parse_pack_pointer("/" + std::string(256, 'a'));
    REQUIRE_FALSE(too_long.has_value());
    CHECK(too_long.error() == Code::BadPointer);
    const auto with_nul = parse_pack_pointer("/a\0b"s);
    REQUIRE_FALSE(with_nul.has_value());
    CHECK(with_nul.error() == Code::BadPointer);
}

// ---------------------------------------------------------------------------------------------
// Shape: method, body, class, repeat_safe, id
// ---------------------------------------------------------------------------------------------

TEST_CASE("validate_definition: the fixtures are valid", "[outbound_definition]") {
    CHECK_FALSE(validate_definition(mutation_d()).has_value());
    CHECK_FALSE(validate_definition(read_plain()).has_value());
    CHECK_FALSE(validate_definition(mutation_a_body()).has_value());
    CHECK_FALSE(validate_definition(mutation_a_header()).has_value());
    CHECK_FALSE(validate_definition(mutation_c()).has_value());
    CHECK_FALSE(validate_definition(probe_read()).has_value());
}

TEST_CASE("T-SHP definition shape: method, body, class and repeat_safe follow the effect",
          "[outbound_definition]") {
    run(
        {
            {"read GET", [](auto&) {}, std::nullopt},
            {"read HEAD", [](auto& d) { d.method = HttpMethod::Head; }, std::nullopt},
            {"read POST", [](auto& d) { d.method = HttpMethod::Post; }, Code::BadMethodForEffect},
            {"read DELETE", [](auto& d) { d.method = HttpMethod::Delete; },
             Code::BadMethodForEffect},
            {"read with a body", [](auto& d) { d.body_template = json::object(); },
             Code::BodyNotAllowed},
            {"read with a class", [](auto& d) { d.guarantee = NoGuaranteeDecl{}; },
             Code::ReadWithClass},
            {"read repeat_safe", [](auto& d) { d.repeat_safe = true; }, Code::RepeatSafeOnRead},
            {"effect out of range", [](auto& d) { d.effect = Effect::kCount; },
             Code::BadMethodForEffect},
            {"method out of range", [](auto& d) { d.method = HttpMethod::kCount; },
             Code::BadMethodForEffect},
        },
        read_plain);
    run(
        {
            {"mutation POST", [](auto&) {}, std::nullopt},
            {"mutation PUT", [](auto& d) { d.method = HttpMethod::Put; }, std::nullopt},
            {"mutation PATCH", [](auto& d) { d.method = HttpMethod::Patch; }, std::nullopt},
            {"mutation DELETE, no body",
             [](auto& d) {
                 d.method = HttpMethod::Delete;
                 d.body_template.reset();
             },
             std::nullopt},
            {"mutation DELETE with a body", [](auto& d) { d.method = HttpMethod::Delete; },
             Code::BodyNotAllowed},
            {"mutation GET", [](auto& d) { d.method = HttpMethod::Get; }, Code::BadMethodForEffect},
            {"mutation HEAD", [](auto& d) { d.method = HttpMethod::Head; },
             Code::BadMethodForEffect},
            {"mutation without a body", [](auto& d) { d.body_template.reset(); }, std::nullopt},
        },
        mutation_d);
}

TEST_CASE(
    "T3 definition class: a mutation names a class or is repeat_safe, never both, never neither",
    "[outbound_definition]") {
    run(
        {
            {"class D only", [](auto&) {}, std::nullopt},
            {"repeat_safe only",
             [](auto& d) {
                 d.guarantee.reset();
                 d.repeat_safe = true;
             },
             std::nullopt},
            {"neither", [](auto& d) { d.guarantee.reset(); }, Code::MutationWithoutClass},
            {"both", [](auto& d) { d.repeat_safe = true; }, Code::ClassAndRepeatSafe},
        },
        mutation_d);
}

TEST_CASE("definition id: lower-case identifier of 1 to 64 bytes", "[outbound_definition]") {
    run(
        {
            {"one letter", [](auto& d) { d.id = "a"; }, std::nullopt},
            {"64 bytes", [](auto& d) { d.id = "a" + std::string(63, '_'); }, std::nullopt},
            {"65 bytes", [](auto& d) { d.id = "a" + std::string(64, '_'); }, Code::BadId},
            {"empty", [](auto& d) { d.id.clear(); }, Code::BadId},
            {"upper case", [](auto& d) { d.id = "Create"; }, Code::BadId},
            {"leading digit", [](auto& d) { d.id = "1a"; }, Code::BadId},
            {"hyphen", [](auto& d) { d.id = "a-b"; }, Code::BadId},
            {"embedded NUL", [](auto& d) { d.id = "a\0b"s; }, Code::BadId},
        },
        mutation_d);
}

// ---------------------------------------------------------------------------------------------
// Variables
// ---------------------------------------------------------------------------------------------

TEST_CASE("T-SHP variables: names, count, type bounds and use", "[outbound_definition]") {
    run(
        {
            {"max_len 1", [](auto& d) { d.variables[0].max_len = 1; }, std::nullopt},
            {"max_len 4096",
             [](auto& d) {
                 d.variables[0].max_len = 4096;
                 d.headers[0].value = {Constant{"req"}}; // the header would be over its own bound
             },
             std::nullopt},
            {"max_len 0", [](auto& d) { d.variables[0].max_len = 0; }, Code::BoundOutOfRange},
            {"max_len 4097", [](auto& d) { d.variables[0].max_len = 4097; }, Code::BoundOutOfRange},
            {"bad name: upper", [](auto& d) { d.variables[0].name = "Item"; }, Code::BadVariable},
            {"bad name: empty", [](auto& d) { d.variables[0].name.clear(); }, Code::BadVariable},
            {"duplicate", [](auto& d) { d.variables.push_back(string_var("item")); },
             Code::DuplicateVariable},
            {"32 variables",
             [](auto& d) {
                 nlohmann::json body = nlohmann::json::array();
                 for (int i = 1; i < 32; ++i) {
                     d.variables.push_back(string_var("v" + std::to_string(i)));
                     body.push_back({{"$var", "v" + std::to_string(i)}});
                 }
                 d.body_template = body;
             },
             std::nullopt},
            {"33 variables",
             [](auto& d) {
                 for (int i = 1; i < 33; ++i)
                     d.variables.push_back(string_var("v" + std::to_string(i)));
             },
             Code::TooManyVariables},
            {"type out of range", [](auto& d) { d.variables[0].type = VariableType::kCount; },
             Code::BadVariable},
            {"data class out of range",
             [](auto& d) { d.variables[0].data_class = DataClass::kCount; }, Code::BadVariable},
            {"personal in a header value and the body only",
             [](auto& d) {
                 d.variables[0].data_class = DataClass::Personal;
                 d.path_segments = {Constant{"records"}};
             },
             std::nullopt},
            {"personal in a path segment",
             [](auto& d) { d.variables[0].data_class = DataClass::Personal; }, Code::BadVariable},
            {"personal in a query value",
             [](auto& d) {
                 d.variables[0].data_class = DataClass::Personal;
                 d.path_segments = {Constant{"records"}};
                 d.query.push_back(QueryParam{"who", VariableRef{"item"}});
             },
             Code::BadVariable},
            {"operational in a path segment and a query value",
             [](auto& d) {
                 d.query.push_back(QueryParam{"who", VariableRef{"item"}});
             },
             std::nullopt},
            {"a personal variable declared but unused in path or query",
             [](auto& d) {
                 d.variables.push_back(string_var("who"));
                 d.variables.back().data_class = DataClass::Personal;
                 d.body_template = json::parse(R"({"name":{"$var":"who"}})");
             },
             std::nullopt},
            {"integer with min <= max",
             [](auto& d) {
                 d.variables[0].type = VariableType::Integer;
                 d.variables[0].min = -5;
                 d.variables[0].max = 5;
             },
             std::nullopt},
            {"integer with min == max",
             [](auto& d) {
                 d.variables[0].type = VariableType::Integer;
                 d.variables[0].min = 7;
                 d.variables[0].max = 7;
             },
             std::nullopt},
            {"integer with min > max",
             [](auto& d) {
                 d.variables[0].type = VariableType::Integer;
                 d.variables[0].min = 6;
                 d.variables[0].max = 5;
             },
             Code::BoundOutOfRange},
            {"boolean", [](auto& d) { d.variables[0].type = VariableType::Boolean; }, std::nullopt},
            {"undeclared in the path",
             [](auto& d) { d.path_segments.push_back(VariableRef{"nope"}); }, Code::BadPlaceholder},
            {"undeclared in a query value",
             [](auto& d) {
                 d.query.push_back(QueryParam{"q", VariableRef{"nope"}});
             },
             Code::BadPlaceholder},
            {"undeclared in a header value",
             [](auto& d) { d.headers[0].value.push_back(VariableRef{"nope"}); },
             Code::BadPlaceholder},
            {"undeclared in the body",
             [](auto& d) { d.body_template = json::parse(R"({"a":{"$var":"nope"}})"); },
             Code::BadPlaceholder},
        },
        mutation_d);
}

// ---------------------------------------------------------------------------------------------
// Path, query and header positions
// ---------------------------------------------------------------------------------------------

TEST_CASE("T6d path constants: unreserved bytes only, never a dot segment",
          "[outbound_definition]") {
    const auto with_const = [](std::string text) {
        return [text = std::move(text)](RequestDefinition& d) {
            d.path_segments = {Constant{text}};
        };
    };
    run(
        {
            {"plain", with_const("records"), std::nullopt},
            {"dotted version", with_const("v68.0"), std::nullopt},
            {"tilde and underscore", with_const("a~b_c-d"), std::nullopt},
            {"colon", with_const("x:y"), Code::BadPathConstant},
            {"two dots inside", with_const("a..b"), Code::BadPathConstant},
            {"three dots", with_const("..."), Code::BadPathConstant},
            {"two dots at the end", with_const("x.."), Code::BadPathConstant},
            {"two dots at the start", with_const("..x"), Code::BadPathConstant},
            {"one dot inside", with_const("a.b"), std::nullopt},
            {"percent", with_const("a%20"), Code::BadPathConstant},
            {"single dot", with_const("."), Code::BadPathConstant},
            {"double dot", with_const(".."), Code::BadPathConstant},
            {"empty", with_const(""), Code::BadPathConstant},
            {"slash", with_const("a/b"), Code::BadPathConstant},
            {"space", with_const("a b"), Code::BadPathConstant},
            {"non-ASCII", with_const("caf\xC3\xA9"), Code::BadPathConstant},
            {"256 bytes", with_const(std::string(256, 'a')), std::nullopt},
            {"257 bytes", with_const(std::string(257, 'a')), Code::BadConstant},
            {"32 segments", [](auto& d) { d.path_segments.assign(32, Constant{"a"}); },
             std::nullopt},
            {"33 segments", [](auto& d) { d.path_segments.assign(33, Constant{"a"}); },
             Code::TooManyEntries},
            {"no segments", [](auto& d) { d.path_segments.clear(); }, std::nullopt},
        },
        mutation_d);
}

TEST_CASE("T7d query: a constant name, a clean value, no repeats", "[outbound_definition]") {
    run(
        {
            {"two params",
             [](auto& d) {
                 d.query.push_back(QueryParam{"limit", VariableRef{"item"}});
             },
             std::nullopt},
            {"name with tilde", [](auto& d) { d.query[0].name = "a.b~c_d-e"; }, std::nullopt},
            {"empty name", [](auto& d) { d.query[0].name.clear(); }, Code::BadQueryName},
            {"name with a space", [](auto& d) { d.query[0].name = "a b"; }, Code::BadQueryName},
            {"name with =", [](auto& d) { d.query[0].name = "a=b"; }, Code::BadQueryName},
            {"name with &", [](auto& d) { d.query[0].name = "a&b"; }, Code::BadQueryName},
            {"256-byte name", [](auto& d) { d.query[0].name = std::string(256, 'a'); },
             std::nullopt},
            {"257-byte name", [](auto& d) { d.query[0].name = std::string(257, 'a'); },
             Code::BadQueryName},
            {"duplicate name",
             [](auto& d) {
                 d.query.push_back(QueryParam{"mode", Constant{"x"}});
             },
             Code::DuplicateQueryName},
            {"names differ by case",
             [](auto& d) {
                 d.query.push_back(QueryParam{"Mode", Constant{"x"}});
             },
             Code::DuplicateQueryName},
            {"names differ by case, all upper",
             [](auto& d) {
                 d.query.push_back(QueryParam{"MODE", Constant{"x"}});
             },
             Code::DuplicateQueryName},
            {"names differ by case, not adjacent",
             [](auto& d) {
                 d.query.push_back(QueryParam{"other", Constant{"x"}});
                 d.query.push_back(QueryParam{"mOdE", Constant{"x"}});
             },
             Code::DuplicateQueryName},
            {"names a.b and a_b are a repeat",
             [](auto& d) {
                 d.query = {QueryParam{"a.b", Constant{"x"}}, QueryParam{"a_b", Constant{"y"}}};
             },
             Code::DuplicateQueryName},
            {"names a_b and a.b are a repeat",
             [](auto& d) {
                 d.query = {QueryParam{"a_b", Constant{"x"}}, QueryParam{"a.b", Constant{"y"}}};
             },
             Code::DuplicateQueryName},
            {"names A.b and a_B are a repeat",
             [](auto& d) {
                 d.query = {QueryParam{"A.b", Constant{"x"}}, QueryParam{"a_B", Constant{"y"}}};
             },
             Code::DuplicateQueryName},
            {"names a.b and A_B are a repeat, not adjacent",
             [](auto& d) {
                 d.query.push_back(QueryParam{"a.b", Constant{"x"}});
                 d.query.push_back(QueryParam{"other", Constant{"x"}});
                 d.query.push_back(QueryParam{"A_B", Constant{"y"}});
             },
             Code::DuplicateQueryName},
            // A space in a name is refused as a bad name before the repeat check is reached.
            {"names a_b and 'a b' are refused",
             [](auto& d) {
                 d.query = {QueryParam{"a_b", Constant{"x"}}, QueryParam{"a b", Constant{"y"}}};
             },
             Code::BadQueryName},
            {"names ab and a_b are not a repeat",
             [](auto& d) {
                 d.query = {QueryParam{"ab", Constant{"x"}}, QueryParam{"a_b", Constant{"y"}}};
             },
             std::nullopt},
            {"names a-b and a_b are a repeat",
             [](auto& d) {
                 d.query = {QueryParam{"a-b", Constant{"x"}}, QueryParam{"a_b", Constant{"y"}}};
             },
             Code::DuplicateQueryName},
            {"names a_b and a-b are a repeat",
             [](auto& d) {
                 d.query = {QueryParam{"a_b", Constant{"x"}}, QueryParam{"a-b", Constant{"y"}}};
             },
             Code::DuplicateQueryName},
            {"names a-b and A.B are a repeat",
             [](auto& d) {
                 d.query = {QueryParam{"a-b", Constant{"x"}}, QueryParam{"A.B", Constant{"y"}}};
             },
             Code::DuplicateQueryName},
            {"names a-b and ab are not a repeat",
             [](auto& d) {
                 d.query = {QueryParam{"a-b", Constant{"x"}}, QueryParam{"ab", Constant{"y"}}};
             },
             std::nullopt},
            {"names that only share a prefix",
             [](auto& d) {
                 d.query.push_back(QueryParam{"model", Constant{"x"}});
             },
             std::nullopt},
            {"constant with a control byte", [](auto& d) { d.query[0].value = Constant{"a\nb"}; },
             Code::BadConstant},
            {"constant with bad UTF-8", [](auto& d) { d.query[0].value = Constant{"\xC0\xAF"}; },
             Code::BadConstant},
            {"constant with '&' (encoded at render)",
             [](auto& d) { d.query[0].value = Constant{"a&b"}; }, std::nullopt},
            {"257-byte constant",
             [](auto& d) { d.query[0].value = Constant{std::string(257, 'a')}; },
             Code::BadConstant},
            {"33 params",
             [](auto& d) {
                 for (int i = 0; i < 32; ++i)
                     d.query.push_back(QueryParam{"p" + std::to_string(i), Constant{"x"}});
             },
             Code::TooManyEntries},
            {"wire key in a query value", [](auto& d) { d.query[0].value = WireKeyRef{}; },
             Code::WireKeyWithoutClass},
        },
        mutation_d);
}

TEST_CASE("T8d headers: a token name that is not reserved, a clean value, no repeats",
          "[outbound_definition]") {
    run(
        {
            {"valid", [](auto&) {}, std::nullopt},
            {"empty name", [](auto& d) { d.headers[0].name.clear(); }, Code::BadHeaderName},
            {"name with a space", [](auto& d) { d.headers[0].name = "Bad Name"; },
             Code::BadHeaderName},
            {"name with a colon", [](auto& d) { d.headers[0].name = "X:Y"; }, Code::BadHeaderName},
            {"name with CRLF", [](auto& d) { d.headers[0].name = "X\r\nY"; }, Code::BadHeaderName},
            {"256-byte name", [](auto& d) { d.headers[0].name = std::string(256, 'a'); },
             std::nullopt},
            {"257-byte name", [](auto& d) { d.headers[0].name = std::string(257, 'a'); },
             Code::BadHeaderName},
            {"name with an underscore X_Api_Key", [](auto& d) { d.headers[0].name = "X_Api_Key"; },
             Code::BadHeaderName},
            {"name with underscores X_HTTP_Method_Override",
             [](auto& d) { d.headers[0].name = "X_HTTP_Method_Override"; }, Code::BadHeaderName},
            {"name with a leading underscore", [](auto& d) { d.headers[0].name = "_X"; },
             Code::BadHeaderName},
            {"name with a hyphen X-Custom", [](auto& d) { d.headers[0].name = "X-Custom"; },
             std::nullopt},
            {"reserved Host", [](auto& d) { d.headers[0].name = "Host"; }, Code::ReservedHeader},
            {"reserved authorization", [](auto& d) { d.headers[0].name = "authorization"; },
             Code::ReservedHeader},
            {"reserved Content-Type", [](auto& d) { d.headers[0].name = "CONTENT-TYPE"; },
             Code::ReservedHeader},
            {"reserved Proxy-Foo", [](auto& d) { d.headers[0].name = "Proxy-Foo"; },
             Code::ReservedHeader},
            {"reserved X-HTTP-Method-Override",
             [](auto& d) { d.headers[0].name = "X-HTTP-Method-Override"; }, Code::ReservedHeader},
            {"reserved x-http-method-override (lower)",
             [](auto& d) { d.headers[0].name = "x-http-method-override"; }, Code::ReservedHeader},
            {"reserved Content-Encoding", [](auto& d) { d.headers[0].name = "Content-Encoding"; },
             Code::ReservedHeader},
            {"reserved CONTENT-ENCODING", [](auto& d) { d.headers[0].name = "CONTENT-ENCODING"; },
             Code::ReservedHeader},
            {"reserved Via", [](auto& d) { d.headers[0].name = "Via"; }, Code::ReservedHeader},
            {"reserved vIa", [](auto& d) { d.headers[0].name = "vIa"; }, Code::ReservedHeader},
            {"reserved Forwarded", [](auto& d) { d.headers[0].name = "Forwarded"; },
             Code::ReservedHeader},
            {"reserved FORWARDED", [](auto& d) { d.headers[0].name = "FORWARDED"; },
             Code::ReservedHeader},
            {"reserved X-Api-Key", [](auto& d) { d.headers[0].name = "X-Api-Key"; },
             Code::ReservedHeader},
            {"reserved x-API-key", [](auto& d) { d.headers[0].name = "x-API-key"; },
             Code::ReservedHeader},
            {"duplicate, other case",
             [](auto& d) {
                 d.headers.push_back(HeaderTemplate{"x-request-id", {Constant{"a"}}});
             },
             Code::DuplicateHeader},
            {"constant with LF", [](auto& d) { d.headers[0].value = {Constant{"a\nb"}}; },
             Code::BadConstant},
            {"constant with NUL", [](auto& d) { d.headers[0].value = {Constant{"a\0b"s}}; },
             Code::BadConstant},
            {"constant with a high byte",
             [](auto& d) { d.headers[0].value = {Constant{"caf\xC3\xA9"}}; }, Code::BadConstant},
            {"leading space on the whole value",
             [](auto& d) {
                 d.headers[0].value = {Constant{" a"}, VariableRef{"item"}};
             },
             Code::BadConstant},
            {"trailing space on the whole value",
             [](auto& d) {
                 d.headers[0].value = {VariableRef{"item"}, Constant{"a "}};
             },
             Code::BadConstant},
            {"leading space behind an empty first constant",
             [](auto& d) {
                 d.headers[0].value = {Constant{""}, Constant{" a"}};
             },
             Code::BadConstant},
            {"trailing space before an empty last constant",
             [](auto& d) {
                 d.headers[0].value = {Constant{"a "}, Constant{""}};
             },
             Code::BadConstant},
            {"leading space behind an empty constant, then a variable",
             [](auto& d) {
                 d.headers[0].value = {Constant{""}, Constant{" a"}, VariableRef{"item"}};
             },
             Code::BadConstant},
            {"trailing space before an empty constant, after a variable",
             [](auto& d) {
                 d.headers[0].value = {VariableRef{"item"}, Constant{"a "}, Constant{""}};
             },
             Code::BadConstant},
            {"a space behind an empty first constant is fine inside the value",
             [](auto& d) {
                 d.headers[0].value = {Constant{""}, Constant{"a b"}};
             },
             std::nullopt},
            {"space between a constant and a variable",
             [](auto& d) {
                 d.headers[0].value = {Constant{"Token "}, VariableRef{"item"}};
             },
             std::nullopt},
            {"empty value", [](auto& d) { d.headers[0].value.clear(); }, std::nullopt},
            {"worst case 4096 bytes",
             [](auto& d) {
                 d.variables[0].max_len = 4096 - 4; // plus the 4-byte constant "req-"
             },
             std::nullopt},
            {"worst case 4097 bytes", [](auto& d) { d.variables[0].max_len = 4096 - 3; },
             Code::BoundOutOfRange},
            {"33 headers",
             [](auto& d) {
                 for (int i = 0; i < 32; ++i)
                     d.headers.push_back(
                         HeaderTemplate{"X-H" + std::to_string(i), {Constant{"a"}}});
             },
             Code::TooManyEntries},
            {"wire key in a header value", [](auto& d) { d.headers[0].value = {WireKeyRef{}}; },
             Code::WireKeyWithoutClass},
        },
        mutation_d);
}

TEST_CASE("T-SHP worst-case header length counts an integer as 20 bytes and a boolean as 5",
          "[outbound_definition]") {
    // A second String variable fills the other `filler_bytes` of the value: a value has at most
    // 16 parts, so constants of 256 bytes cannot reach the bound.
    const auto header_with = [&](VariableType type, std::size_t filler_bytes) {
        auto d = mutation_d();
        d.variables[0].type = type;
        d.variables.push_back(string_var("fill", filler_bytes));
        d.headers[0].value = {VariableRef{"fill"}, VariableRef{"item"}};
        return code_of(d);
    };
    CHECK(header_with(VariableType::Integer, 4076) == std::nullopt); // 4076 + 20 == 4096
    CHECK(header_with(VariableType::Integer, 4077) == Code::BoundOutOfRange);
    CHECK(header_with(VariableType::Boolean, 4091) == std::nullopt); // 4091 + 5 == 4096
    CHECK(header_with(VariableType::Boolean, 4092) == Code::BoundOutOfRange);
}

// ---------------------------------------------------------------------------------------------
// Body template
// ---------------------------------------------------------------------------------------------

TEST_CASE("T9d body template: whole-leaf placeholders only, constant keys, bounded",
          "[outbound_definition]") {
    const auto body = [](json j) {
        return [j = std::move(j)](RequestDefinition& d) {
            d.body_template = j;
        };
    };
    run(
        {
            {"a variable leaf", body(json::parse(R"({"a":{"$var":"item"}})")), std::nullopt},
            {"a variable at the top", body(json::parse(R"({"$var":"item"})")), std::nullopt},
            {"nested array and object",
             body(json::parse(R"({"a":[{"b":{"$var":"item"}},null,true,1,"s"]})")), std::nullopt},
            {"empty object", body(json::object()), std::nullopt},
            {"finite float", body(json::parse(R"({"a":1.5})")), std::nullopt},
            {"placeholder with another key", body(json::parse(R"({"$var":"item","b":1})")),
             Code::BadPlaceholder},
            {"unknown dollar key", body(json::parse(R"({"$other":"item"})")), Code::BadPlaceholder},
            {"dollar key among others", body(json::parse(R"({"a":1,"$x":2})")),
             Code::BadPlaceholder},
            {"variable name not a string", body(json::parse(R"({"$var":5})")),
             Code::BadPlaceholder},
            {"wire key false", body(json::parse(R"({"$wire_key":false})")), Code::BadPlaceholder},
            {"wire key a string", body(json::parse(R"({"$wire_key":"true"})")),
             Code::BadPlaceholder},
            {"request id false", body(json::parse(R"({"$request_id":false})")),
             Code::BadPlaceholder},
            {"request id a string", body(json::parse(R"({"$request_id":"true"})")),
             Code::BadPlaceholder},
            {"request id with another key", body(json::parse(R"({"$request_id":true,"b":1})")),
             Code::BadPlaceholder},
            {"a variable inside a string is data, not a placeholder",
             body(json::parse(R"({"a":"{{item}}","b":"$var"})")), std::nullopt},
            {"depth 32", body(nested(32)), std::nullopt},
            {"depth 33", body(nested(33)), Code::BodyTemplateFault},
            {"key with a control byte", body(json{{"a\nb", 1}}), Code::BodyTemplateFault},
            {"key with bad UTF-8", body(json{{"\xC0\xAF", 1}}), Code::BodyTemplateFault},
            {"256-byte string", body(json{{"a", std::string(256, 'x')}}), std::nullopt},
            {"257-byte string", body(json{{"a", std::string(257, 'x')}}), Code::BodyTemplateFault},
            {"257-byte key", body(json{{std::string(257, 'k'), 1}}), Code::BodyTemplateFault},
            {"string with bad UTF-8", body(json{{"a", "\xE2\x82"}}), Code::BodyTemplateFault},
            {"NaN", body(json{{"a", std::numeric_limits<double>::quiet_NaN()}}),
             Code::BodyTemplateFault},
            {"infinity", body(json{{"a", std::numeric_limits<double>::infinity()}}),
             Code::BodyTemplateFault},
            {"binary", body(json{{"a", json::binary({1, 2, 3})}}), Code::BodyTemplateFault},
            {"over the request body cap",
             [](RequestDefinition& d) {
                 json arr = json::array();
                 for (int i = 0; i < 1100; ++i)
                     arr.push_back(std::string(256, 'x'));
                 d.body_template = json{{"a", arr}};
             },
             Code::BodyTemplateFault},
            {"too many values",
             [](RequestDefinition& d) {
                 d.body_template = json::array();
                 for (std::size_t i = 0; i <= kMaxJsonValues; ++i)
                     d.body_template->push_back(1);
             },
             Code::BodyTemplateFault},
        },
        mutation_d);
}

TEST_CASE("T9d request id placeholder: a whole body leaf, any class, never a variable",
          "[outbound_definition]") {
    const auto body = [](json j) {
        return [j = std::move(j)](RequestDefinition& d) {
            d.body_template = j;
        };
    };
    // A mutation with no guarantee.
    run(
        {
            {"a leaf of the body", body(json::parse(R"({"trace":{"$request_id":true}})")),
             std::nullopt},
            {"alongside a variable leaf",
             body(json::parse(R"({"a":{"$var":"item"},"trace":{"$request_id":true}})")),
             std::nullopt},
            {"twice, in two leaves",
             body(json::parse(R"({"a":{"$request_id":true},"b":{"$request_id":true}})")),
             std::nullopt},
            {"at the top of the body", body(json::parse(R"({"$request_id":true})")), std::nullopt},
            {"inside an array and an object",
             body(json::parse(R"({"a":[{"b":{"$request_id":true}}]})")), std::nullopt},
            {"false", body(json::parse(R"({"trace":{"$request_id":false}})")),
             Code::BadPlaceholder},
            {"a string", body(json::parse(R"({"trace":{"$request_id":"abc"}})")),
             Code::BadPlaceholder},
            {"null", body(json::parse(R"({"trace":{"$request_id":null}})")), Code::BadPlaceholder},
            {"a number", body(json::parse(R"({"trace":{"$request_id":1}})")), Code::BadPlaceholder},
            {"with another key", body(json::parse(R"({"trace":{"$request_id":true,"b":1}})")),
             Code::BadPlaceholder},
            {"next to a variable placeholder key",
             body(json::parse(R"({"trace":{"$request_id":true,"$var":"item"}})")),
             Code::BadPlaceholder},
            {"the unused variable is still reported",
             [](RequestDefinition& d) {
                 d.body_template = json::parse(R"({"trace":{"$request_id":true}})");
                 d.path_segments = {Constant{"records"}};
                 d.headers.clear();
                 d.query.clear();
             },
             Code::UnusedVariable},
        },
        mutation_d);
    // A class A mutation, key in the body: the request id leaf sits beside the wire key leaf and
    // is not a second wire key.
    run(
        {
            {"beside the wire key",
             body(json::parse(
                 R"({"ref":{"$wire_key":true},"name":{"$var":"item"},"trace":{"$request_id":true}})")),
             std::nullopt},
            {"the wire key twice is still refused",
             body(json::parse(R"({"ref":{"$wire_key":true},"name":{"$var":"item"},)"
                              R"("trace":{"$wire_key":true},"t2":{"$request_id":true}})")),
             Code::KeyPointerFault},
            {"in place of the wire key leaf",
             body(json::parse(R"({"ref":{"$request_id":true},"name":{"$var":"item"}})")),
             Code::KeyPointerFault},
        },
        mutation_a_body);
    // A class A mutation, key in a header.
    run(
        {
            {"in a body with no wire key",
             body(json::parse(R"({"trace":{"$request_id":true},"name":{"$var":"item"}})")),
             std::nullopt},
        },
        mutation_a_header);
}

// ---------------------------------------------------------------------------------------------
// Wire key placement and class A
// ---------------------------------------------------------------------------------------------

TEST_CASE("T33d wire key: only where a class A mutation carries it", "[outbound_definition]") {
    run(
        {
            {"body carrier, key at the declared pointer", [](auto&) {}, std::nullopt},
            {"plus a path segment", [](auto& d) { d.path_segments.push_back(WireKeyRef{}); },
             std::nullopt},
            {"key at another pointer",
             [](auto& d) {
                 d.body_template = json::parse(R"({"other":{"$wire_key":true},"ref":1})");
             },
             Code::KeyPointerFault},
            {"key twice",
             [](auto& d) {
                 d.body_template =
                     json::parse(R"({"ref":{"$wire_key":true},"b":{"$wire_key":true}})");
             },
             Code::KeyPointerFault},
            {"no key in the body", [](auto& d) { d.body_template = json::parse(R"({"ref":"x"})"); },
             Code::KeyPointerFault},
            {"no body at all", [](auto& d) { d.body_template.reset(); }, Code::KeyPointerFault},
            {"pointer missing", [](auto& d) { decl_of(d).body_pointer.reset(); },
             Code::CarrierFault},
            {"header set on a body carrier", [](auto& d) { decl_of(d).header = "X-Key"; },
             Code::CarrierFault},
            {"pointer at the placeholder's parent",
             [](auto& d) { decl_of(d).body_pointer = ptr(""); }, Code::KeyPointerFault},
        },
        mutation_a_body);
    run(
        {
            {"header carrier", [](auto&) {}, std::nullopt},
            {"wire key as a path segment of a header carrier",
             [](auto& d) { d.path_segments.push_back(WireKeyRef{}); }, Code::WireKeyWithoutClass},
            {"wire key between two path segments of a header carrier",
             [](auto& d) { d.path_segments.insert(d.path_segments.begin() + 1, WireKeyRef{}); },
             Code::WireKeyWithoutClass},
            {"reserved carrier header", [](auto& d) { decl_of(d).header = "Content-Length"; },
             Code::ReservedHeader},
            {"reserved carrier header X-HTTP-Method-Override",
             [](auto& d) { decl_of(d).header = "X-HTTP-Method-Override"; }, Code::ReservedHeader},
            {"reserved carrier header content-encoding",
             [](auto& d) { decl_of(d).header = "content-encoding"; }, Code::ReservedHeader},
            {"reserved carrier header Via", [](auto& d) { decl_of(d).header = "Via"; },
             Code::ReservedHeader},
            {"reserved carrier header FORWARDED", [](auto& d) { decl_of(d).header = "FORWARDED"; },
             Code::ReservedHeader},
            {"reserved carrier header x-Api-Key", [](auto& d) { decl_of(d).header = "x-Api-Key"; },
             Code::ReservedHeader},
            {"carrier header among the definition headers",
             [](auto& d) { decl_of(d).header = "x-request-id"; }, Code::DuplicateHeader},
            {"carrier header with an underscore X_Api_Key",
             [](auto& d) { decl_of(d).header = "X_Api_Key"; }, Code::BadHeaderName},
            {"carrier header with underscores X_HTTP_Method_Override",
             [](auto& d) { decl_of(d).header = "X_HTTP_Method_Override"; }, Code::BadHeaderName},
            {"carrier header with a hyphen X-Custom",
             [](auto& d) { decl_of(d).header = "X-Custom"; }, std::nullopt},
            {"carrier header not a token", [](auto& d) { decl_of(d).header = "a b"; },
             Code::CarrierFault},
            {"carrier header empty", [](auto& d) { decl_of(d).header.clear(); },
             Code::CarrierFault},
            {"pointer set on a header carrier",
             [](auto& d) { decl_of(d).body_pointer = ptr("/ref"); }, Code::CarrierFault},
            {"wire key in the body of a header carrier",
             [](auto& d) { d.body_template = json::parse(R"({"ref":{"$wire_key":true}})"); },
             Code::WireKeyWithoutClass},
            {"carrier out of range", [](auto& d) { decl_of(d).carrier = KeyCarrier::kCount; },
             Code::CarrierFault},
            {"scope out of range", [](auto& d) { decl_of(d).scope = DedupScope::kCount; },
             Code::CarrierFault},
            {"same-key policy out of range",
             [](auto& d) { decl_of(d).same_key_diff = SameKeyDifferentPayload::kCount; },
             Code::CarrierFault},
            {"window 1 s", [](auto& d) { decl_of(d).window = std::chrono::seconds{1}; },
             std::nullopt},
            {"window 0 s", [](auto& d) { decl_of(d).window = std::chrono::seconds{0}; },
             Code::BoundOutOfRange},
            {"window 30 days",
             [](auto& d) { decl_of(d).window = std::chrono::seconds{30 * 24 * 3600}; },
             std::nullopt},
            {"window 30 days and 1 s",
             [](auto& d) { decl_of(d).window = std::chrono::seconds{30 * 24 * 3600 + 1}; },
             Code::BoundOutOfRange},
        },
        mutation_a_header);
    run(
        {
            {"class D with a wire key in the body",
             [](auto& d) { d.body_template = json::parse(R"({"a":{"$wire_key":true}})"); },
             Code::WireKeyWithoutClass},
            {"class D with a wire key in the path",
             [](auto& d) { d.path_segments.push_back(WireKeyRef{}); }, Code::WireKeyWithoutClass},
            {"repeat_safe with a wire key in the path",
             [](auto& d) {
                 d.guarantee.reset();
                 d.repeat_safe = true;
                 d.path_segments.push_back(WireKeyRef{});
             },
             Code::WireKeyWithoutClass},
        },
        mutation_d);
    run(
        {
            {"read with a wire key in the path",
             [](auto& d) { d.path_segments.push_back(WireKeyRef{}); }, Code::WireKeyWithoutClass},
        },
        read_plain);
}

// ---------------------------------------------------------------------------------------------
// Outcome rules and not_processed
// ---------------------------------------------------------------------------------------------

TEST_CASE("T-VAL rule table on a mutation", "[outbound_definition]") {
    const auto with_rule = [](OutcomeRule r) {
        return [r = std::move(r)](RequestDefinition& d) {
            d.rules = {r};
        };
    };
    using R = RuleOutcome;
    run(
        {
            {"Delivered 200-299", with_rule(rule(200, 299, R::Delivered)), std::nullopt},
            {"Delivered 201", with_rule(rule(201, 201, R::Delivered)), std::nullopt},
            {"Delivered on 4xx", with_rule(rule(400, 400, R::Delivered)),
             Code::RuleOutcomeNotAllowed},
            {"Delivered 200-399", with_rule(rule(200, 399, R::Delivered)),
             Code::RuleOutcomeNotAllowed},
            {"AuthFailed on 2xx", with_rule(rule(200, 200, R::AuthFailed, true)),
             Code::RuleOutcomeNotAllowed},
            {"Throttled on 2xx", with_rule(rule(200, 299, R::Throttled, true)),
             Code::RuleOutcomeNotAllowed},
            {"Ambiguous on 2xx", with_rule(rule(200, 200, R::Ambiguous, true)),
             Code::RuleOutcomeNotAllowed},
            {"Rejected on 2xx without a pointer", with_rule(rule(200, 299, R::Rejected)),
             Code::RejectedOn2xxNeedsPointer},
            {"Rejected on 2xx with a pointer", with_rule(rule(201, 201, R::Rejected, true)),
             std::nullopt},
            {"Rejected on 2xx with an empty pointer and no literal",
             [](auto& d) {
                 auto r = rule(200, 299, R::Rejected);
                 r.pointer = ptr("");
                 d.rules = {r};
             },
             Code::RejectedOn2xxNeedsPointer},
            {"Rejected on 2xx with an empty pointer and a literal",
             [](auto& d) {
                 auto r = rule(200, 299, R::Rejected);
                 r.pointer = ptr("");
                 r.literal = RuleLiteral{std::string{"failed"}};
                 d.rules = {r};
             },
             std::nullopt},
            {"Rejected on 2xx with an empty pointer and a null literal",
             [](auto& d) {
                 auto r = rule(200, 299, R::Rejected);
                 r.pointer = ptr("");
                 r.literal = RuleLiteral{std::monostate{}};
                 d.rules = {r};
             },
             std::nullopt},
            {"Rejected on 2xx with a non-root pointer and no literal",
             [](auto& d) {
                 auto r = rule(200, 299, R::Rejected);
                 r.pointer = ptr("/error");
                 d.rules = {r};
             },
             std::nullopt},
            {"Rejected 400-499 meets 408", with_rule(rule(400, 499, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 400-407 meets 402 and 407", with_rule(rule(400, 407, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 400-404 meets 402", with_rule(rule(400, 404, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 409-499 meets 425 and 499", with_rule(rule(409, 499, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 409-424 meets 409", with_rule(rule(409, 424, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 426-498 meets 426", with_rule(rule(426, 498, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 409", with_rule(rule(409, 409, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Throttled 409", with_rule(rule(409, 409, R::Throttled)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Ambiguous 409", with_rule(rule(409, 409, R::Ambiguous)), std::nullopt},
            {"Rejected 444", with_rule(rule(444, 444, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 460", with_rule(rule(460, 460, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 494-497", with_rule(rule(494, 497, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 494", with_rule(rule(494, 494, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 497", with_rule(rule(497, 497, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 407", with_rule(rule(407, 407, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 402", with_rule(rule(402, 402, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 400-401", with_rule(rule(400, 401, R::Rejected)), std::nullopt},
            {"Rejected 403-406", with_rule(rule(403, 406, R::Rejected)), std::nullopt},
            {"Rejected 410-415", with_rule(rule(410, 415, R::Rejected)), std::nullopt},
            {"Rejected 431", with_rule(rule(431, 431, R::Rejected)), std::nullopt},
            {"Rejected 431-432 meets 432", with_rule(rule(431, 432, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 425", with_rule(rule(425, 425, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 499", with_rule(rule(499, 499, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 424-426 meets 425", with_rule(rule(424, 426, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 498-499 meets 499", with_rule(rule(498, 499, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Throttled 425", with_rule(rule(425, 425, R::Throttled)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"AuthFailed 499", with_rule(rule(499, 499, R::AuthFailed)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Ambiguous 425", with_rule(rule(425, 425, R::Ambiguous)), std::nullopt},
            {"Ambiguous 499", with_rule(rule(499, 499, R::Ambiguous)), std::nullopt},
            {"Rejected 408", with_rule(rule(408, 408, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Ambiguous 408", with_rule(rule(408, 408, R::Ambiguous)), std::nullopt},
            {"Rejected 500-599", with_rule(rule(500, 599, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 500-501", with_rule(rule(500, 501, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 500", with_rule(rule(500, 500, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 501", with_rule(rule(501, 501, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 505", with_rule(rule(505, 505, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 599", with_rule(rule(599, 599, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Throttled 500", with_rule(rule(500, 500, R::Throttled)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"AuthFailed 550", with_rule(rule(550, 550, R::AuthFailed)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 499-500", with_rule(rule(499, 500, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 100", with_rule(rule(100, 100, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 100-199", with_rule(rule(100, 199, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Rejected 199", with_rule(rule(199, 199, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Ambiguous 500-599", with_rule(rule(500, 599, R::Ambiguous)), std::nullopt},
            {"Ambiguous 100-199", with_rule(rule(100, 199, R::Ambiguous)), std::nullopt},
            {"Rejected 502", with_rule(rule(502, 502, R::Rejected)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Throttled 503", with_rule(rule(503, 503, R::Throttled)),
             Code::RuleOnAmbiguousOnlyStatus},
            {"Ambiguous 502-504", with_rule(rule(502, 504, R::Ambiguous)), std::nullopt},
            {"Throttled 429", with_rule(rule(429, 429, R::Throttled)), std::nullopt},
            {"AuthFailed 401", with_rule(rule(401, 401, R::AuthFailed)), std::nullopt},
            {"302 Rejected", with_rule(rule(302, 302, R::Rejected)), Code::RuleOnRedirect},
            {"302 Ambiguous", with_rule(rule(302, 302, R::Ambiguous)), std::nullopt},
            {"302 EffectAssumed", with_rule(rule(302, 302, R::EffectAssumed)), std::nullopt},
            {"300-399 EffectAssumed", with_rule(rule(300, 399, R::EffectAssumed)), std::nullopt},
            {"300-499 Ambiguous", with_rule(rule(300, 499, R::Ambiguous)), std::nullopt},
            {"300-499 Rejected", with_rule(rule(300, 499, R::Rejected)), Code::RuleOnRedirect},
            {"EffectAssumed on 400", with_rule(rule(400, 400, R::EffectAssumed)),
             Code::EffectAssumedRange},
            {"EffectAssumed 299-300", with_rule(rule(299, 300, R::EffectAssumed)),
             Code::EffectAssumedRange},
            {"EffectAssumed 399-400", with_rule(rule(399, 400, R::EffectAssumed)),
             Code::EffectAssumedRange},
            {"range 99", with_rule(rule(99, 99, R::Rejected)), Code::RuleRange},
            {"range 600", with_rule(rule(600, 600, R::Rejected)), Code::RuleRange},
            {"range 100", with_rule(rule(100, 100, R::Ambiguous)), std::nullopt},
            {"range 599", with_rule(rule(599, 599, R::Ambiguous)), std::nullopt},
            {"lo above hi", with_rule(rule(410, 400, R::Rejected)), Code::RuleRange},
            {"outcome out of range", with_rule(rule(400, 400, R::kCount)),
             Code::RuleOutcomeNotAllowed},
            {"literal without a pointer",
             [](auto& d) {
                 auto r = rule(200, 299, R::Delivered);
                 r.literal = RuleLiteral{std::string{"ok"}};
                 d.rules = {r};
             },
             Code::LiteralWithoutPointer},
            {"literal with a pointer, string",
             [](auto& d) {
                 auto r = rule(200, 299, R::Delivered, true);
                 r.literal = RuleLiteral{std::string{"ok"}};
                 d.rules = {r};
             },
             std::nullopt},
            {"literal null, int and bool",
             [](auto& d) {
                 auto a = rule(200, 200, R::Delivered, true);
                 a.literal = RuleLiteral{std::monostate{}};
                 auto b = rule(201, 201, R::Delivered, true);
                 b.literal = RuleLiteral{std::int64_t{7}};
                 auto c = rule(202, 202, R::Delivered, true);
                 c.literal = RuleLiteral{true};
                 d.rules = {a, b, c};
             },
             std::nullopt},
            {"string literal of 256 bytes",
             [](auto& d) {
                 auto r = rule(200, 299, R::Delivered, true);
                 r.literal = RuleLiteral{std::string(256, 'x')};
                 d.rules = {r};
             },
             std::nullopt},
            {"string literal of 257 bytes",
             [](auto& d) {
                 auto r = rule(200, 299, R::Delivered, true);
                 r.literal = RuleLiteral{std::string(257, 'x')};
                 d.rules = {r};
             },
             Code::BadConstant},
            {"string literal with a control byte",
             [](auto& d) {
                 auto r = rule(200, 299, R::Delivered, true);
                 r.literal = RuleLiteral{std::string{"a\nb"}};
                 d.rules = {r};
             },
             Code::BadConstant},
            {"pointer whose text and parsed form disagree",
             [](auto& d) {
                 auto r = rule(200, 299, R::Delivered, true);
                 r.pointer->text = "/other";
                 d.rules = {r};
             },
             Code::BadPointer},
            {"no rules", [](auto& d) { d.rules.clear(); }, std::nullopt},
            {"32 rules", [](auto& d) { d.rules.assign(32, rule(200, 299, R::Delivered)); },
             std::nullopt},
            {"33 rules", [](auto& d) { d.rules.assign(33, rule(200, 299, R::Delivered)); },
             Code::TooManyRules},
        },
        mutation_d);
}

TEST_CASE("T-VAL rule table on a read", "[outbound_definition]") {
    const auto with_rule = [](OutcomeRule r) {
        return [r = std::move(r)](RequestDefinition& d) {
            d.rules = {r};
        };
    };
    using R = RuleOutcome;
    run(
        {
            {"Delivered 200-299", with_rule(rule(200, 299, R::Delivered)), std::nullopt},
            {"Delivered on 4xx", with_rule(rule(404, 404, R::Delivered)),
             Code::RuleOutcomeNotAllowed},
            {"Rejected 400-499 (a read has no 408 rule)", with_rule(rule(400, 499, R::Rejected)),
             std::nullopt},
            {"Rejected 500-599", with_rule(rule(500, 599, R::Rejected)), std::nullopt},
            {"Throttled 503", with_rule(rule(503, 503, R::Throttled)), std::nullopt},
            {"AuthFailed 401", with_rule(rule(401, 401, R::AuthFailed)), std::nullopt},
            {"Ambiguous", with_rule(rule(500, 500, R::Ambiguous)), Code::RuleOutcomeNotAllowed},
            {"EffectAssumed", with_rule(rule(302, 302, R::EffectAssumed)),
             Code::RuleOutcomeNotAllowed},
            {"Rejected on 2xx without a pointer", with_rule(rule(200, 200, R::Rejected)),
             Code::RejectedOn2xxNeedsPointer},
        },
        read_plain);
}

TEST_CASE("T-VAL not_processed: mutations only, the allow-listed 4xx statuses, at most 16",
          "[outbound_definition]") {
    run(
        {
            {"400, 404, 410, 422, 428, 431",
             [](auto& d) { d.not_processed = {400, 404, 410, 422, 428, 431}; }, std::nullopt},
            {"409", [](auto& d) { d.not_processed = {409}; }, Code::NotProcessedNotAllowed},
            {"402", [](auto& d) { d.not_processed = {402}; }, Code::NotProcessedNotAllowed},
            {"407", [](auto& d) { d.not_processed = {407}; }, Code::NotProcessedNotAllowed},
            {"424", [](auto& d) { d.not_processed = {424}; }, Code::NotProcessedNotAllowed},
            {"426", [](auto& d) { d.not_processed = {426}; }, Code::NotProcessedNotAllowed},
            {"444", [](auto& d) { d.not_processed = {444}; }, Code::NotProcessedNotAllowed},
            {"460", [](auto& d) { d.not_processed = {460}; }, Code::NotProcessedNotAllowed},
            {"494", [](auto& d) { d.not_processed = {494}; }, Code::NotProcessedNotAllowed},
            {"495", [](auto& d) { d.not_processed = {495}; }, Code::NotProcessedNotAllowed},
            {"496", [](auto& d) { d.not_processed = {496}; }, Code::NotProcessedNotAllowed},
            {"497", [](auto& d) { d.not_processed = {497}; }, Code::NotProcessedNotAllowed},
            {"498", [](auto& d) { d.not_processed = {498}; }, Code::NotProcessedNotAllowed},
            {"425", [](auto& d) { d.not_processed = {425}; }, Code::NotProcessedNotAllowed},
            {"499", [](auto& d) { d.not_processed = {499}; }, Code::NotProcessedNotAllowed},
            {"400, 499",
             [](auto& d) {
                 d.not_processed = {400, 499};
             },
             Code::NotProcessedNotAllowed},
            {"500", [](auto& d) { d.not_processed = {500}; }, Code::NotProcessedNotAllowed},
            {"501", [](auto& d) { d.not_processed = {501}; }, Code::NotProcessedNotAllowed},
            {"505", [](auto& d) { d.not_processed = {505}; }, Code::NotProcessedNotAllowed},
            {"599", [](auto& d) { d.not_processed = {599}; }, Code::NotProcessedNotAllowed},
            {"199", [](auto& d) { d.not_processed = {199}; }, Code::NotProcessedNotAllowed},
            {"100", [](auto& d) { d.not_processed = {100}; }, Code::NotProcessedNotAllowed},
            {"399", [](auto& d) { d.not_processed = {399}; }, Code::NotProcessedNotAllowed},
            {"201", [](auto& d) { d.not_processed = {201}; }, Code::NotProcessedNotAllowed},
            {"408", [](auto& d) { d.not_processed = {408}; }, Code::NotProcessedNotAllowed},
            {"502", [](auto& d) { d.not_processed = {502}; }, Code::NotProcessedNotAllowed},
            {"503", [](auto& d) { d.not_processed = {503}; }, Code::NotProcessedNotAllowed},
            {"504", [](auto& d) { d.not_processed = {504}; }, Code::NotProcessedNotAllowed},
            {"600", [](auto& d) { d.not_processed = {600}; }, Code::NotProcessedNotAllowed},
            {"14 entries, every allow-listed status but 401 and 429 once",
             [](auto& d) {
                 d.not_processed = {400, 403, 404, 405, 406, 410, 411,
                                    412, 413, 414, 415, 422, 428, 431};
             },
             std::nullopt},
            {"17 entries", [](auto& d) { d.not_processed.assign(17, 400); },
             Code::TooManyNotProcessed},
        },
        mutation_d);
    run(
        {
            {"on a read", [](auto& d) { d.not_processed = {500}; }, Code::NotProcessedNotAllowed},
        },
        read_plain);
}

TEST_CASE("T-VAL no-effect statuses on a mutation: an allow-list, every other 1xx, 4xx and 5xx "
          "is ambiguous-only",
          "[outbound_definition]") {
    constexpr std::uint16_t kAllowed[] = {400, 401, 403, 404, 405, 406, 410, 411,
                                          412, 413, 414, 415, 422, 428, 429, 431};
    const auto allowed = [&](unsigned s) {
        return std::ranges::find(kAllowed, s) != std::end(kAllowed);
    };
    for (unsigned s = 100; s <= 599; ++s) {
        INFO("status " << s);
        const bool no_effect_ok = allowed(s);
        for (const auto o :
             {RuleOutcome::Rejected, RuleOutcome::AuthFailed, RuleOutcome::Throttled}) {
            auto d = mutation_d();
            d.rules = {rule(static_cast<std::uint16_t>(s), static_cast<std::uint16_t>(s), o)};
            if (s >= 200 && s <= 299) {
                // 2xx keeps its own rules (a pointer for rejected, never auth_failed or throttled).
                continue;
            }
            if (s >= 300 && s <= 399) {
                CHECK(code_of(d) == Code::RuleOnRedirect);
            } else if (no_effect_ok) {
                CHECK(code_of(d) == std::nullopt);
            } else {
                CHECK(code_of(d) == Code::RuleOnAmbiguousOnlyStatus);
            }
        }
        if (s < 200 || s > 399) {
            auto d = mutation_d();
            d.rules = {rule(static_cast<std::uint16_t>(s), static_cast<std::uint16_t>(s),
                            RuleOutcome::Ambiguous)};
            CHECK(code_of(d) == std::nullopt);
        }
        if (s >= 400) {
            auto d = mutation_d();
            d.not_processed = {static_cast<std::uint16_t>(s)};
            // 401 and 429 may be read by a rule but not listed: the status table reads them as
            // auth_failed and throttled.
            const bool listable = no_effect_ok && s != 401 && s != 429;
            CHECK(code_of(d) ==
                  (listable ? std::nullopt : std::optional{Code::NotProcessedNotAllowed}));
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Extraction
// ---------------------------------------------------------------------------------------------

TEST_CASE("T-SHP extraction: a pointer or a header, one reference at most, mutations only",
          "[outbound_definition]") {
    const auto pointer_spec = [](std::string name, bool reference) {
        ExtractionSpec e;
        e.name = std::move(name);
        e.source = ExtractionSource::JsonPointer;
        e.pointer = ptr("/result/id");
        e.is_reference = reference;
        return e;
    };
    const auto header_spec = [](std::string name, std::string header) {
        ExtractionSpec e;
        e.name = std::move(name);
        e.source = ExtractionSource::ResponseHeader;
        e.header = std::move(header);
        return e;
    };
    run(
        {
            {"a pointer reference", [&](auto& d) { d.extraction = {pointer_spec("ref", true)}; },
             std::nullopt},
            {"a header value", [&](auto& d) { d.extraction = {header_spec("loc", "Location")}; },
             std::nullopt},
            {"a pointer and a header",
             [&](auto& d) {
                 d.extraction = {pointer_spec("ref", true), header_spec("loc", "Location")};
             },
             std::nullopt},
            {"two references",
             [&](auto& d) {
                 d.extraction = {pointer_spec("a", true), pointer_spec("b", true)};
             },
             Code::ExtractionFault},
            {"duplicate names",
             [&](auto& d) {
                 d.extraction = {pointer_spec("a", false), pointer_spec("a", false)};
             },
             Code::ExtractionFault},
            {"bad name", [&](auto& d) { d.extraction = {pointer_spec("A-b", false)}; },
             Code::ExtractionFault},
            {"pointer source without a pointer",
             [&](auto& d) {
                 auto e = pointer_spec("a", false);
                 e.pointer.reset();
                 d.extraction = {e};
             },
             Code::ExtractionFault},
            {"pointer source with a header name",
             [&](auto& d) {
                 auto e = pointer_spec("a", false);
                 e.header = "Location";
                 d.extraction = {e};
             },
             Code::ExtractionFault},
            {"header source with a pointer",
             [&](auto& d) {
                 auto e = header_spec("a", "Location");
                 e.pointer = ptr("/x");
                 d.extraction = {e};
             },
             Code::ExtractionFault},
            {"header source with a bad header name",
             [&](auto& d) { d.extraction = {header_spec("a", "a b")}; }, Code::ExtractionFault},
            {"header source with no header name",
             [&](auto& d) { d.extraction = {header_spec("a", "")}; }, Code::ExtractionFault},
            {"source out of range",
             [&](auto& d) {
                 auto e = pointer_spec("a", false);
                 e.source = ExtractionSource::kCount;
                 d.extraction = {e};
             },
             Code::ExtractionFault},
            {"source past kCount",
             [&](auto& d) {
                 auto e = pointer_spec("a", false);
                 e.source = static_cast<ExtractionSource>(
                     static_cast<std::uint8_t>(ExtractionSource::kCount) + 1);
                 d.extraction = {e};
             },
             Code::ExtractionFault},
            {"source at the largest underlying value",
             [&](auto& d) {
                 auto e = pointer_spec("a", false);
                 e.source = static_cast<ExtractionSource>(std::numeric_limits<std::uint8_t>::max());
                 d.extraction = {e};
             },
             Code::ExtractionFault},
            {"16 specs",
             [&](auto& d) {
                 for (int i = 0; i < 16; ++i)
                     d.extraction.push_back(pointer_spec("e" + std::to_string(i), false));
             },
             std::nullopt},
            {"17 specs",
             [&](auto& d) {
                 for (int i = 0; i < 17; ++i)
                     d.extraction.push_back(pointer_spec("e" + std::to_string(i), false));
             },
             Code::ExtractionFault},
        },
        mutation_d);
    run(
        {
            {"extraction on a read", [&](auto& d) { d.extraction = {pointer_spec("a", false)}; },
             Code::ExtractionFault},
        },
        read_plain);
}

TEST_CASE("T-SHP extraction: no credential-bearing response header and no root pointer",
          "[outbound_definition]") {
    const auto header_spec = [](std::string header, bool reference) {
        ExtractionSpec e;
        e.name = "got";
        e.source = ExtractionSource::ResponseHeader;
        e.header = std::move(header);
        e.is_reference = reference;
        return e;
    };
    const auto pointer_spec = [](std::string_view text, bool reference) {
        ExtractionSpec e;
        e.name = "got";
        e.source = ExtractionSource::JsonPointer;
        e.pointer = ptr(text);
        e.is_reference = reference;
        return e;
    };
    const auto code_with = [](ExtractionSpec e) {
        auto d = mutation_d();
        d.extraction = {std::move(e)};
        return code_of(d);
    };
    for (const char* name :
         {"Set-Cookie", "set-cookie", "SET-COOKIE", "Set-Cookie2", "set-cookie2", "Cookie",
          "cOOkie", "Authorization", "AUTHORIZATION", "Proxy-Authorization", "proxy-authorization",
          "WWW-Authenticate", "www-authenticate", "Proxy-Authenticate", "PROXY-AUTHENTICATE"}) {
        INFO(name);
        CHECK(code_with(header_spec(name, false)) == Code::ExtractionFault);
        CHECK(code_with(header_spec(name, true)) == Code::ExtractionFault);
    }
    for (const char* name :
         {"Location", "X-Request-Id", "X-Set-Cookie", "Cookies", "Authorization-Id"}) {
        INFO(name);
        CHECK(code_with(header_spec(name, false)) == std::nullopt);
        CHECK(code_with(header_spec(name, true)) == std::nullopt);
    }
    // A refused spec is refused wherever it sits in the list, not only when it is the reference.
    {
        auto d = mutation_d();
        auto second = header_spec("Set-Cookie", false);
        second.name = "other";
        d.extraction = {header_spec("Location", true), second};
        CHECK(code_of(d) == Code::ExtractionFault);
    }
    // The root pointer reads the whole body, so it is no reference to a record.
    CHECK(code_with(pointer_spec("", false)) == Code::ExtractionFault);
    CHECK(code_with(pointer_spec("", true)) == Code::ExtractionFault);
    CHECK(code_with(pointer_spec("/", true)) == std::nullopt);
    CHECK(code_with(pointer_spec("/id", true)) == std::nullopt);
    CHECK(code_with(pointer_spec("/id", false)) == std::nullopt);
}

// ---------------------------------------------------------------------------------------------
// Response conditions (registry version 7)
// ---------------------------------------------------------------------------------------------

namespace {

Condition on(std::string_view pointer, ConditionOp op, std::vector<RuleLiteral> values) {
    Condition c;
    c.pointer = ptr(pointer);
    c.op = op;
    c.values = std::move(values);
    return c;
}
Condition count_of_failed(ConditionOp op, std::vector<RuleLiteral> values) {
    Condition c;
    c.count = ElementMatch{ptr("/items"), ptr("/state"), "failed"s};
    c.op = op;
    c.values = std::move(values);
    return c;
}
RuleLiteral num(std::int64_t n) {
    return n;
}
const RuleLiteral kNull = std::monostate{};

/// The fault of a mutation whose one rule has `when`.
std::optional<Code> code_when(std::vector<Condition> when,
                              RuleOutcome outcome = RuleOutcome::Delivered) {
    auto d = mutation_d();
    d.rules = {OutcomeRule{200, 200, std::nullopt, std::nullopt, outcome, std::move(when)}};
    return code_of(d);
}

ExtractionSpec first_spec(std::string name) {
    ExtractionSpec e;
    e.name = std::move(name);
    e.source = ExtractionSource::FirstElement;
    e.pointer = ptr("/id");
    e.first = ElementMatch{ptr("/items"), ptr("/state"), "new"s};
    return e;
}

} // namespace

TEST_CASE("condition: each operator takes its own literals", "[outbound_definition]") {
    using Op = ConditionOp;
    const std::optional<Code> ok;
    const std::optional<Code> bad = Code::ConditionFault;
    for (const auto op : {Op::Equal, Op::NotEqual}) {
        INFO(name(op));
        for (const auto& v :
             {RuleLiteral{"x"s}, RuleLiteral{""s}, num(-1), RuleLiteral{true}, kNull})
            CHECK(code_when({on("/s", op, {v})}) == ok);
        CHECK(code_when({on("/s", op, {})}) == bad);
        CHECK(code_when({on("/s", op, {num(1), num(2)})}) == bad);
        CHECK(code_when({count_of_failed(op, {num(0)})}) == ok);
        for (const auto& v : {RuleLiteral{"0"s}, RuleLiteral{false}, kNull})
            CHECK(code_when({count_of_failed(op, {v})}) == bad);
    }
    for (const auto op : {Op::Less, Op::LessOrEqual, Op::Greater, Op::GreaterOrEqual}) {
        INFO(name(op));
        CHECK(code_when({on("/n", op, {num(5)})}) == ok);
        CHECK(code_when({count_of_failed(op, {num(5)})}) == ok);
        CHECK(code_when({on("/n", op, {})}) == bad);
        CHECK(code_when({on("/n", op, {num(5), num(6)})}) == bad);
        for (const auto& v : {RuleLiteral{"5"s}, RuleLiteral{true}, kNull})
            CHECK(code_when({on("/n", op, {v})}) == bad);
    }
    CHECK(code_when({on("/s", Op::InSet, {"a"s})}) == ok);
    CHECK(code_when({on("/s", Op::InSet, {"a"s, "b"s})}) == ok);
    CHECK(code_when({on("/s", Op::InSet, {num(1), num(2)})}) == ok);
    CHECK(code_when({on("/s", Op::InSet, {true})}) == ok);
    CHECK(code_when({on("/s", Op::InSet, {})}) == bad);
    CHECK(code_when({on("/s", Op::InSet, {"a"s, num(1)})}) == bad);
    CHECK(code_when({on("/s", Op::InSet, {"a"s, kNull})}) == bad);
    CHECK(code_when({on("/s", Op::InSet, {kNull})}) == bad);
    CHECK(code_when({count_of_failed(Op::InSet, {num(0), num(1)})}) == bad);
    CHECK(code_when({on("/s", Op::InSet, std::vector<RuleLiteral>(32, num(1)))}) == ok);
    CHECK(code_when({on("/s", Op::InSet, std::vector<RuleLiteral>(33, num(1)))}) == bad);
    for (const auto op : {Op::kCount, static_cast<Op>(200)})
        CHECK(code_when({on("/s", op, {num(1)})}) == bad);
}

TEST_CASE("condition: one subject, sound pointers and clean literals", "[outbound_definition]") {
    using Op = ConditionOp;
    const std::optional<Code> bad = Code::ConditionFault;
    auto both = on("/s", Op::Equal, {num(1)});
    both.count = ElementMatch{ptr("/items"), ptr("/state"), "x"s};
    CHECK(code_when({both}) == bad);
    auto neither = on("/s", Op::Equal, {num(1)});
    neither.pointer.reset();
    CHECK(code_when({neither}) == bad);

    // The two halves of a pointer built by hand disagree.
    auto forged = on("/s", Op::Equal, {num(1)});
    forged.pointer->text = "/t";
    CHECK(code_when({forged}) == bad);
    const auto with_match = [](auto edit) {
        auto c = count_of_failed(Op::Equal, {num(0)});
        edit(*c.count);
        return code_when({c});
    };
    CHECK(with_match([](ElementMatch& m) { m.list = ptr(""); }) == std::nullopt);
    CHECK(with_match([](ElementMatch& m) { m.field = ptr(""); }) == bad);
    CHECK(with_match([](ElementMatch& m) { m.list.text = "/other"; }) == bad);
    CHECK(with_match([](ElementMatch& m) { m.field.text = "/other"; }) == bad);
    CHECK(with_match([](ElementMatch& m) { m.equals = kNull; }) == std::nullopt);
    CHECK(with_match([](ElementMatch& m) { m.equals = "a\nb"s; }) == bad);

    const std::string longest(kMaxConstantBytes, 'a');
    CHECK(code_when({on("/s", Op::Equal, {longest})}) == std::nullopt);
    CHECK(code_when({on("/s", Op::Equal, {longest + "a"})}) == bad);
    CHECK(code_when({on("/s", Op::Equal, {"a\x01"s})}) == bad);
    CHECK(code_when({on("/s", Op::InSet, {"a"s, "b\x7f"s})}) == bad);
}

TEST_CASE("condition: four to a rule, ten lists to a definition, and the fault's place",
          "[outbound_definition]") {
    using Op = ConditionOp;
    const auto one = on("/s", Op::Equal, {num(1)});
    const auto list = count_of_failed(Op::Equal, {num(0)});
    CHECK(code_when(std::vector(4, one)) == std::nullopt);
    CHECK(code_when(std::vector(5, one)) == Code::ConditionFault);

    auto d = mutation_d();
    const auto rule = [](std::vector<Condition> when) {
        return OutcomeRule{
            200, 200, std::nullopt, std::nullopt, RuleOutcome::Delivered, std::move(when)};
    };
    d.rules = {rule(std::vector(5, one))};
    CHECK(where_of(d) == "rules[0].when");
    auto wrong = one;
    wrong.values.clear();
    d.rules = {rule({one}), rule({one, wrong})};
    CHECK(where_of(d) == "rules[1].when[1]");

    // Rules and extractions share the count of lists.
    STATIC_REQUIRE(kMaxConditionListsPerDefinition == 10);
    d.rules = {rule(std::vector(4, list)), rule(std::vector(4, list)), rule({list, one, one})};
    CHECK(code_of(d) == std::nullopt);
    d.extraction = {first_spec("a")};
    CHECK(code_of(d) == std::nullopt);
    d.extraction.push_back(first_spec("b"));
    CHECK(code_of(d) == Code::ConditionFault);
    CHECK(where_of(d) == "extraction");
    d.extraction.clear();
    d.rules[2].when = std::vector(3, list);
    CHECK(where_of(d) == "rules");
    CHECK(definition_fault_name(Code::ConditionFault) == "condition_fault");
}

TEST_CASE("condition: a success read as rejected needs a condition that names a value",
          "[outbound_definition]") {
    using Op = ConditionOp;
    constexpr auto kRejected = RuleOutcome::Rejected;
    CHECK(code_when({on("/s", Op::Equal, {"failed"s})}, kRejected) == std::nullopt);
    CHECK(code_when({on("/s", Op::InSet, {"failed"s, "void"s})}, kRejected) == std::nullopt);
    // The null literal is a value, as it is for the rule's own pointer and literal.
    CHECK(code_when({on("/s", Op::Equal, {kNull})}, kRejected) == std::nullopt);
    const std::optional<Code> bad = Code::RejectedOn2xxNeedsPointer;
    CHECK(code_when({}, kRejected) == bad);
    CHECK(code_when({on("/s", Op::NotEqual, {"ok"s})}, kRejected) == bad);
    CHECK(code_when({on("/n", Op::Greater, {num(0)})}, kRejected) == bad);
    CHECK(code_when({count_of_failed(Op::Equal, {num(0)})}, kRejected) == bad);
    // Beside one that does, or beside the rule's own pointer, any other condition may stand.
    CHECK(code_when({on("/n", Op::Greater, {num(0)}), on("/s", Op::Equal, {"failed"s})},
                    kRejected) == std::nullopt);
    auto d = mutation_d();
    d.rules = {OutcomeRule{
        200, 200, ptr("/error"), std::nullopt, kRejected, {on("/s", Op::NotEqual, {"ok"s})}}};
    CHECK(code_of(d) == std::nullopt);
    // A condition does not lift what a status forbids.
    d.rules = {OutcomeRule{
        500, 500, std::nullopt, std::nullopt, kRejected, {on("/s", Op::Equal, {"failed"s})}}};
    CHECK(code_of(d) == Code::RuleOnAmbiguousOnlyStatus);
}

TEST_CASE("condition: a success may be called ambiguous only under a condition",
          "[outbound_definition]") {
    using Op = ConditionOp;
    constexpr auto kAmbiguous = RuleOutcome::Ambiguous;
    const std::optional<Code> bad = Code::RuleOutcomeNotAllowed;
    CHECK(code_when({count_of_failed(Op::Greater, {num(0)})}, kAmbiguous) == std::nullopt);
    CHECK(code_when({on("/s", Op::NotEqual, {"ok"s})}, kAmbiguous) == std::nullopt);
    CHECK(code_when({}, kAmbiguous) == bad);
    // The rule's own pointer is not a condition.
    auto d = mutation_d();
    d.rules = {OutcomeRule{200, 200, ptr("/error"), std::nullopt, kAmbiguous}};
    CHECK(code_of(d) == bad);
    // The other outcomes are refused on a 2xx with a condition too, and a read has no ambiguous
    // answer.
    for (const auto o :
         {RuleOutcome::EffectAssumed, RuleOutcome::AuthFailed, RuleOutcome::Throttled}) {
        INFO(name(o));
        CHECK(code_when({on("/s", Op::Equal, {"x"s})}, o).has_value());
    }
    auto r = read_plain();
    r.rules = {OutcomeRule{
        200, 200, std::nullopt, std::nullopt, kAmbiguous, {on("/s", Op::Equal, {"x"s})}}};
    CHECK(code_of(r) == bad);
}

TEST_CASE("T-SHP extraction: a first element needs its list, field and pointer, and no header",
          "[outbound_definition]") {
    const auto code_with = [](auto edit) {
        auto d = mutation_d();
        d.extraction = {first_spec("got")};
        edit(d.extraction[0]);
        return code_of(d);
    };
    const std::optional<Code> bad = Code::ExtractionFault;
    CHECK(code_with([](ExtractionSpec&) {}) == std::nullopt);
    CHECK(code_with([](ExtractionSpec& e) { e.is_reference = true; }) == std::nullopt);
    CHECK(code_with([](ExtractionSpec& e) { e.first.reset(); }) == bad);
    CHECK(code_with([](ExtractionSpec& e) { e.pointer.reset(); }) == bad);
    CHECK(code_with([](ExtractionSpec& e) { e.pointer = ptr(""); }) == bad);
    CHECK(code_with([](ExtractionSpec& e) { e.pointer->text = "/other"; }) == bad);
    CHECK(code_with([](ExtractionSpec& e) { e.header = "Location"; }) == bad);
    CHECK(code_with([](ExtractionSpec& e) { e.first->field = ptr(""); }) == bad);
    CHECK(code_with([](ExtractionSpec& e) { e.first->list = ptr(""); }) == std::nullopt);
    CHECK(code_with([](ExtractionSpec& e) { e.first->equals = "a\nb"s; }) == bad);
    // The other two sources take no list.
    CHECK(code_with([](ExtractionSpec& e) { e.source = ExtractionSource::JsonPointer; }) == bad);
    CHECK(code_with([](ExtractionSpec& e) {
              e.source = ExtractionSource::ResponseHeader;
              e.pointer.reset();
              e.header = "Location";
          }) == bad);
}

// ---------------------------------------------------------------------------------------------
// Sets of definitions, and what a fault says
// ---------------------------------------------------------------------------------------------

// ---------------------------------------------------------------------------------------------
// PR 1.2 tightenings (registry version 4)
// ---------------------------------------------------------------------------------------------

TEST_CASE("T-VAL not_processed repeats refused, and 401 and 429 are not listed",
          "[outbound_definition]") {
    run(
        {
            {"one of each",
             [](auto& d) {
                 d.not_processed = {400, 404};
             },
             std::nullopt},
            {"400 twice",
             [](auto& d) {
                 d.not_processed = {400, 400};
             },
             Code::NotProcessedNotAllowed},
            {"repeat later",
             [](auto& d) {
                 d.not_processed = {404, 410, 404};
             },
             Code::NotProcessedNotAllowed},
            {"401", [](auto& d) { d.not_processed = {401}; }, Code::NotProcessedNotAllowed},
            {"429", [](auto& d) { d.not_processed = {429}; }, Code::NotProcessedNotAllowed},
        },
        mutation_d);
    auto d = mutation_d();
    d.not_processed = {404, 404};
    CHECK(where_of(d) == "not_processed[1]");
}

TEST_CASE("T-VAL an unused variable is refused; use in any of path, query, header, body counts",
          "[outbound_definition]") {
    // `only` declares one variable and uses it nowhere; each row then uses it in one position.
    const auto only = [] {
        auto d = mutation_d();
        d.path_segments = {Constant{"records"}};
        d.query.clear();
        d.headers.clear();
        d.body_template = json::parse(R"({"a":1})");
        return d;
    };
    CHECK(code_of(only()) == Code::UnusedVariable);
    CHECK(where_of(only()) == "variables[0].name");
    auto d = only();
    d.path_segments.emplace_back(VariableRef{"item"});
    CHECK_FALSE(code_of(d).has_value());
    d = only();
    d.query.push_back(QueryParam{"q", VariableRef{"item"}});
    CHECK_FALSE(code_of(d).has_value());
    d = only();
    d.headers.push_back(HeaderTemplate{"X-H", {VariableRef{"item"}}});
    CHECK_FALSE(code_of(d).has_value());
    d = only();
    d.body_template = json::parse(R"({"a":[{"$var":"item"}]})");
    CHECK_FALSE(code_of(d).has_value());
    // The second of two variables is named.
    d = only();
    d.path_segments.emplace_back(VariableRef{"item"});
    d.variables.push_back(string_var("spare"));
    CHECK(code_of(d) == Code::UnusedVariable);
    CHECK(where_of(d) == "variables[1].name");
}

TEST_CASE("T-VAL a variable and an extraction of one name are refused", "[outbound_definition]") {
    auto d = mutation_d();
    ExtractionSpec e;
    e.name = "item";
    e.pointer = ptr("/id");
    d.extraction = {e};
    const auto f = validate_definition(d);
    REQUIRE(f.has_value());
    CHECK(f->code == Code::ExtractionFault);
    CHECK(f->where == "extraction[0].name");
    d.extraction[0].name = "ref";
    CHECK_FALSE(validate_definition(d).has_value());
}

TEST_CASE("T8d header value parts: 16 accepted, 17 refused", "[outbound_definition]") {
    auto d = mutation_d();
    d.headers[0].value.assign(16, Constant{"a"});
    d.path_segments = {Constant{"records"}, VariableRef{"item"}};
    CHECK_FALSE(validate_definition(d).has_value());
    d.headers[0].value.assign(17, Constant{"a"});
    const auto f = validate_definition(d);
    REQUIRE(f.has_value());
    CHECK(f->code == Code::TooManyEntries);
    CHECK(f->where == "headers[0].value");
    // The count is judged before the parts: a bad part past the cap is not the fault.
    d.headers[0].value.assign(17, VariableRef{"nope"});
    CHECK(code_of(d) == Code::TooManyEntries);
}

TEST_CASE("T8d override and hop header names are reserved, and a name holds letters, digits and "
          "hyphens only",
          "[outbound_definition]") {
    for (const auto h : yuzu::test::kOverrideAndHopHeaders) {
        for (const bool upper : {false, true}) {
            const auto n = yuzu::test::header_in_case(h, upper);
            INFO(n);
            auto d = mutation_d();
            d.headers[0].name = n;
            CHECK(code_of(d) == Code::ReservedHeader);
            d = mutation_a_header();
            decl_of(d).header = n;
            CHECK(code_of(d) == Code::ReservedHeader);
        }
    }
    for (const auto n : yuzu::test::kNonAlnumHeaderNames) {
        INFO(n);
        auto d = mutation_d();
        d.headers[0].name = std::string{n};
        CHECK(code_of(d) == Code::BadHeaderName);
        d = mutation_a_header();
        decl_of(d).header = std::string{n};
        CHECK(code_of(d) == Code::BadHeaderName);
    }
    // A response header an extraction reads is not held to the rule.
    auto d = mutation_d();
    ExtractionSpec e;
    e.name = "ref";
    e.source = ExtractionSource::ResponseHeader;
    e.header = "X.Record_Id";
    d.extraction = {e};
    CHECK_FALSE(validate_definition(d).has_value());
}

TEST_CASE("T-VAL pointer text with a control byte, NUL or bad UTF-8 is refused",
          "[outbound_definition]") {
    const std::string bad[] = {"/a\nb"s, "/a\x7F"s, "/a\0b"s, "/\xC0\xAF"s, "/\xE2\x82"s};
    for (const auto& text : bad) {
        INFO("pointer of " << text.size() << " bytes");
        CHECK_FALSE(parse_pack_pointer(text).has_value());
        // A hand-built pair whose halves agree is refused too.
        const PackPointer built{text, nlohmann::json::json_pointer{text}};
        auto d = mutation_d();
        d.rules = {OutcomeRule{200, 299, built, std::nullopt, RuleOutcome::Delivered}};
        CHECK(code_of(d) == Code::BadPointer);
        d = mutation_d();
        ExtractionSpec e;
        e.name = "ref";
        e.pointer = built;
        d.extraction = {e};
        CHECK(code_of(d) == Code::ExtractionFault);
        d = mutation_a_body();
        decl_of(d).body_pointer = built;
        CHECK(code_of(d) == Code::CarrierFault);
    }
    // A pair whose halves disagree, on an extraction and on the body pointer.
    const PackPointer disagree{"/ref", nlohmann::json::json_pointer{"/other"}};
    auto d = mutation_d();
    ExtractionSpec e;
    e.name = "ref";
    e.pointer = disagree;
    d.extraction = {e};
    CHECK(code_of(d) == Code::ExtractionFault);
    d = mutation_a_body();
    decl_of(d).body_pointer = disagree;
    CHECK(code_of(d) == Code::CarrierFault);
    // Ordinary and non-ASCII text still parses.
    CHECK(parse_pack_pointer("/caf\xC3\xA9").has_value());
}

TEST_CASE("T33d two wire key segments are refused", "[outbound_definition]") {
    auto d = mutation_a_body();
    d.path_segments = {Constant{"a"}, WireKeyRef{}, WireKeyRef{}};
    const auto f = validate_definition(d);
    REQUIRE(f.has_value());
    CHECK(f->code == Code::KeyPointerFault);
    CHECK(f->where == "path_segments[2]");
}

TEST_CASE("T33d 100,000 wire key placeholders are refused without a crash",
          "[outbound_definition]") {
    const auto with = [](std::size_t n) {
        auto d = mutation_a_body();
        d.variables.clear();
        d.headers.clear();
        d.path_segments = {Constant{"records"}};
        d.query.clear();
        json a = json::array();
        for (std::size_t i = 0; i < n; ++i)
            a.push_back(json{{"$wire_key", true}});
        d.body_template = a;
        return code_of(d);
    };
    CHECK(with(10'000) == Code::KeyPointerFault);
    CHECK(with(100'000) == Code::BodyTemplateFault);
}

TEST_CASE("T9d the body walk stops at the size bound", "[outbound_definition]") {
    // 1,100 strings of 256 bytes are over 256 KiB; a placeholder that names no variable after
    // them is not reached.
    auto d = mutation_d();
    d.path_segments = {Constant{"records"}, VariableRef{"item"}};
    json a = json::array();
    for (int i = 0; i < 1100; ++i)
        a.push_back(std::string(256, 'x'));
    a.push_back(json{{"$var", "nope"}});
    d.body_template = a;
    CHECK(code_of(d) == Code::BodyTemplateFault);
    // A template of exactly 256 KiB serialised is still accepted. 1,015 strings of 255 bytes
    // serialise to 261,871 bytes; the rest is made up with shorter strings.
    json exact = json::array();
    for (int i = 0; i < 1015; ++i)
        exact.push_back(std::string(255, 'x'));
    const std::size_t so_far = exact.dump().size();
    REQUIRE(so_far < kMaxRequestBodyBytes);
    std::size_t need = kMaxRequestBodyBytes - so_far; // each extra string adds its length + 3
    while (need > 256 + 3) {
        exact.push_back(std::string(200, 'y'));
        need -= 203;
    }
    exact.push_back(std::string(need - 3, 'z'));
    REQUIRE(exact.dump().size() == kMaxRequestBodyBytes);
    d = mutation_d();
    d.body_template = exact;
    d.headers.clear();
    d.query.clear();
    CHECK_FALSE(code_of(d).has_value());
    d.body_template->push_back(1);
    CHECK(code_of(d) == Code::BodyTemplateFault);
}

TEST_CASE("validate_definitions: 64 accepted, 65 refused; a fault carries the member index",
          "[outbound_definition]") {
    std::vector<RequestDefinition> defs;
    for (int i = 0; i < 64; ++i) {
        auto d = read_plain();
        d.id = "r" + std::to_string(i);
        defs.push_back(d);
    }
    CHECK_FALSE(validate_definitions(defs).has_value());
    auto last = read_plain();
    last.id = "r64";
    defs.push_back(last);
    const auto over = validate_definitions(defs);
    REQUIRE(over.has_value());
    CHECK(over->code == Code::TooManyEntries);
    CHECK(over->where == "definitions");
    CHECK_FALSE(over->index.has_value());
    // The count is judged before any member.
    defs[0].method = HttpMethod::Post;
    const auto counted = validate_definitions(defs);
    REQUIRE(counted.has_value());
    CHECK(counted->code == Code::TooManyEntries);

    defs.resize(3);
    defs[0].method = HttpMethod::Get;
    defs[2].method = HttpMethod::Post;
    const auto bad = validate_definitions(defs);
    REQUIRE(bad.has_value());
    CHECK(bad->index == std::optional<std::size_t>{2});
    CHECK(bad->where == "method");
    defs[2] = defs[0];
    const auto dup = validate_definitions(defs);
    REQUIRE(dup.has_value());
    CHECK(dup->code == Code::DuplicateId);
    CHECK(dup->index == std::optional<std::size_t>{2});
    CHECK_FALSE(validate_definition(mutation_d()).has_value());
}

TEST_CASE("validate_definition: a part with no value is refused, not read as a wire key",
          "[outbound_definition]") {
    struct Thrower {
        operator std::string() const { throw std::runtime_error("no value"); }
    };
    auto d = mutation_a_body();
    TemplatePart broken = Constant{"a"};
    CHECK_THROWS_AS(broken.emplace<Constant>(Thrower{}), std::runtime_error);
    REQUIRE(broken.valueless_by_exception());
    d.path_segments = {broken};
    CHECK(code_of(d) == Code::BadPlaceholder);
}

TEST_CASE("validate_definitions: ids are unique across the set and each member is valid",
          "[outbound_definition]") {
    auto a = mutation_d();
    auto b = read_plain();
    CHECK_FALSE(validate_definitions(std::vector<RequestDefinition>{}).has_value());
    CHECK_FALSE(validate_definitions(std::vector{a, b}).has_value());

    b.id = a.id;
    const auto dup = validate_definitions(std::vector{a, b});
    REQUIRE(dup.has_value());
    CHECK(dup->code == Code::DuplicateId);
    CHECK(dup->definition_id == a.id);

    b.id = "get_item";
    b.method = HttpMethod::Post; // a read with POST
    const auto bad = validate_definitions(std::vector{a, b});
    REQUIRE(bad.has_value());
    CHECK(bad->code == Code::BadMethodForEffect);
    CHECK(bad->definition_id == "get_item");
}

TEST_CASE("T19d a fault names the place, never a value", "[outbound_definition]") {
    const std::string sentinel = "SENTINEL-4f9c2e-VALUE";
    // A bad query constant carrying the sentinel, a bad header name, a bad id, a bad variable name
    // and an undeclared variable reference. `where` never holds the sentinel; definition_id is
    // empty unless the id is a valid identifier.
    auto d = mutation_d();
    d.query[0].value = Constant{sentinel + "\n"};
    auto f = validate_definition(d);
    REQUIRE(f.has_value());
    CHECK(f->code == Code::BadConstant);
    CHECK(f->where.find(sentinel) == std::string::npos);
    CHECK(f->definition_id == "create_item");

    d = mutation_d();
    d.headers[0].name = sentinel + " x";
    f = validate_definition(d);
    REQUIRE(f.has_value());
    CHECK(f->where.find(sentinel) == std::string::npos);

    d = mutation_d();
    d.id = sentinel; // not an identifier: the id is not echoed
    f = validate_definition(d);
    REQUIRE(f.has_value());
    CHECK(f->code == Code::BadId);
    CHECK(f->definition_id.empty());
    CHECK(f->where.find(sentinel) == std::string::npos);

    d = mutation_d();
    d.variables[0].name = sentinel;
    f = validate_definition(d);
    REQUIRE(f.has_value());
    CHECK(f->where.find(sentinel) == std::string::npos);

    d = mutation_d();
    d.path_segments.push_back(VariableRef{sentinel});
    f = validate_definition(d);
    REQUIRE(f.has_value());
    CHECK(f->code == Code::BadPlaceholder);
    CHECK(f->where.find(sentinel) == std::string::npos);
}

// ---------------------------------------------------------------------------------------------
// Sweep: every enumerator of GuaranteeClass, VariableType and KeyCarrier reaches real validation
// ---------------------------------------------------------------------------------------------

TEST_CASE("T-SWEEP guarantee class: every class validates", "[outbound_definition]") {
    for (std::size_t v = 0; v < static_cast<std::size_t>(GuaranteeClass::kCount); ++v) {
        const auto klass = static_cast<GuaranteeClass>(v);
        RequestDefinition d;
        switch (klass) {
        case GuaranteeClass::ReceiverDedup:
            d = mutation_a_body();
            break;
        case GuaranteeClass::None:
            d = mutation_d();
            break;
        case GuaranteeClass::ProbeReconcile:
            d = mutation_c();
            break;
        case GuaranteeClass::kCount:
            break;
        }
        INFO(name(klass));
        REQUIRE(d.guarantee.has_value());
        CHECK(guarantee_class(*d.guarantee) == klass);
        CHECK_FALSE(validate_definition(d).has_value());
    }
}

TEST_CASE("T-CLS guarantee class: refusals per class", "[outbound_definition]") {
    // Class A: carrier and window refusals are in T33d. Class D: nothing to declare, nothing to
    // refuse beyond the shape rules; a wire key anywhere is the one refusal.
    auto d = mutation_d();
    d.body_template = json::parse(R"({"k":{"$wire_key":true}})");
    CHECK(code_of(d) == Code::WireKeyWithoutClass);
    d = mutation_a_body();
    decl_of(d).window = std::chrono::seconds{0};
    CHECK(code_of(d) == Code::BoundOutOfRange);
    CHECK(where_of(d) == "guarantee.window_seconds");
    decl_of(d).window = std::chrono::seconds{30 * 24 * 3600 + 1};
    CHECK(where_of(d) == "guarantee.window_seconds");
    CHECK(guarantee_class(GuaranteeDecl{NoGuaranteeDecl{}}) == GuaranteeClass::None);
    CHECK(guarantee_class(GuaranteeDecl{ReceiverDedupDecl{}}) == GuaranteeClass::ReceiverDedup);
    ProbeReconcileDecl probe_decl;
    CHECK(guarantee_class(GuaranteeDecl{probe_decl}) == GuaranteeClass::ProbeReconcile);
    // Class C: the key is in the body once, at the declared pointer.
    d = mutation_c();
    d.body_template = json::parse(R"({"name":{"$var":"item"}})");
    CHECK(code_of(d) == Code::KeyPointerFault);
    d = mutation_c();
    probe_decl_of(d).settle_delay = std::chrono::seconds{0};
    CHECK(code_of(d) == Code::BoundOutOfRange);
    d = mutation_c();
    d.repeat_safe = true;
    CHECK(code_of(d) == Code::ClassAndRepeatSafe);
}

TEST_CASE("T-SWEEP variable type: every type validates", "[outbound_definition]") {
    for (std::size_t v = 0; v < static_cast<std::size_t>(VariableType::kCount); ++v) {
        const auto type = static_cast<VariableType>(v);
        auto d = mutation_d();
        d.variables[0].type = type;
        INFO(name(type));
        CHECK_FALSE(validate_definition(d).has_value());
    }
}

TEST_CASE("T-VAR variable type: refusals per type", "[outbound_definition]") {
    auto d = mutation_d();
    d.variables[0].type = VariableType::String;
    d.variables[0].max_len = 0;
    CHECK(code_of(d) == Code::BoundOutOfRange);
    d.variables[0].type = VariableType::Integer;
    d.variables[0].max_len = 0; // a length bound means nothing to an integer
    d.variables[0].min = 1;
    d.variables[0].max = 0;
    CHECK(code_of(d) == Code::BoundOutOfRange);
    d.variables[0].type = VariableType::Boolean;
    d.variables[0].max_len = 0;
    CHECK_FALSE(validate_definition(d).has_value());
}

TEST_CASE("T-SWEEP key carrier: every carrier validates", "[outbound_definition]") {
    for (std::size_t v = 0; v < static_cast<std::size_t>(KeyCarrier::kCount); ++v) {
        const auto carrier = static_cast<KeyCarrier>(v);
        RequestDefinition d;
        switch (carrier) {
        case KeyCarrier::Header:
            d = mutation_a_header();
            break;
        case KeyCarrier::BodyPointer:
            d = mutation_a_body();
            break;
        case KeyCarrier::kCount:
            break;
        }
        INFO(name(carrier));
        CHECK(decl_of(d).carrier == carrier);
        CHECK_FALSE(validate_definition(d).has_value());
    }
}

TEST_CASE("T-CAR key carrier: refusals per carrier", "[outbound_definition]") {
    auto d = mutation_a_header();
    decl_of(d).header.clear();
    CHECK(code_of(d) == Code::CarrierFault);
    d = mutation_a_body();
    decl_of(d).body_pointer.reset();
    CHECK(code_of(d) == Code::CarrierFault);
}

TEST_CASE("contract rows: every swept enum has a complete table naming real tests",
          "[outbound_definition]") {
    STATIC_REQUIRE(rows_complete<GuaranteeClass>(kRowsGuaranteeClass));
    STATIC_REQUIRE(rows_complete<VariableType>(kRowsVariableType));
    STATIC_REQUIRE(rows_complete<KeyCarrier>(kRowsKeyCarrier));
    STATIC_REQUIRE(rows_complete<OnAbsent>(kRowsOnAbsent));
    for (const auto& r : kRowsOnAbsent) {
        CHECK(r.positive_test == "T-SWEEP on absent: every value validates");
        CHECK(r.negative_test == "T-ABS on absent: refusals per value");
    }
    for (const auto& r : kRowsGuaranteeClass) {
        CHECK(r.positive_test == "T-SWEEP guarantee class: every class validates");
        CHECK(r.negative_test == "T-CLS guarantee class: refusals per class");
    }
    for (const auto& r : kRowsVariableType) {
        CHECK(r.positive_test == "T-SWEEP variable type: every type validates");
        CHECK(r.negative_test == "T-VAR variable type: refusals per type");
    }
    for (const auto& r : kRowsKeyCarrier) {
        CHECK(r.positive_test == "T-SWEEP key carrier: every carrier validates");
        CHECK(r.negative_test == "T-CAR key carrier: refusals per carrier");
    }
}

TEST_CASE("T-AMB the ambiguous-only predicate is the validator's and the evaluator's one list",
          "[outbound_definition]") {
    // The no-effect allow-list, written out by hand (not read from the header).
    const std::vector<unsigned> allowed = {400, 401, 403, 404, 405, 406, 410, 411,
                                           412, 413, 414, 415, 422, 428, 429, 431};
    STATIC_REQUIRE(kNoEffectStatuses.size() == 16);
    for (unsigned s = 0; s <= 700; ++s) {
        const bool listed = std::find(allowed.begin(), allowed.end(), s) != allowed.end();
        const bool in_ranges = (s >= 100 && s <= 199) || (s >= 400 && s <= 599);
        INFO("status " << s);
        // ambiguous-only: every 1xx, 4xx and 5xx status that is not on the allow-list; 2xx, 3xx
        // and anything outside 100-599 are not (they have their own rules)
        CHECK(is_ambiguous_only_status(s) == (in_ranges && !listed));
        CHECK(meets_ambiguous_only(s, s) == is_ambiguous_only_status(s));
    }
    // A range meets the predicate when any status in it does.
    CHECK_FALSE(meets_ambiguous_only(400, 401)); // 400 and 401 are both on the allow-list
    CHECK_FALSE(meets_ambiguous_only(410, 415));
    CHECK(meets_ambiguous_only(400, 499)); // 402, 407, 408, 409 ...
    CHECK(meets_ambiguous_only(500, 500));
    CHECK(meets_ambiguous_only(199, 200)); // 199 is interim
    CHECK_FALSE(meets_ambiguous_only(200, 399));
    CHECK_FALSE(meets_ambiguous_only(404, 404));
    CHECK_FALSE(meets_ambiguous_only(404, 406));
    CHECK(meets_ambiguous_only(407, 407));
}

// ---------------------------------------------------------------------------------------------
// Class C (probe_reconcile) and the probe read
// ---------------------------------------------------------------------------------------------

TEST_CASE("T-SWEEP on absent: every value validates", "[outbound_definition]") {
    for (std::size_t v = 0; v < static_cast<std::size_t>(OnAbsent::kCount); ++v) {
        const auto on_absent = static_cast<OnAbsent>(v);
        auto d = mutation_c();
        probe_decl_of(d).on_absent = on_absent;
        INFO(name(on_absent));
        CHECK_FALSE(validate_definition(d).has_value());
    }
}

TEST_CASE("T-ABS on absent: refusals per value", "[outbound_definition]") {
    auto d = mutation_c();
    probe_decl_of(d).on_absent = OnAbsent::kCount;
    const auto f = validate_definition(d);
    REQUIRE(f.has_value());
    CHECK(f->code == Code::BoundOutOfRange);
    CHECK(f->where == "guarantee.on_absent");
    probe_decl_of(d).on_absent = static_cast<OnAbsent>(200);
    CHECK(code_of(d) == Code::BoundOutOfRange);
}

TEST_CASE("class C: the declaration, its bounds and the key in the body", "[outbound_definition]") {
    run(
        {
            {"the fixture", [](auto&) {}, std::nullopt},
            {"settle delay 1 s",
             [](auto& d) { probe_decl_of(d).settle_delay = std::chrono::seconds{1}; },
             std::nullopt},
            {"settle delay 0 s",
             [](auto& d) { probe_decl_of(d).settle_delay = std::chrono::seconds{0}; },
             Code::BoundOutOfRange},
            {"settle delay 3600 s",
             [](auto& d) { probe_decl_of(d).settle_delay = std::chrono::seconds{3600}; },
             std::nullopt},
            {"settle delay 3601 s",
             [](auto& d) { probe_decl_of(d).settle_delay = std::chrono::seconds{3601}; },
             Code::BoundOutOfRange},
            {"settle delay negative",
             [](auto& d) { probe_decl_of(d).settle_delay = std::chrono::seconds{-1}; },
             Code::BoundOutOfRange},
            {"body pointer not the key's place",
             [](auto& d) { probe_decl_of(d).body_pointer = ptr("/other"); }, Code::KeyPointerFault},
            {"body pointer hand-built with halves that disagree",
             [](auto& d) { probe_decl_of(d).body_pointer.text = "/other"; }, Code::CarrierFault},
            {"no wire key in the body",
             [](auto& d) { d.body_template = json::parse(R"({"ref":"x"})"); },
             Code::KeyPointerFault},
            {"no body at all", [](auto& d) { d.body_template.reset(); }, Code::KeyPointerFault},
            {"two wire keys in the body",
             [](auto& d) {
                 d.body_template =
                     json::parse(R"({"ref":{"$wire_key":true},"again":{"$wire_key":true}})");
             },
             Code::KeyPointerFault},
            {"two wire keys in the body, the first at the declared pointer",
             [](auto& d) {
                 d.body_template =
                     json::parse(R"({"ref":{"$wire_key":true},"tail":{"$wire_key":true}})");
             },
             Code::KeyPointerFault},
            {"the key also as one path segment",
             [](auto& d) { d.path_segments.push_back(WireKeyRef{}); }, std::nullopt},
            {"the key as two path segments",
             [](auto& d) {
                 d.path_segments.push_back(WireKeyRef{});
                 d.path_segments.push_back(WireKeyRef{});
             },
             Code::KeyPointerFault},
            {"the key as a header part",
             [](auto& d) { d.headers[0].value.push_back(WireKeyRef{}); },
             Code::WireKeyWithoutClass},
            {"the key as a query value",
             [](auto& d) {
                 d.query.push_back(QueryParam{"k", WireKeyRef{}});
             },
             Code::WireKeyWithoutClass},
            {"a key filter in the mutation's query",
             [](auto& d) {
                 d.query.push_back(QueryParam{"k", KeyFilter{"ref"}});
             },
             Code::KeyFilterFault},
            {"probe empty", [](auto& d) { probe_decl_of(d).probe.clear(); },
             Code::ProbeReferenceFault},
            {"probe upper case", [](auto& d) { probe_decl_of(d).probe = "Find"; },
             Code::ProbeReferenceFault},
            {"probe 65 bytes", [](auto& d) { probe_decl_of(d).probe = "a" + std::string(64, 'a'); },
             Code::ProbeReferenceFault},
            {"probe 64 bytes", [](auto& d) { probe_decl_of(d).probe = "a" + std::string(63, 'a'); },
             std::nullopt},
        },
        mutation_c);
    auto d = mutation_c();
    probe_decl_of(d).body_pointer.text = "/other";
    CHECK(where_of(d) == "guarantee.body_pointer");
    d = mutation_c();
    probe_decl_of(d).probe.clear();
    CHECK(where_of(d) == "guarantee.probe");
    d = mutation_c();
    probe_decl_of(d).settle_delay = std::chrono::seconds{0};
    CHECK(where_of(d) == "guarantee.settle_delay_seconds");
    // A class D mutation may not hold a wire key.
    d = mutation_d();
    d.body_template = json::parse(R"({"ref":{"$wire_key":true}})");
    CHECK(code_of(d) == Code::WireKeyWithoutClass);
}

TEST_CASE("probe read: `matches` only on a GET with no variables", "[outbound_definition]") {
    run(
        {
            {"the fixture", [](auto&) {}, std::nullopt},
            {"no reference pointer", [](auto& d) { d.matches->reference_pointer.reset(); },
             std::nullopt},
            {"result at the root", [](auto& d) { d.matches->result_pointer = ptr(""); },
             std::nullopt},
            {"HEAD", [](auto& d) { d.method = HttpMethod::Head; }, Code::ProbeMatchFault},
            {"a variable declared",
             [](auto& d) {
                 d.variables = {string_var("item")};
                 d.query.push_back(QueryParam{"who", VariableRef{"item"}});
             },
             Code::ProbeMatchFault},
            {"a variable declared and unused", [](auto& d) { d.variables = {string_var("item")}; },
             Code::ProbeMatchFault},
            {"key pointer at the root", [](auto& d) { d.matches->key_pointer = ptr(""); },
             Code::ProbeMatchFault},
            {"reference pointer at the root",
             [](auto& d) { d.matches->reference_pointer = ptr(""); }, Code::ProbeMatchFault},
            {"result pointer hand-built with halves that disagree",
             [](auto& d) { d.matches->result_pointer.text = "/other"; }, Code::ProbeMatchFault},
            {"key pointer hand-built with halves that disagree",
             [](auto& d) { d.matches->key_pointer.text = "/other"; }, Code::ProbeMatchFault},
            {"reference pointer hand-built with halves that disagree",
             [](auto& d) { d.matches->reference_pointer->text = "/other"; }, Code::ProbeMatchFault},
            {"result pointer too long",
             [](auto& d) {
                 d.matches->result_pointer.text = "/" + std::string(256, 'a');
                 d.matches->result_pointer.ptr = json::json_pointer{d.matches->result_pointer.text};
             },
             Code::ProbeMatchFault},
        },
        probe_read);
    auto d = mutation_c();
    d.matches = ProbeMatch{ptr("/result"), ptr("/ref"), std::nullopt};
    CHECK(code_of(d) == Code::ProbeMatchFault);
    d = mutation_d();
    d.matches = ProbeMatch{ptr("/result"), ptr("/ref"), std::nullopt};
    CHECK(code_of(d) == Code::ProbeMatchFault);
    d = probe_read();
    d.method = HttpMethod::Head;
    CHECK(where_of(d) == "matches");
    // Each pointer is named by its own place.
    d = probe_read();
    d.matches->result_pointer.text = "/other";
    CHECK(where_of(d) == "matches.result_pointer");
    d = probe_read();
    d.matches->key_pointer.text = "/other";
    CHECK(where_of(d) == "matches.key_pointer");
    d = probe_read();
    d.matches->reference_pointer->text = "/other";
    CHECK(where_of(d) == "matches.reference_pointer");
    d = probe_read();
    d.matches->key_pointer = ptr("");
    CHECK(where_of(d) == "matches.key_pointer");
    d = probe_read();
    d.matches->reference_pointer = ptr("");
    CHECK(where_of(d) == "matches.reference_pointer");
}

TEST_CASE("probe read: exactly one key filter, only as a query value of a `matches` read",
          "[outbound_definition]") {
    run(
        {
            {"one filter", [](auto&) {}, std::nullopt},
            {"no filter", [](auto& d) { d.query[0].value = Constant{"x"}; }, Code::KeyFilterFault},
            {"no query at all", [](auto& d) { d.query.clear(); }, Code::KeyFilterFault},
            {"two filters",
             [](auto& d) {
                 d.query.push_back(QueryParam{"other", KeyFilter{"ref"}});
             },
             Code::KeyFilterFault},
            {"the filter in a path segment",
             [](auto& d) { d.path_segments.push_back(KeyFilter{"ref"}); }, Code::KeyFilterFault},
            {"the filter in a header value",
             [](auto& d) {
                 d.headers = {HeaderTemplate{"X-Probe", {Constant{"a"}, KeyFilter{"ref"}}}};
             },
             Code::KeyFilterFault},
            {"the filter in a header value alone",
             [](auto& d) {
                 d.headers = {HeaderTemplate{"X-Probe", {KeyFilter{"ref"}}}};
             },
             Code::KeyFilterFault},
            {"field of one letter", [](auto& d) { d.query[0].value = KeyFilter{"a"}; },
             std::nullopt},
            {"field with a digit and an underscore",
             [](auto& d) { d.query[0].value = KeyFilter{"Ref_2"}; }, std::nullopt},
            {"field of 64 bytes",
             [](auto& d) { d.query[0].value = KeyFilter{"a" + std::string(63, 'b')}; },
             std::nullopt},
            {"field of 65 bytes",
             [](auto& d) { d.query[0].value = KeyFilter{"a" + std::string(64, 'b')}; },
             Code::KeyFilterFault},
            {"field empty", [](auto& d) { d.query[0].value = KeyFilter{""}; },
             Code::KeyFilterFault},
            {"field starting with a digit", [](auto& d) { d.query[0].value = KeyFilter{"1a"}; },
             Code::KeyFilterFault},
            {"field starting with an underscore",
             [](auto& d) { d.query[0].value = KeyFilter{"_a"}; }, Code::KeyFilterFault},
            {"field with a hyphen", [](auto& d) { d.query[0].value = KeyFilter{"a-b"}; },
             Code::KeyFilterFault},
            {"field with an equals sign", [](auto& d) { d.query[0].value = KeyFilter{"a=b"}; },
             Code::KeyFilterFault},
            {"field with a space", [](auto& d) { d.query[0].value = KeyFilter{"a b"}; },
             Code::KeyFilterFault},
            {"field with an ampersand", [](auto& d) { d.query[0].value = KeyFilter{"a&b"}; },
             Code::KeyFilterFault},
            {"field with a NUL", [](auto& d) { d.query[0].value = KeyFilter{"a\0b"s}; },
             Code::KeyFilterFault},
            {"field with a non-ASCII letter",
             [](auto& d) { d.query[0].value = KeyFilter{"caf\xC3\xA9"}; }, Code::KeyFilterFault},
        },
        probe_read);
    // A key filter on a plain read, a HEAD read or a mutation is refused wherever it sits.
    auto d = read_plain();
    d.query.push_back(QueryParam{"filter", KeyFilter{"ref"}});
    CHECK(code_of(d) == Code::KeyFilterFault);
    d = mutation_d();
    d.query.push_back(QueryParam{"filter", KeyFilter{"ref"}});
    CHECK(code_of(d) == Code::KeyFilterFault);
    d = mutation_d();
    d.path_segments.push_back(KeyFilter{"ref"});
    CHECK(code_of(d) == Code::KeyFilterFault);
    d = mutation_a_header();
    d.headers[0].value.push_back(KeyFilter{"ref"});
    CHECK(code_of(d) == Code::KeyFilterFault);
    d = probe_read();
    d.query.push_back(QueryParam{"other", KeyFilter{"ref"}});
    CHECK(where_of(d) == "query");
    d = probe_read();
    d.path_segments.push_back(KeyFilter{"ref"});
    CHECK(where_of(d) == "path_segments[1]");
    d = probe_read();
    d.query[0].value = KeyFilter{"a-b"};
    CHECK(where_of(d) == "query[0].value");
}

TEST_CASE("probe read: a filter name that repeats another query name is refused",
          "[outbound_definition]") {
    auto d = probe_read();
    d.query.push_back(QueryParam{"Filter", Constant{"x"}});
    CHECK(code_of(d) == Code::DuplicateQueryName);
}

TEST_CASE("validate_definitions: a class C probe names a read with `matches` in the set",
          "[outbound_definition]") {
    const auto c = mutation_c();
    const auto probe = probe_read();
    CHECK_FALSE(validate_definitions(std::vector{c, probe}).has_value());
    CHECK_FALSE(validate_definitions(std::vector{probe, c}).has_value());

    // No member of that id.
    auto f = validate_definitions(std::vector{c});
    REQUIRE(f.has_value());
    CHECK(f->code == Code::ProbeReferenceFault);
    CHECK(f->where == "guarantee.probe");
    CHECK(f->definition_id == "create_probed");
    CHECK(f->index == std::optional<std::size_t>{0});

    // A member of that id with no `matches`.
    auto plain = read_plain();
    plain.id = "find_record";
    f = validate_definitions(std::vector{plain, c});
    REQUIRE(f.has_value());
    CHECK(f->code == Code::ProbeReferenceFault);
    CHECK(f->index == std::optional<std::size_t>{1});

    // A member of that id that is a mutation.
    auto other = mutation_d();
    other.id = "find_record";
    f = validate_definitions(std::vector{c, other});
    REQUIRE(f.has_value());
    CHECK(f->code == Code::ProbeReferenceFault);
    CHECK(f->index == std::optional<std::size_t>{0});

    // The id of the mutation itself.
    auto self = c;
    probe_decl_of(self).probe = self.id;
    f = validate_definitions(std::vector{self});
    REQUIRE(f.has_value());
    CHECK(f->code == Code::ProbeReferenceFault);

    // Two class C mutations may share one probe; one that names nothing is the fault.
    auto c2 = c;
    c2.id = "create_probed_two";
    CHECK_FALSE(validate_definitions(std::vector{c, c2, probe}).has_value());
    probe_decl_of(c2).probe = "missing";
    f = validate_definitions(std::vector{c, c2, probe});
    REQUIRE(f.has_value());
    CHECK(f->definition_id == "create_probed_two");
    CHECK(f->index == std::optional<std::size_t>{1});

    // A member that is invalid on its own is reported before the set rule, and a repeated id
    // before it as well.
    auto bad_probe = probe;
    bad_probe.matches->key_pointer = ptr("");
    f = validate_definitions(std::vector{c, bad_probe});
    REQUIRE(f.has_value());
    CHECK(f->code == Code::ProbeMatchFault);
    CHECK(f->index == std::optional<std::size_t>{1});
    f = validate_definitions(std::vector{c, probe, probe});
    REQUIRE(f.has_value());
    CHECK(f->code == Code::DuplicateId);
    // A set with no class C member needs no probe, and a probe nobody names is allowed.
    CHECK_FALSE(validate_definitions(std::vector{probe}).has_value());
}

TEST_CASE("definition fault names: the three probe codes have their own stable names",
          "[outbound_definition]") {
    CHECK(definition_fault_name(Code::ProbeMatchFault) == "probe_match_fault");
    CHECK(definition_fault_name(Code::KeyFilterFault) == "key_filter_fault");
    CHECK(definition_fault_name(Code::ProbeReferenceFault) == "probe_reference_fault");
}

// ---------------------------------------------------------------------------------------------
// Jobs (registry version 8)
// ---------------------------------------------------------------------------------------------

namespace {

Condition state_is(std::string_view value) {
    return on("/state", ConditionOp::Equal, {std::string{value}});
}

JobDecl job_decl() {
    JobDecl j;
    j.reference = ptr("/job/id");
    j.poll = "poll_export";
    j.interval = std::chrono::seconds{30};
    j.max_wait = std::chrono::hours{1};
    j.succeeded = {state_is("done")};
    j.failed = {state_is("failed")};
    j.running = {state_is("running")};
    return j;
}

OutcomeRule job_started_rule(std::uint16_t lo = 202, std::uint16_t hi = 202) {
    return OutcomeRule{lo, hi, std::nullopt, std::nullopt, RuleOutcome::JobStarted};
}

/// `d` as a job start: one job_started rule on 202 and the job block.
RequestDefinition with_job(RequestDefinition d) {
    d.rules = {job_started_rule()};
    d.job = job_decl();
    return d;
}

/// A valid class D job start: POST /records/{item}, answered 202.
RequestDefinition job_start() {
    auto d = with_job(mutation_d());
    d.id = "start_export";
    return d;
}

/// A valid job poll: GET /exports/<job reference>.
RequestDefinition job_poll() {
    RequestDefinition d;
    d.id = "poll_export";
    d.effect = Effect::Read;
    d.method = HttpMethod::Get;
    d.path_segments = {Constant{"exports"}, JobRef{}};
    d.rules = {OutcomeRule{200, 299, std::nullopt, std::nullopt, RuleOutcome::Delivered}};
    return d;
}

void expect_fault(const RequestDefinition& d, Code code, std::string_view where) {
    const auto f = validate_definition(d);
    REQUIRE(f.has_value());
    CHECK(f->code == code);
    CHECK(f->where == where);
}

using JobSet = std::vector<Condition> JobDecl::*;
struct NamedSet {
    const char* name;
    JobSet set;
    std::size_t least; ///< the fewest conditions the set may hold
};
const NamedSet kJobSets[] = {{"succeeded", &JobDecl::succeeded, 1},
                             {"failed", &JobDecl::failed, 1},
                             {"running", &JobDecl::running, 1},
                             {"partial", &JobDecl::partial, 0}};

/// A start whose job reads `n` lists in all, spread over its four sets.
RequestDefinition start_reading(std::size_t n) {
    auto d = job_start();
    const auto list = count_of_failed(ConditionOp::Equal, {num(0)});
    for (const auto& s : kJobSets) {
        auto& set = d.job.value().*s.set;
        set.clear();
        const std::size_t here = std::min<std::size_t>(n, kMaxConditionsPerRule);
        set.assign(here, list);
        n -= here;
        if (set.empty() && s.least > 0)
            set.push_back(state_is("x"));
    }
    return d;
}

/// A poll whose own rules read `n` lists, at most four to a rule.
RequestDefinition poll_reading(std::size_t n) {
    auto d = job_poll();
    d.rules.clear();
    const auto list = count_of_failed(ConditionOp::Equal, {num(0)});
    while (n > 0) {
        const std::size_t here = std::min<std::size_t>(n, kMaxConditionsPerRule);
        d.rules.push_back(OutcomeRule{200, 299, std::nullopt, std::nullopt, RuleOutcome::Delivered,
                                      std::vector<Condition>(here, list)});
        n -= here;
    }
    if (d.rules.empty())
        d.rules = {OutcomeRule{200, 299, std::nullopt, std::nullopt, RuleOutcome::Delivered}};
    return d;
}

} // namespace

TEST_CASE("job: a start of class None or ReceiverDedup and its poll validate",
          "[outbound_definition]") {
    CHECK(code_of(job_start()) == std::nullopt);
    CHECK(code_of(with_job(mutation_a_body())) == std::nullopt);
    CHECK(code_of(with_job(mutation_a_header())) == std::nullopt);
    CHECK(code_of(job_poll()) == std::nullopt);
    CHECK_FALSE(validate_definitions(std::vector{job_start(), job_poll()}).has_value());
    CHECK_FALSE(validate_definitions(std::vector{job_poll(), job_start()}).has_value());

    // A delivered rule may stand beside job_started, and the reference may be a one-token pointer
    // to an empty key.
    auto d = job_start();
    d.rules.push_back(rule(200, 201, RuleOutcome::Delivered));
    CHECK(code_of(d) == std::nullopt);
    d.job->reference = ptr("/");
    CHECK(code_of(d) == std::nullopt);
}

TEST_CASE("job: a repeat-safe mutation, class C and a read may not carry one",
          "[outbound_definition]") {
    auto repeat_safe = job_start();
    repeat_safe.guarantee.reset();
    repeat_safe.repeat_safe = true;
    expect_fault(repeat_safe, Code::JobFault, "job");

    auto probed = with_job(mutation_c());
    expect_fault(probed, Code::JobFault, "job");

    auto read = read_plain();
    read.job = job_decl();
    expect_fault(read, Code::JobFault, "job");
    auto poll = job_poll();
    poll.job = job_decl();
    expect_fault(poll, Code::JobFault, "job");

    // Without the job block the same definitions are valid.
    CHECK(code_of(mutation_c()) == std::nullopt);
    CHECK(code_of(read_plain()) == std::nullopt);
}

TEST_CASE("job: the reference is a pointer that is not the root", "[outbound_definition]") {
    auto root = job_start();
    root.job->reference = ptr("");
    expect_fault(root, Code::JobFault, "job.reference");

    // A pointer built by hand whose two halves disagree, or whose text is over 256 bytes.
    auto forged = job_start();
    forged.job->reference.text = "/other";
    expect_fault(forged, Code::JobFault, "job.reference");
    auto long_text = job_start();
    long_text.job->reference.text = "/" + std::string(kMaxConstantBytes, 'a');
    expect_fault(long_text, Code::JobFault, "job.reference");
    auto longest = job_start();
    longest.job->reference = ptr("/" + std::string(kMaxConstantBytes - 1, 'a'));
    CHECK(code_of(longest) == std::nullopt);
}

TEST_CASE("job: the poll is an identifier", "[outbound_definition]") {
    for (const auto* bad : {"", "Poll", "1poll", "po ll", "po-ll", "po/ll"}) {
        auto d = job_start();
        d.job->poll = bad;
        INFO(bad);
        expect_fault(d, Code::JobFault, "job.poll");
    }
    auto too_long = job_start();
    too_long.job->poll = "p" + std::string(64, 'a');
    expect_fault(too_long, Code::JobFault, "job.poll");
    auto longest = job_start();
    longest.job->poll = "p" + std::string(63, 'a');
    CHECK(code_of(longest) == std::nullopt);
}

TEST_CASE("job: the interval and the longest wait hold both sides of their bounds",
          "[outbound_definition]") {
    using std::chrono::seconds;
    const auto with = [](seconds interval, seconds max_wait) {
        auto d = job_start();
        d.job->interval = interval;
        d.job->max_wait = max_wait;
        return d;
    };
    const auto bad = Code::BoundOutOfRange;
    CHECK(code_of(with(kMinJobInterval, kMinJobMaxWait)) == std::nullopt);
    CHECK(code_of(with(kMaxJobInterval, kMaxJobMaxWait)) == std::nullopt);
    CHECK(code_of(with(kMinJobInterval, kMaxJobMaxWait)) == std::nullopt);
    expect_fault(with(kMinJobInterval - seconds{1}, kMinJobMaxWait), bad, "job.interval_seconds");
    expect_fault(with(seconds{0}, kMinJobMaxWait), bad, "job.interval_seconds");
    expect_fault(with(seconds{-10}, kMinJobMaxWait), bad, "job.interval_seconds");
    expect_fault(with(kMaxJobInterval + seconds{1}, kMaxJobMaxWait), bad, "job.interval_seconds");
    expect_fault(with(kMinJobInterval, kMinJobMaxWait - seconds{1}), bad, "job.max_wait_seconds");
    expect_fault(with(kMinJobInterval, seconds{0}), bad, "job.max_wait_seconds");
    expect_fault(with(kMinJobInterval, kMaxJobMaxWait + seconds{1}), bad, "job.max_wait_seconds");
    // The interval may equal the longest wait and may not pass it.
    CHECK(code_of(with(seconds{60}, seconds{60})) == std::nullopt);
    CHECK(code_of(with(seconds{3600}, seconds{3600})) == std::nullopt);
    expect_fault(with(seconds{61}, seconds{60}), bad, "job.interval_seconds");
    expect_fault(with(kMaxJobInterval, kMinJobMaxWait), bad, "job.interval_seconds");
    // A default block (both zero) is out of bounds, the interval first.
    auto zero = job_start();
    zero.job->interval = {};
    zero.job->max_wait = {};
    expect_fault(zero, Code::BoundOutOfRange, "job.interval_seconds");
}

TEST_CASE("job: each condition set holds its own count and only sound conditions",
          "[outbound_definition]") {
    const auto bad = Code::ConditionFault;
    for (const auto& s : kJobSets) {
        const auto where = std::string{"job."} + s.name;
        INFO(s.name);
        for (std::size_t n = 0; n <= kMaxConditionsPerRule + 1; ++n) {
            auto d = job_start();
            (*d.job).*s.set = std::vector(n, state_is("x"));
            INFO("conditions " << n);
            if (n < s.least || n > kMaxConditionsPerRule)
                expect_fault(d, bad, where);
            else
                CHECK(code_of(d) == std::nullopt);
        }
        // A wrong condition is named by its place in the set.
        auto wrong = state_is("x");
        wrong.values.clear();
        auto d = job_start();
        (*d.job).*s.set = {state_is("x"), wrong};
        expect_fault(d, bad, where + "[1]");
        // A count condition is as good as a pointer one.
        (*d.job).*s.set = {count_of_failed(ConditionOp::Greater, {num(0)})};
        CHECK(code_of(d) == std::nullopt);
        // A condition with neither a pointer nor a count, or with both.
        Condition neither = state_is("x");
        neither.pointer.reset();
        (*d.job).*s.set = {neither};
        expect_fault(d, bad, where + "[0]");
        Condition both = state_is("x");
        both.count = ElementMatch{ptr("/items"), ptr("/state"), "x"s};
        (*d.job).*s.set = {both};
        expect_fault(d, bad, where + "[0]");
    }
    // The first fault in the fixed order: succeeded, failed, running, partial.
    auto d = job_start();
    d.job->partial = std::vector(5, state_is("x"));
    d.job->failed.clear();
    expect_fault(d, bad, "job.failed");
}

TEST_CASE("job: a definition with a job has a job_started rule", "[outbound_definition]") {
    auto none = job_start();
    none.rules = {rule(200, 299, RuleOutcome::Delivered)};
    expect_fault(none, Code::JobFault, "rules");
    none.rules.clear();
    expect_fault(none, Code::JobFault, "rules");
    // A rule of another outcome on the answer, or a refusal, does not stand in for it.
    none.rules = {rule(400, 400, RuleOutcome::Rejected, true),
                  rule(500, 599, RuleOutcome::Ambiguous)};
    expect_fault(none, Code::JobFault, "rules");
    // One is enough, wherever it stands.
    auto late = job_start();
    late.rules = {rule(400, 400, RuleOutcome::Rejected, true), job_started_rule(201, 201)};
    CHECK(code_of(late) == std::nullopt);
}

TEST_CASE("job: job_started stands only on 200 to 202 of a mutation with a job",
          "[outbound_definition]") {
    const auto bad = Code::RuleOutcomeNotAllowed;
    struct Range {
        std::uint16_t lo, hi;
        bool ok;
    };
    for (const auto& r : {Range{200, 200, true}, Range{201, 201, true}, Range{202, 202, true},
                          Range{200, 202, true}, Range{199, 202, false}, Range{200, 203, false},
                          Range{203, 203, false}, Range{204, 204, false}, Range{100, 100, false},
                          Range{300, 302, false}, Range{400, 400, false}, Range{500, 500, false},
                          Range{200, 299, false}}) {
        auto d = job_start();
        d.rules = {job_started_rule(r.lo, r.hi)};
        INFO(r.lo << "-" << r.hi);
        if (r.ok)
            CHECK(code_of(d) == std::nullopt);
        else
            expect_fault(d, bad, "rules[0]");
    }
    // Conditions on it are as for any rule.
    auto when = job_start();
    when.rules = {OutcomeRule{
        202, 202, std::nullopt, std::nullopt, RuleOutcome::JobStarted, {state_is("queued")}}};
    CHECK(code_of(when) == std::nullopt);
    when.rules[0].when = std::vector(5, state_is("queued"));
    expect_fault(when, Code::ConditionFault, "rules[0].when");

    // Without a job block, on a plain mutation and on a read.
    auto no_job = job_start();
    no_job.job.reset();
    expect_fault(no_job, bad, "rules[0]");
    auto plain = mutation_d();
    plain.rules = {job_started_rule()};
    expect_fault(plain, bad, "rules[0]");
    auto read = read_plain();
    read.rules = {job_started_rule()};
    expect_fault(read, bad, "rules[0]");
    auto poll = job_poll();
    poll.rules = {job_started_rule()};
    expect_fault(poll, bad, "rules[0]");
    // An outcome past the last one is still refused.
    auto past = job_start();
    past.rules = {OutcomeRule{202, 202, std::nullopt, std::nullopt, RuleOutcome::kCount}};
    expect_fault(past, bad, "rules[0]");
}

namespace {

/// A job start whose rules are `extra` and the job_started rule on 202, in both orders.
std::vector<RequestDefinition> job_starts_with(const OutcomeRule& extra) {
    auto first = job_start();
    first.rules = {extra, job_started_rule()};
    auto last = job_start();
    last.rules = {job_started_rule(), extra};
    return {first, last};
}

/// `r` with one condition and no pointer or literal of its own.
OutcomeRule with_when(OutcomeRule r, Condition c) {
    r.when = {std::move(c)};
    return r;
}

/// A rule of `outcome` on `lo` to `hi` that holds these conditions and nothing else.
OutcomeRule when_rule(RuleOutcome outcome, std::uint16_t lo, std::uint16_t hi,
                      std::vector<Condition> when) {
    return OutcomeRule{lo, hi, std::nullopt, std::nullopt, outcome, std::move(when)};
}

} // namespace

TEST_CASE("job: a delivered rule that meets the job start and a rejected rule on 2xx pin a value",
          "[outbound_definition]") {
    const auto bad = Code::RuleOutcomeNotAllowed;
    const OutcomeRule delivered{200, 299, std::nullopt, std::nullopt, RuleOutcome::Delivered};
    const OutcomeRule rejected{200, 299, ptr("/status"), std::nullopt, RuleOutcome::Rejected};
    // Rules that name no value: no condition, a bare pointer, a null literal, `ne`, an ordered
    // comparison, `eq` null and a count.
    const auto refused_delivered = {
        delivered,
        OutcomeRule{200, 299, ptr("/status"), std::nullopt, RuleOutcome::Delivered},
        OutcomeRule{200, 299, ptr("/status"), kNull, RuleOutcome::Delivered},
        with_when(delivered, on("/state", ConditionOp::NotEqual, {std::string{"failed"}})),
        with_when(delivered, on("/n", ConditionOp::Greater, {num(0)})),
        with_when(delivered, on("/n", ConditionOp::LessOrEqual, {num(9)})),
        with_when(delivered, on("/state", ConditionOp::Equal, {kNull})),
        with_when(delivered, count_of_failed(ConditionOp::Equal, {num(0)})),
        with_when(delivered, count_of_failed(ConditionOp::Greater, {num(0)}))};
    std::size_t n = 0;
    for (const auto& rule_under_test : refused_delivered) {
        INFO("delivered form " << n++);
        const auto defs = job_starts_with(rule_under_test);
        expect_fault(defs[0], bad, "rules[0]");
        expect_fault(defs[1], bad, "rules[1]");
    }
    // A delivered rule that only meets 202 is the same, and so is one that meets 201 to 202.
    for (const auto& range : {std::pair{202, 202}, std::pair{201, 202}, std::pair{202, 299}}) {
        INFO(range.first << "-" << range.second);
        const auto defs = job_starts_with(OutcomeRule{
            static_cast<std::uint16_t>(range.first), static_cast<std::uint16_t>(range.second),
            std::nullopt, std::nullopt, RuleOutcome::Delivered});
        expect_fault(defs[0], bad, "rules[0]");
        expect_fault(defs[1], bad, "rules[1]");
    }
    // A job_started rule anywhere in the list counts, and the fault names the delivered rule.
    auto two_starts = job_start();
    two_starts.rules = {job_started_rule(201, 201), delivered, job_started_rule(202, 202)};
    expect_fault(two_starts, bad, "rules[1]");

    // Delivered rules that pin a value the vendor sent are allowed, in both orders.
    const auto allowed_delivered = {
        OutcomeRule{200, 299, ptr("/status"), RuleLiteral{"done"s}, RuleOutcome::Delivered},
        OutcomeRule{200, 299, ptr("/flag"), RuleLiteral{true}, RuleOutcome::Delivered},
        with_when(delivered, state_is("done")),
        with_when(delivered, on("/state", ConditionOp::InSet, {"done"s, "ok"s})),
        // One pinning condition among ones that do not pin is enough.
        when_rule(RuleOutcome::Delivered, 200, 299,
                  {on("/n", ConditionOp::Greater, {num(0)}), state_is("done")}),
        // A delivered rule on 202 with `state eq "done"`.
        when_rule(RuleOutcome::Delivered, 202, 202, {state_is("done")}),
        // A delivered rule that meets no job_started status needs nothing.
        OutcomeRule{200, 200, std::nullopt, std::nullopt, RuleOutcome::Delivered},
        OutcomeRule{200, 201, std::nullopt, std::nullopt, RuleOutcome::Delivered},
        OutcomeRule{203, 299, std::nullopt, std::nullopt, RuleOutcome::Delivered}};
    n = 0;
    for (const auto& rule_under_test : allowed_delivered) {
        INFO("allowed delivered form " << n++);
        for (const auto& d : job_starts_with(rule_under_test))
            CHECK(code_of(d) == std::nullopt);
    }
    // A delivered rule is judged against the job_started ranges of the definition: one on 201
    // alone leaves 200 free, and a delivered rule that reaches 201 is refused.
    auto narrow = job_start();
    narrow.rules = {job_started_rule(201, 201),
                    OutcomeRule{200, 200, std::nullopt, std::nullopt, RuleOutcome::Delivered}};
    CHECK(code_of(narrow) == std::nullopt);
    narrow.rules[1].status_hi = 201;
    expect_fault(narrow, bad, "rules[1]");

    // A rejected rule that meets 200 to 299 pins a value too, whatever the job_started range.
    const auto refused_rejected = {
        rejected,
        OutcomeRule{200, 200, ptr("/status"), std::nullopt, RuleOutcome::Rejected},
        OutcomeRule{200, 299, ptr("/status"), kNull, RuleOutcome::Rejected},
        OutcomeRule{250, 250, ptr("/status"), std::nullopt, RuleOutcome::Rejected},
        with_when(rejected, on("/state", ConditionOp::NotEqual, {std::string{"ok"}})),
        with_when(rejected, on("/n", ConditionOp::Less, {num(3)})),
        with_when(rejected, on("/state", ConditionOp::Equal, {kNull})),
        with_when(rejected, count_of_failed(ConditionOp::Greater, {num(0)}))};
    n = 0;
    for (const auto& rule_under_test : refused_rejected) {
        INFO("rejected form " << n++);
        const auto defs = job_starts_with(rule_under_test);
        expect_fault(defs[0], bad, "rules[0]");
        expect_fault(defs[1], bad, "rules[1]");
    }
    // It is the rejected rule's own range that matters: job_started on 202 alone does not excuse a
    // pointer-only rejection on 200.
    auto only_202 = job_start();
    only_202.rules = {job_started_rule(202, 202),
                      OutcomeRule{200, 200, ptr("/status"), std::nullopt, RuleOutcome::Rejected}};
    expect_fault(only_202, bad, "rules[1]");

    const auto allowed_rejected = {
        OutcomeRule{200, 299, ptr("/status"), RuleLiteral{"error"s}, RuleOutcome::Rejected},
        with_when(rejected, on("/status", ConditionOp::Equal, {std::string{"refused"}})),
        with_when(rejected, on("/code", ConditionOp::InSet, {num(4), num(5)})),
        // A status outside 200 to 299 needs nothing, 422 among them.
        OutcomeRule{422, 422, std::nullopt, std::nullopt, RuleOutcome::Rejected},
        OutcomeRule{400, 400, std::nullopt, std::nullopt, RuleOutcome::Rejected}};
    n = 0;
    for (const auto& rule_under_test : allowed_rejected) {
        INFO("allowed rejected form " << n++);
        for (const auto& d : job_starts_with(rule_under_test))
            CHECK(code_of(d) == std::nullopt);
    }

    // The same rules in a definition with no job are accepted: a delivered rule of 200 to 299
    // needs nothing, and a rejected rule on 2xx needs a pointer.
    auto plain = mutation_d();
    plain.rules = {delivered,
                   OutcomeRule{200, 200, ptr("/status"), std::nullopt, RuleOutcome::Rejected}};
    CHECK(code_of(plain) == std::nullopt);
    plain.rules = {with_when(delivered, on("/state", ConditionOp::NotEqual, {std::string{"x"}})),
                   with_when(rejected, state_is("failed"))};
    CHECK(code_of(plain) == std::nullopt);
    auto no_pointer = mutation_d();
    no_pointer.rules = {OutcomeRule{200, 299, std::nullopt, std::nullopt, RuleOutcome::Rejected}};
    expect_fault(no_pointer, Code::RejectedOn2xxNeedsPointer, "rules[0]");
    // A poll is a read with no job of its own: its delivered rule reads the poll's answer.
    CHECK(code_of(job_poll()) == std::nullopt);
}

TEST_CASE("job: a job reference stands once, as a whole path segment or query value of a GET read",
          "[outbound_definition]") {
    const auto bad = Code::JobRefFault;
    // The two places it may stand, beside constants.
    CHECK(code_of(job_poll()) == std::nullopt);
    auto first = job_poll();
    first.path_segments = {JobRef{}, Constant{"status"}};
    CHECK(code_of(first) == std::nullopt);
    auto query = job_poll();
    query.path_segments = {Constant{"exports"}};
    query.query = {QueryParam{"limit", Constant{"1"}}, QueryParam{"job", JobRef{}}};
    CHECK(code_of(query) == std::nullopt);
    // A read with none is an ordinary read.
    CHECK(code_of(read_plain()) == std::nullopt);

    // Twice: two segments, a segment and a value, two values.
    auto two_segments = job_poll();
    two_segments.path_segments.push_back(JobRef{});
    expect_fault(two_segments, bad, "path_segments[2]");
    auto both = job_poll();
    both.query = {QueryParam{"job", JobRef{}}};
    expect_fault(both, bad, "query[0].value");
    auto two_values = query;
    two_values.query.push_back(QueryParam{"again", JobRef{}});
    expect_fault(two_values, bad, "query[2].value");

    // Never a header part, even beside a good one.
    auto header = job_poll();
    header.headers = {HeaderTemplate{"X-Job", {Constant{"job-"}, JobRef{}}}};
    expect_fault(header, bad, "headers[0].value[1]");

    // Never in a mutation, in a path, a query or a header.
    auto in_path = job_start();
    in_path.path_segments = {Constant{"records"}, JobRef{}};
    expect_fault(in_path, bad, "path_segments[1]");
    auto in_query = job_start();
    in_query.query = {QueryParam{"job", JobRef{}}};
    expect_fault(in_query, bad, "query[0].value");
    auto in_header = job_start();
    in_header.headers = {HeaderTemplate{"X-Job", {JobRef{}}}};
    expect_fault(in_header, bad, "headers[0].value[0]");

    // Never a body leaf, whatever the value beside the key.
    for (const char* leaf : {R"({"x":{"$job_ref":true}})", R"({"x":{"$job_ref":false}})",
                             R"({"x":{"$job_ref":"a"}})", R"({"$job_ref":true})"}) {
        auto body = job_start();
        body.body_template = json::parse(leaf);
        INFO(leaf);
        expect_fault(body, bad, "body_template");
    }

    // A read with a variable, a probe read, and a read that is not a GET.
    auto with_var = job_poll();
    with_var.variables = {string_var("x")};
    with_var.headers = {HeaderTemplate{"X-A", {VariableRef{"x"}}}};
    expect_fault(with_var, bad, "path_segments[1]");
    auto probe = probe_read();
    probe.path_segments.push_back(JobRef{});
    expect_fault(probe, bad, "path_segments[1]");
    auto head = job_poll();
    head.method = HttpMethod::Head;
    expect_fault(head, bad, "path_segments[1]");
    auto head_plain = read_plain();
    head_plain.method = HttpMethod::Head;
    CHECK(code_of(head_plain) == std::nullopt);
}

TEST_CASE("job: is_job_poll is true for a path segment or a query value that holds the reference",
          "[outbound_definition]") {
    CHECK(is_job_poll(job_poll()));
    auto query = job_poll();
    query.path_segments = {Constant{"exports"}};
    query.query = {QueryParam{"job", JobRef{}}};
    CHECK(is_job_poll(query));
    CHECK_FALSE(is_job_poll(read_plain()));
    CHECK_FALSE(is_job_poll(probe_read()));
    CHECK_FALSE(is_job_poll(mutation_d()));
    CHECK_FALSE(is_job_poll(job_start()));
    CHECK_FALSE(is_job_poll(RequestDefinition{}));
    // It says nothing about validity: a header part alone is not a poll, and a poll that holds
    // the reference twice still is one.
    auto header = read_plain();
    header.headers = {HeaderTemplate{"X-Job", {JobRef{}}}};
    CHECK_FALSE(is_job_poll(header));
    auto twice = job_poll();
    twice.path_segments.push_back(JobRef{});
    CHECK(is_job_poll(twice));
    CHECK(code_of(twice) == Code::JobRefFault);
}

TEST_CASE("job: validate_definitions needs the poll to be a member that holds the reference",
          "[outbound_definition]") {
    const auto start = job_start();
    const auto poll = job_poll();

    auto f = validate_definitions(std::vector{start});
    REQUIRE(f.has_value());
    CHECK(f->code == Code::JobFault);
    CHECK(f->where == "job.poll");
    CHECK(f->definition_id == "start_export");
    CHECK(f->index == std::optional<std::size_t>{0});

    // A member of that id with no reference, a probe read, and the start itself.
    auto plain = read_plain();
    plain.id = "poll_export";
    f = validate_definitions(std::vector{start, plain});
    REQUIRE(f.has_value());
    CHECK(f->code == Code::JobFault);
    CHECK(f->index == std::optional<std::size_t>{0});
    auto to_probe = start;
    to_probe.job->poll = "find_record";
    f = validate_definitions(std::vector{to_probe, probe_read()});
    REQUIRE(f.has_value());
    CHECK(f->code == Code::JobFault);
    auto to_self = start;
    to_self.job->poll = to_self.id;
    f = validate_definitions(std::vector{to_self});
    REQUIRE(f.has_value());
    CHECK(f->code == Code::JobFault);
    CHECK(f->where == "job.poll");

    // Two starts may share a poll; the one that names nothing is the fault.
    auto second = start;
    second.id = "start_export_two";
    CHECK_FALSE(validate_definitions(std::vector{start, second, poll}).has_value());
    second.job->poll = "missing";
    f = validate_definitions(std::vector{start, second, poll});
    REQUIRE(f.has_value());
    CHECK(f->definition_id == "start_export_two");
    CHECK(f->index == std::optional<std::size_t>{1});

    // A poll nobody names is allowed, and a job beside a class C member and its probe is too.
    CHECK_FALSE(validate_definitions(std::vector{poll}).has_value());
    CHECK_FALSE(
        validate_definitions(std::vector{mutation_c(), probe_read(), start, poll}).has_value());
    // A member invalid on its own, and a repeated id, are reported before the set rule.
    auto twice = poll;
    twice.path_segments.push_back(JobRef{});
    f = validate_definitions(std::vector{start, twice});
    REQUIRE(f.has_value());
    CHECK(f->code == Code::JobRefFault);
    CHECK(f->index == std::optional<std::size_t>{1});
    f = validate_definitions(std::vector{start, poll, poll});
    REQUIRE(f.has_value());
    CHECK(f->code == Code::DuplicateId);
}

TEST_CASE("job: the lists the poll's rules and the four sets read stay within ten",
          "[outbound_definition]") {
    STATIC_REQUIRE(kMaxConditionListsPerDefinition == 10);
    const auto set_lists = [](const RequestDefinition& d) {
        std::size_t n = 0;
        for (const auto& s : kJobSets) {
            for (const auto& c : (*d.job).*s.set)
                n += c.count.has_value() ? 1 : 0;
        }
        return n;
    };
    for (std::size_t in_sets = 0; in_sets <= 10; ++in_sets) {
        const auto start = start_reading(in_sets);
        REQUIRE(set_lists(start) == in_sets);
        for (std::size_t in_poll :
             {std::size_t{0}, std::size_t{1}, std::size_t{4}, std::size_t{10}}) {
            const auto poll = poll_reading(in_poll);
            INFO("sets " << in_sets << " poll " << in_poll);
            REQUIRE(code_of(poll) == std::nullopt);
            const auto f = validate_definitions(std::vector{start, poll});
            if (in_sets + in_poll <= kMaxConditionListsPerDefinition) {
                CHECK_FALSE(f.has_value());
            } else {
                REQUIRE(f.has_value());
                CHECK(f->code == Code::ConditionFault);
                CHECK(f->where == "job");
                CHECK(f->definition_id == "start_export");
                CHECK(f->index == std::optional<std::size_t>{0});
            }
        }
    }
    // A condition on a pointer reads no list, so any number of them stand.
    auto pointers = job_start();
    for (const auto& s : kJobSets)
        (*pointers.job).*s.set = std::vector(4, state_is("x"));
    auto busy_poll = poll_reading(10);
    CHECK_FALSE(validate_definitions(std::vector{pointers, busy_poll}).has_value());
}

TEST_CASE("job: the fault codes have their own stable names", "[outbound_definition]") {
    CHECK(definition_fault_name(Code::JobFault) == "job_fault");
    CHECK(definition_fault_name(Code::JobRefFault) == "job_ref_fault");
    CHECK(Code::JobRefFault < Code::Unimplemented);
    CHECK(Code::JobFault < Code::JobRefFault);
    CHECK(Code::ConditionFault < Code::JobFault);
}
