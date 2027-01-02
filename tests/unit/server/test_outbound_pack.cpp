/**
 * test_outbound_pack.cpp -- PR 1.2 (outbound REST engine): pack format v1 (outbound_pack.hpp). A
 * pack is one JSON document of request definitions plus, for class ReceiverDedup, an evidence
 * note. The parser is strict: every key is listed, every required key must be there, every value
 * has one type and one range, and the definitions then pass validate_definitions. Any fault
 * refuses the whole pack; load_packs refuses the whole set.
 *
 * Fixtures are inline and neutral. Expected fault codes are written out, never derived from the
 * parser. Pure: no I/O, no network.
 */
#include "outbound_pack.hpp"

#include "bundled_content.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

using namespace yuzu::server::outbound;
using Fault = PackFaultCode;
using Def = DefinitionFaultCode;
using nlohmann::json;
using namespace std::string_literals;

namespace {

const char* const kExample = R"json({
  "pack_format": 1, "registry_version": 6, "name": "example_api", "version": 1,
  "evidence": {"receiver_dedup": {"source": "vendor_documentation",
      "reference": "Example API guide, section 4", "note": "One effect per key for 24 hours."}},
  "definitions": [{
    "id": "create_record", "effect": "mutation", "method": "post",
    "path_segments": ["api", "records"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": {"title": {"$var": "title"}},
    "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"},
              {"status_lo": 400, "status_hi": 401, "outcome": "rejected"}],
    "extraction": [{"name": "ref", "source": "json_pointer", "pointer": "/id", "is_reference": true}],
    "guarantee": {"class": "receiver_dedup", "carrier": "header", "header": "Idempotency-Key",
                  "scope": "account", "same_key_diff": "refused", "window_seconds": 86400}
  }]
})json";

/// Three definitions that use every part of the model: both carriers, both extraction sources,
/// every variable type, a null literal, every other literal type and a rule with no literal.
const char* const kFull = R"json({
  "pack_format": 1, "registry_version": 6, "name": "full_api", "version": 7,
  "evidence": {"receiver_dedup": {"source": "recorded_test", "reference": "run 1",
      "note": "Replayed twice, one record."}},
  "definitions": [
   {"id": "create_record", "effect": "mutation", "method": "post", "repeat_safe": false,
    "path_segments": ["api", "records", {"$var": "region"}],
    "query": [{"name": "dry_run", "value": {"$var": "flag"}}, {"name": "v", "value": "2"}],
    "headers": [{"name": "X-Tenant", "value": ["t-", {"$var": "count"}]},
                {"name": "X-Empty", "value": []}],
    "variables": [
      {"name": "region", "type": "string", "data_class": "operational", "max_len": 32},
      {"name": "flag", "type": "boolean", "data_class": "operational"},
      {"name": "count", "type": "integer", "data_class": "operational", "min": -5, "max": 9},
      {"name": "title", "type": "string", "data_class": "personal", "max_len": 200}],
    "body_template": {"title": {"$var": "title"}, "n": 3},
    "rules": [
      {"status_lo": 200, "status_hi": 201, "pointer": "/state", "literal": "ok", "outcome": "delivered"},
      {"status_lo": 202, "status_hi": 202, "pointer": "/n", "literal": -7, "outcome": "delivered"},
      {"status_lo": 203, "status_hi": 203, "pointer": "/b", "literal": false, "outcome": "delivered"},
      {"status_lo": 204, "status_hi": 204, "pointer": "/e", "literal": null, "outcome": "delivered"},
      {"status_lo": 422, "status_hi": 422, "outcome": "rejected"}],
    "not_processed": [404, 410],
    "extraction": [
      {"name": "ref", "source": "json_pointer", "pointer": "/id", "is_reference": true},
      {"name": "where", "source": "response_header", "header": "Location"}],
    "guarantee": {"class": "receiver_dedup", "carrier": "header", "header": "Idempotency-Key",
                  "scope": "credential", "same_key_diff": "returns_original",
                  "window_seconds": 3600}},
   {"id": "create_keyed", "effect": "mutation", "method": "put",
    "path_segments": ["api", {"$wire_key": true}],
    "body_template": {"ref": {"$wire_key": true}},
    "guarantee": {"class": "receiver_dedup", "carrier": "body_pointer", "body_pointer": "/ref",
                  "scope": "endpoint", "same_key_diff": "undocumented", "window_seconds": 1}},
   {"id": "get_record", "effect": "read", "method": "get",
    "path_segments": ["api", "records", {"$var": "id"}],
    "variables": [{"name": "id", "type": "string", "data_class": "operational", "max_len": 64}]}
  ]
})json";

/// A class ProbeReconcile mutation and the read that finds its record, in the spelling the format
/// documents. The mutation carries its key in the body once, at the declared pointer.
const char* const kProbe = R"json({
  "pack_format": 1, "registry_version": 6, "name": "probe_api", "version": 2,
  "definitions": [
   {"id": "create_ticket", "effect": "mutation", "method": "post",
    "path_segments": ["records"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 64}],
    "body_template": {"ref": {"$wire_key": true}, "title": {"$var": "title"}},
    "guarantee": {"class": "probe_reconcile", "body_pointer": "/ref", "probe": "find_record",
                  "settle_delay_seconds": 30, "on_absent": "hold"}},
   {"id": "find_record", "effect": "read", "method": "get", "path_segments": ["records"],
    "query": [{"name": "filter", "value": {"$key_filter": "ref"}}, {"name": "limit", "value": "2"}],
    "matches": {"result_pointer": "/result", "key_pointer": "/ref", "reference_pointer": "/id"}}
  ]
})json";

/// A mutation that only starts a job and the read that asks about it, in the spelling the format
/// documents. The reference sits at /job/id of the start answer and goes into one path segment.
const char* const kJob = R"json({
  "pack_format": 1, "registry_version": 8, "name": "job_api", "version": 3,
  "definitions": [
   {"id": "start_job", "effect": "mutation", "method": "post",
    "path_segments": ["jobs"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 64}],
    "body_template": {"title": {"$var": "title"}},
    "rules": [{"status_lo": 202, "status_hi": 202, "outcome": "job_started"},
              {"status_lo": 422, "status_hi": 422, "outcome": "rejected"}],
    "guarantee": {"class": "none"},
    "job": {"reference": "/job/id", "poll": "read_job", "interval_seconds": 30,
            "max_wait_seconds": 3600, "failed_has_no_effect": true,
            "succeeded": [{"pointer": "/state", "op": "eq", "value": "done"}],
            "partial": [{"pointer": "/state", "op": "eq", "value": "done_with_errors"}],
            "failed": [{"pointer": "/state", "op": "in", "values": ["failed", "cancelled"]}],
            "running": [{"pointer": "/state", "op": "in", "values": ["queued", "running"]}]}},
   {"id": "read_job", "effect": "read", "method": "get",
    "path_segments": ["jobs", {"$job_ref": true}, "state"]}
  ]
})json";

/// A copy of the job example on the pack format page, word for word: the page and this copy are
/// kept the same by hand, as no test reads the page.
const char* const kDocJob = R"json({
  "pack_format": 1, "registry_version": 8, "name": "example_job_api", "version": 1,
  "definitions": [{
    "id": "start_export", "effect": "mutation", "method": "post",
    "path_segments": ["exports"],
    "rules": [{"status_lo": 202, "status_hi": 202, "outcome": "job_started"},
              {"status_lo": 400, "status_hi": 401, "outcome": "rejected"}],
    "guarantee": {"class": "none"},
    "job": {"reference": "/job/id", "poll": "check_export",
            "interval_seconds": 30, "max_wait_seconds": 3600,
            "succeeded": [{"pointer": "/state", "op": "eq", "value": "done"}],
            "partial": [{"pointer": "/state", "op": "eq", "value": "done_with_errors"}],
            "failed": [{"pointer": "/state", "op": "eq", "value": "failed"}],
            "running": [{"pointer": "/state", "op": "in", "values": ["queued", "running"]}]}
  }, {
    "id": "check_export", "effect": "read", "method": "get",
    "path_segments": ["exports", {"$job_ref": true}]
  }]
})json";

const char* const kMinimal =
    R"json({"pack_format":1,"registry_version":6,"name":"tiny","version":1,
  "definitions":[{"id":"ping","effect":"read","method":"get"}]})json";

json example() {
    return json::parse(kExample);
}
json full() {
    return json::parse(kFull);
}
json minimal() {
    return json::parse(kMinimal);
}
json probe() {
    return json::parse(kProbe);
}
json job_pack() {
    return json::parse(kJob);
}
json doc_job_pack() {
    return json::parse(kDocJob);
}

/// The first definition of a pack.
json& def0(json& j) {
    return j["definitions"][0];
}
/// The second definition of a pack: the check request of `probe()`.
json& def1(json& j) {
    return j["definitions"][1];
}

std::expected<Pack, PackFault> parse(const json& j) {
    return parse_pack(j.dump());
}

/// The fault of a pack that must be refused; fails the test when it is accepted.
PackFault fault_of(const std::string& text) {
    const auto r = parse_pack(text);
    REQUIRE_FALSE(r.has_value());
    return r.error();
}
PackFault fault_of(const json& j) {
    return fault_of(j.dump());
}

struct Row {
    const char* label;
    std::function<void(json&)> edit;
    Fault code;
    const char* where = nullptr; ///< nullptr: not checked
};

void run(const std::vector<Row>& rows, const std::function<json()>& base) {
    for (const auto& row : rows) {
        json j = base();
        row.edit(j);
        INFO(row.label);
        const auto f = fault_of(j);
        CHECK(pack_fault_name(f.code) == pack_fault_name(row.code));
        if (row.where != nullptr)
            CHECK(f.where == row.where);
    }
}

void expect_ok(const json& j) {
    const auto r = parse(j);
    if (!r.has_value()) {
        INFO("fault " << pack_fault_name(r.error().code) << " at " << r.error().where);
        CHECK(r.has_value());
    } else {
        CHECK(r.has_value());
    }
}

json nested_array(int depth) {
    json j = 1;
    for (int i = 0; i < depth; ++i)
        j = json::array({j});
    return j;
}

/// A minimal pack with `n` read definitions.
json pack_of(int n) {
    json j = minimal();
    j["definitions"] = json::array();
    for (int i = 0; i < n; ++i)
        j["definitions"].push_back(
            json{{"id", "r" + std::to_string(i)}, {"effect", "read"}, {"method", "get"}});
    return j;
}

} // namespace

// ---------------------------------------------------------------------------------------------
// What parses
// ---------------------------------------------------------------------------------------------

TEST_CASE("T-PACK the example pack parses and every field maps to the model", "[outbound_pack]") {
    {
        const auto r = parse_pack(kExample);
        REQUIRE(r.has_value());
        CHECK(r->name() == "example_api");
        CHECK(r->version() == 1);
        REQUIRE(r->definitions().size() == 1);
        const auto& e = r->receiver_dedup_evidence();
        REQUIRE(e.has_value());
        CHECK(e->source == EvidenceSource::VendorDocumentation);
        CHECK(e->reference == "Example API guide, section 4");
        CHECK(e->note == "One effect per key for 24 hours.");
    }
    const auto r = parse_pack(kFull);
    REQUIRE(r.has_value());
    CHECK(r->name() == "full_api");
    CHECK(r->version() == 7);
    CHECK(r->receiver_dedup_evidence()->source == EvidenceSource::RecordedTest);
    REQUIRE(r->definitions().size() == 3);

    const auto& c = r->definitions()[0];
    CHECK(c.id == "create_record");
    CHECK(c.effect == Effect::Mutation);
    CHECK(c.method == HttpMethod::Post);
    CHECK_FALSE(c.repeat_safe);
    REQUIRE(c.path_segments.size() == 3);
    CHECK(std::get<Constant>(c.path_segments[0]).text == "api");
    CHECK(std::get<VariableRef>(c.path_segments[2]).name == "region");
    REQUIRE(c.query.size() == 2);
    CHECK(c.query[0].name == "dry_run");
    CHECK(std::get<VariableRef>(c.query[0].value).name == "flag");
    CHECK(std::get<Constant>(c.query[1].value).text == "2");
    REQUIRE(c.headers.size() == 2);
    CHECK(c.headers[0].name == "X-Tenant");
    REQUIRE(c.headers[0].value.size() == 2);
    CHECK(std::get<Constant>(c.headers[0].value[0]).text == "t-");
    CHECK(std::get<VariableRef>(c.headers[0].value[1]).name == "count");
    CHECK(c.headers[1].value.empty());
    REQUIRE(c.variables.size() == 4);
    CHECK(c.variables[0].type == VariableType::String);
    CHECK(c.variables[0].max_len == 32);
    CHECK(c.variables[1].type == VariableType::Boolean);
    CHECK(c.variables[2].type == VariableType::Integer);
    CHECK(c.variables[2].min == -5);
    CHECK(c.variables[2].max == 9);
    CHECK(c.variables[3].data_class == DataClass::Personal);
    CHECK(c.body_template == json::parse(R"({"title":{"$var":"title"},"n":3})"));
    REQUIRE(c.rules.size() == 5);
    CHECK(c.rules[0].status_lo == 200);
    CHECK(c.rules[0].status_hi == 201);
    REQUIRE(c.rules[0].pointer.has_value());
    CHECK(c.rules[0].pointer->text == "/state");
    CHECK(std::get<std::string>(*c.rules[0].literal) == "ok");
    CHECK(std::get<std::int64_t>(*c.rules[1].literal) == -7);
    CHECK(std::get<bool>(*c.rules[2].literal) == false);
    REQUIRE(c.rules[3].literal.has_value()); // the null literal is a literal
    CHECK(std::holds_alternative<std::monostate>(*c.rules[3].literal));
    CHECK_FALSE(c.rules[4].literal.has_value()); // an absent literal is none
    CHECK_FALSE(c.rules[4].pointer.has_value());
    CHECK(c.rules[4].outcome == RuleOutcome::Rejected);
    CHECK(c.not_processed == std::vector<std::uint16_t>{404, 410});
    REQUIRE(c.extraction.size() == 2);
    CHECK(c.extraction[0].name == "ref");
    CHECK(c.extraction[0].source == ExtractionSource::JsonPointer);
    CHECK(c.extraction[0].pointer->text == "/id");
    CHECK(c.extraction[0].is_reference);
    CHECK(c.extraction[1].source == ExtractionSource::ResponseHeader);
    CHECK(c.extraction[1].header == "Location");
    CHECK_FALSE(c.extraction[1].is_reference);
    const auto& h = std::get<ReceiverDedupDecl>(*c.guarantee);
    CHECK(h.carrier == KeyCarrier::Header);
    CHECK(h.header == "Idempotency-Key");
    CHECK_FALSE(h.body_pointer.has_value());
    CHECK(h.scope == DedupScope::Credential);
    CHECK(h.same_key_diff == SameKeyDifferentPayload::ReturnsOriginal);
    CHECK(h.window == std::chrono::seconds{3600});

    const auto& k = r->definitions()[1];
    CHECK(k.method == HttpMethod::Put);
    CHECK(std::holds_alternative<WireKeyRef>(k.path_segments[1]));
    const auto& b = std::get<ReceiverDedupDecl>(*k.guarantee);
    CHECK(b.carrier == KeyCarrier::BodyPointer);
    REQUIRE(b.body_pointer.has_value());
    CHECK(b.body_pointer->text == "/ref");
    CHECK(b.scope == DedupScope::Endpoint);
    CHECK(b.same_key_diff == SameKeyDifferentPayload::Undocumented);
    CHECK(b.window == std::chrono::seconds{1});

    const auto& g = r->definitions()[2];
    CHECK(g.effect == Effect::Read);
    CHECK(g.method == HttpMethod::Get);
    CHECK_FALSE(g.guarantee.has_value());
    CHECK_FALSE(g.body_template.has_value());
}

TEST_CASE("T-PACK minimal pack: one read definition, no evidence, optional keys absent",
          "[outbound_pack]") {
    const auto r = parse_pack(kMinimal);
    REQUIRE(r.has_value());
    CHECK(r->name() == "tiny");
    CHECK_FALSE(r->receiver_dedup_evidence().has_value());
    REQUIRE(r->definitions().size() == 1);
    const auto& d = r->definitions()[0];
    CHECK_FALSE(d.repeat_safe);
    CHECK(d.path_segments.empty());
    CHECK(d.query.empty());
    CHECK(d.headers.empty());
    CHECK_FALSE(d.body_template.has_value());
    CHECK(d.variables.empty());
    CHECK(d.rules.empty());
    CHECK(d.not_processed.empty());
    CHECK(d.extraction.empty());
    CHECK_FALSE(d.guarantee.has_value());
}

// ---------------------------------------------------------------------------------------------
// Unknown, missing and wrong-typed keys
// ---------------------------------------------------------------------------------------------

TEST_CASE("T-PACK unknown key refused in every object", "[outbound_pack]") {
    run(
        {
            {"root", [](json& j) { j["extra"] = 1; }, Fault::UnknownKey, ""},
            {"definition", [](json& j) { def0(j)["extra"] = 1; }, Fault::UnknownKey,
             "definitions[0]"},
            {"query entry", [](json& j) { def0(j)["query"][0]["extra"] = 1; }, Fault::UnknownKey,
             "definitions[0].query[0]"},
            {"header entry", [](json& j) { def0(j)["headers"][0]["extra"] = 1; }, Fault::UnknownKey,
             "definitions[0].headers[0]"},
            {"part object, a second key", [](json& j) { def0(j)["path_segments"][2]["extra"] = 1; },
             Fault::BadPart, "definitions[0].path_segments[2]"},
            {"part object, one unknown key",
             [](json& j) {
                 def0(j)["path_segments"][2] = json{{"$extra", "a"}};
             },
             Fault::BadPart, "definitions[0].path_segments[2]"},
            {"variable", [](json& j) { def0(j)["variables"][0]["extra"] = 1; }, Fault::UnknownKey,
             "definitions[0].variables[0]"},
            {"a length bound on a boolean", [](json& j) { def0(j)["variables"][1]["max_len"] = 1; },
             Fault::UnknownKey, "definitions[0].variables[1]"},
            {"a range bound on a string", [](json& j) { def0(j)["variables"][0]["min"] = 1; },
             Fault::UnknownKey, "definitions[0].variables[0]"},
            {"a length bound on an integer",
             [](json& j) { def0(j)["variables"][2]["max_len"] = 1; }, Fault::UnknownKey,
             "definitions[0].variables[2]"},
            {"rule", [](json& j) { def0(j)["rules"][0]["extra"] = 1; }, Fault::UnknownKey,
             "definitions[0].rules[0]"},
            {"extraction", [](json& j) { def0(j)["extraction"][0]["extra"] = 1; },
             Fault::UnknownKey, "definitions[0].extraction[0]"},
            {"a header key on a pointer extraction",
             [](json& j) { def0(j)["extraction"][0]["header"] = "Location"; }, Fault::UnknownKey,
             "definitions[0].extraction[0]"},
            {"a pointer key on a header extraction",
             [](json& j) { def0(j)["extraction"][1]["pointer"] = "/a"; }, Fault::UnknownKey,
             "definitions[0].extraction[1]"},
            {"guarantee", [](json& j) { def0(j)["guarantee"]["extra"] = 1; }, Fault::UnknownKey,
             "definitions[0].guarantee"},
            {"a body pointer on a header carrier",
             [](json& j) { def0(j)["guarantee"]["body_pointer"] = "/a"; }, Fault::UnknownKey,
             "definitions[0].guarantee"},
            {"a header on a body carrier",
             [](json& j) { j["definitions"][1]["guarantee"]["header"] = "X-K"; }, Fault::UnknownKey,
             "definitions[1].guarantee"},
            {"a carrier on class none",
             [](json& j) {
                 def0(j)["guarantee"] = {{"class", "none"}, {"carrier", "header"}};
             },
             Fault::UnknownKey, "definitions[0].guarantee"},
            {"evidence", [](json& j) { j["evidence"]["unique_key"] = json::object(); },
             Fault::UnknownKey, "evidence"},
            {"note", [](json& j) { j["evidence"]["receiver_dedup"]["extra"] = 1; },
             Fault::UnknownKey, "evidence.receiver_dedup"},
        },
        full);
}

TEST_CASE("T-PACK missing required key refused, one row per key", "[outbound_pack]") {
    const auto erase = [](const json::json_pointer& at, const char* key) {
        return [at, key](json& j) {
            j.at(at).erase(key);
        };
    };
    using P = json::json_pointer;
    const P root{""};
    const P d{"/definitions/0"};
    run(
        {
            {"pack_format", erase(root, "pack_format"), Fault::MissingKey, "pack_format"},
            {"registry_version", erase(root, "registry_version"), Fault::MissingKey,
             "registry_version"},
            {"name", erase(root, "name"), Fault::MissingKey, "name"},
            {"version", erase(root, "version"), Fault::MissingKey, "version"},
            {"definitions", erase(root, "definitions"), Fault::MissingKey, "definitions"},
            {"id", erase(d, "id"), Fault::MissingKey, "definitions[0].id"},
            {"effect", erase(d, "effect"), Fault::MissingKey, "definitions[0].effect"},
            {"method", erase(d, "method"), Fault::MissingKey, "definitions[0].method"},
            {"query name", erase(P{"/definitions/0/query/0"}, "name"), Fault::MissingKey,
             "definitions[0].query[0].name"},
            {"query value", erase(P{"/definitions/0/query/0"}, "value"), Fault::MissingKey,
             "definitions[0].query[0].value"},
            {"header name", erase(P{"/definitions/0/headers/0"}, "name"), Fault::MissingKey,
             "definitions[0].headers[0].name"},
            {"header value", erase(P{"/definitions/0/headers/0"}, "value"), Fault::MissingKey,
             "definitions[0].headers[0].value"},
            {"variable name", erase(P{"/definitions/0/variables/0"}, "name"), Fault::MissingKey,
             "definitions[0].variables[0].name"},
            {"variable type", erase(P{"/definitions/0/variables/0"}, "type"), Fault::MissingKey,
             "definitions[0].variables[0].type"},
            {"variable data_class", erase(P{"/definitions/0/variables/0"}, "data_class"),
             Fault::MissingKey, "definitions[0].variables[0].data_class"},
            {"string max_len", erase(P{"/definitions/0/variables/0"}, "max_len"), Fault::MissingKey,
             "definitions[0].variables[0].max_len"},
            {"integer min", erase(P{"/definitions/0/variables/2"}, "min"), Fault::MissingKey,
             "definitions[0].variables[2].min"},
            {"integer max", erase(P{"/definitions/0/variables/2"}, "max"), Fault::MissingKey,
             "definitions[0].variables[2].max"},
            {"status_lo", erase(P{"/definitions/0/rules/0"}, "status_lo"), Fault::MissingKey,
             "definitions[0].rules[0].status_lo"},
            {"status_hi", erase(P{"/definitions/0/rules/0"}, "status_hi"), Fault::MissingKey,
             "definitions[0].rules[0].status_hi"},
            {"outcome", erase(P{"/definitions/0/rules/0"}, "outcome"), Fault::MissingKey,
             "definitions[0].rules[0].outcome"},
            {"extraction name", erase(P{"/definitions/0/extraction/0"}, "name"), Fault::MissingKey,
             "definitions[0].extraction[0].name"},
            {"extraction source", erase(P{"/definitions/0/extraction/0"}, "source"),
             Fault::MissingKey, "definitions[0].extraction[0].source"},
            {"extraction pointer", erase(P{"/definitions/0/extraction/0"}, "pointer"),
             Fault::MissingKey, "definitions[0].extraction[0].pointer"},
            {"extraction header", erase(P{"/definitions/0/extraction/1"}, "header"),
             Fault::MissingKey, "definitions[0].extraction[1].header"},
            {"class", erase(P{"/definitions/0/guarantee"}, "class"), Fault::MissingKey,
             "definitions[0].guarantee.class"},
            {"carrier", erase(P{"/definitions/0/guarantee"}, "carrier"), Fault::MissingKey,
             "definitions[0].guarantee.carrier"},
            {"scope", erase(P{"/definitions/0/guarantee"}, "scope"), Fault::MissingKey,
             "definitions[0].guarantee.scope"},
            {"same_key_diff", erase(P{"/definitions/0/guarantee"}, "same_key_diff"),
             Fault::MissingKey, "definitions[0].guarantee.same_key_diff"},
            {"window_seconds", erase(P{"/definitions/0/guarantee"}, "window_seconds"),
             Fault::MissingKey, "definitions[0].guarantee.window_seconds"},
            {"carrier header", erase(P{"/definitions/0/guarantee"}, "header"), Fault::MissingKey,
             "definitions[0].guarantee.header"},
            {"body pointer", erase(P{"/definitions/1/guarantee"}, "body_pointer"),
             Fault::MissingKey, "definitions[1].guarantee.body_pointer"},
            {"note source", erase(P{"/evidence/receiver_dedup"}, "source"), Fault::MissingKey,
             "evidence.receiver_dedup.source"},
            {"note reference", erase(P{"/evidence/receiver_dedup"}, "reference"), Fault::MissingKey,
             "evidence.receiver_dedup.reference"},
            {"note text", erase(P{"/evidence/receiver_dedup"}, "note"), Fault::MissingKey,
             "evidence.receiver_dedup.note"},
        },
        full);
}

TEST_CASE("T-PACK wrong type refused", "[outbound_pack]") {
    const auto set = [](const char* at, json v) {
        return [at, v = std::move(v)](json& j) {
            j[json::json_pointer{at}] = v;
        };
    };
    run(
        {
            {"float version", set("/version", 1.5), Fault::WrongType, "version"},
            {"float pack_format", set("/pack_format", 1.0), Fault::WrongType, "pack_format"},
            {"float status", set("/definitions/0/rules/0/status_lo", 200.0), Fault::WrongType},
            {"float literal", set("/definitions/0/rules/0/literal", 1.5), Fault::WrongType},
            {"object literal", set("/definitions/0/rules/0/literal", json::object()),
             Fault::WrongType},
            {"string boolean", set("/definitions/0/repeat_safe", "true"), Fault::WrongType},
            {"string is_reference", set("/definitions/0/extraction/0/is_reference", "true"),
             Fault::WrongType},
            {"number id", set("/definitions/0/id", 1), Fault::WrongType},
            {"name number", set("/name", 3), Fault::WrongType},
            {"evidence array", set("/evidence", json::array()), Fault::WrongType, "evidence"},
            {"definitions object", set("/definitions", json::object()), Fault::WrongType,
             "definitions"},
            {"definition string", set("/definitions/0", "a"), Fault::WrongType, "definitions[0]"},
            {"query object", set("/definitions/0/query", json::object()), Fault::WrongType},
            {"query entry string", set("/definitions/0/query/0", "a"), Fault::WrongType},
            {"header value string", set("/definitions/0/headers/0/value", "a"), Fault::WrongType},
            {"not_processed string", set("/definitions/0/not_processed/0", "404"),
             Fault::WrongType},
            {"rule array", set("/definitions/0/rules/0", json::array()), Fault::WrongType},
            {"note number", set("/evidence/receiver_dedup/note", 1), Fault::WrongType},
            {"root null body", set("/definitions/0/body_template", nullptr), Fault::WrongType,
             "definitions[0].body_template"},
            {"null pack_format", set("/pack_format", nullptr), Fault::WrongType},
            {"null registry_version", set("/registry_version", nullptr), Fault::WrongType},
            {"null name", set("/name", nullptr), Fault::WrongType},
            {"null version", set("/version", nullptr), Fault::WrongType},
            {"null evidence", set("/evidence", nullptr), Fault::WrongType},
            {"null definitions", set("/definitions", nullptr), Fault::WrongType},
            {"null id", set("/definitions/0/id", nullptr), Fault::WrongType},
            {"null effect", set("/definitions/0/effect", nullptr), Fault::WrongType},
            {"null path", set("/definitions/0/path_segments", nullptr), Fault::WrongType},
            {"null rules", set("/definitions/0/rules", nullptr), Fault::WrongType},
            {"null pointer", set("/definitions/0/rules/0/pointer", nullptr), Fault::WrongType},
            {"null guarantee", set("/definitions/0/guarantee", nullptr), Fault::WrongType},
            {"null window", set("/definitions/0/guarantee/window_seconds", nullptr),
             Fault::WrongType},
        },
        full);
    for (const char* text : {"[1]", "1", "\"a\"", "null", "true"}) {
        INFO(text);
        const auto f = fault_of(std::string{text});
        CHECK(f.code == Fault::WrongType);
        CHECK(f.where.empty());
    }
}

TEST_CASE("T-PACK integer ranges", "[outbound_pack]") {
    const auto set = [](const char* at, json v) {
        return [at, v = std::move(v)](json& j) {
            j[json::json_pointer{at}] = v;
        };
    };
    run(
        {
            {"status_lo 65536", set("/definitions/0/rules/0/status_lo", 65536), Fault::BadNumber,
             "definitions[0].rules[0].status_lo"},
            {"status_hi -1", set("/definitions/0/rules/0/status_hi", -1), Fault::BadNumber},
            {"not_processed 65536", set("/definitions/0/not_processed/0", 65536), Fault::BadNumber},
            {"negative max_len", set("/definitions/0/variables/0/max_len", -1), Fault::BadNumber,
             "definitions[0].variables[0].max_len"},
            {"min above int64", set("/definitions/0/variables/2/min", UINT64_MAX),
             Fault::BadNumber},
            {"max above int64", set("/definitions/0/variables/2/max", UINT64_MAX),
             Fault::BadNumber},
            {"literal above int64", set("/definitions/0/rules/1/literal", UINT64_MAX),
             Fault::BadNumber, "definitions[0].rules[1].literal"},
            {"window above int64", set("/definitions/0/guarantee/window_seconds", UINT64_MAX),
             Fault::BadNumber},
            {"version 0", set("/version", 0), Fault::BadNumber, "version"},
            {"version -1", set("/version", -1), Fault::BadNumber},
            {"version 2^32", set("/version", 4294967296ULL), Fault::BadNumber},
        },
        full);
    auto j = full();
    j["version"] = 4294967295ULL;
    expect_ok(j);
    // A window the parser can hold and the validator refuses.
    j = full();
    def0(j)["guarantee"]["window_seconds"] = -1;
    const auto f = fault_of(j);
    CHECK(f.code == Fault::Definition);
    CHECK(f.definition == Def::BoundOutOfRange);
}

TEST_CASE("T-PACK enumerator spellings", "[outbound_pack]") {
    // Every spelling the registry has, where a pack can write it, in a pack that must parse.
    for (std::size_t i = 0; i < static_cast<std::size_t>(HttpMethod::kCount); ++i) {
        const auto m = static_cast<HttpMethod>(i);
        const bool read = m == HttpMethod::Get || m == HttpMethod::Head;
        auto j = minimal();
        def0(j)["method"] = name(m);
        def0(j)["effect"] = name(read ? Effect::Read : Effect::Mutation);
        if (!read)
            def0(j)["repeat_safe"] = true;
        INFO(name(m));
        expect_ok(j);
    }
    for (std::size_t i = 0; i < static_cast<std::size_t>(VariableType::kCount); ++i) {
        const auto t = static_cast<VariableType>(i);
        json v{{"name", "x"}, {"type", name(t)}, {"data_class", "operational"}};
        if (t == VariableType::String)
            v["max_len"] = 8;
        if (t == VariableType::Integer) {
            v["min"] = 0;
            v["max"] = 1;
        }
        auto j = minimal();
        def0(j)["variables"] = json::array({v});
        def0(j)["path_segments"] = json::array({json{{"$var", "x"}}});
        INFO(name(t));
        expect_ok(j);
    }
    for (std::size_t i = 0; i < static_cast<std::size_t>(DataClass::kCount); ++i) {
        auto j = full();
        def0(j)["variables"][3]["data_class"] = name(static_cast<DataClass>(i));
        expect_ok(j);
    }
    const std::pair<RuleOutcome, int> outcomes[] = {
        {RuleOutcome::Delivered, 200},  {RuleOutcome::Rejected, 400},
        {RuleOutcome::AuthFailed, 401}, {RuleOutcome::Throttled, 429},
        {RuleOutcome::Ambiguous, 500},  {RuleOutcome::EffectAssumed, 302},
        {RuleOutcome::JobStarted, 202}};
    static_assert(std::size(outcomes) == static_cast<std::size_t>(RuleOutcome::kCount));
    for (const auto& [o, status] : outcomes) {
        // `job_started` stands only in a definition that has a `job` block.
        auto j = o == RuleOutcome::JobStarted ? job_pack() : full();
        def0(j)["rules"] =
            json::array({json{{"status_lo", status}, {"status_hi", status}, {"outcome", name(o)}}});
        INFO(name(o));
        expect_ok(j);
    }
    for (std::size_t i = 0; i < static_cast<std::size_t>(DedupScope::kCount); ++i) {
        auto j = full();
        def0(j)["guarantee"]["scope"] = name(static_cast<DedupScope>(i));
        expect_ok(j);
    }
    for (std::size_t i = 0; i < static_cast<std::size_t>(SameKeyDifferentPayload::kCount); ++i) {
        auto j = full();
        def0(j)["guarantee"]["same_key_diff"] = name(static_cast<SameKeyDifferentPayload>(i));
        expect_ok(j);
    }
    // Wrong case, "unknown" and an empty string are refused at every enum key.
    const char* const places[] = {
        "/definitions/0/effect",           "/definitions/0/method",
        "/definitions/0/variables/0/type", "/definitions/0/variables/0/data_class",
        "/definitions/0/rules/0/outcome",  "/definitions/0/extraction/0/source",
        "/definitions/0/guarantee/class",  "/definitions/0/guarantee/carrier",
        "/definitions/0/guarantee/scope",  "/definitions/0/guarantee/same_key_diff",
        "/evidence/receiver_dedup/source"};
    for (const char* at : places) {
        for (const char* bad : {"Read", "unknown", "kCount", ""}) {
            auto j = full();
            j[json::json_pointer{at}] = bad;
            INFO(at << " = " << bad);
            CHECK(fault_of(j).code == Fault::UnknownName);
        }
    }
    auto j = full();
    def0(j)["method"] = "GET";
    CHECK(fault_of(j).code == Fault::UnknownName);
}

TEST_CASE("T-PACK template parts", "[outbound_pack]") {
    for (const auto& [part, label] : std::vector<std::pair<json, const char*>>{
             {json("a"), "string"}, {json{{"$var", "region"}}, "$var"}}) {
        auto j = full();
        def0(j)["path_segments"][0] = part;
        INFO(label);
        expect_ok(j);
    }
    const std::vector<std::pair<json, const char*>> bad = {
        {json{{"$wire_key", false}}, "$wire_key false"},
        {json{{"$wire_key", "true"}}, "$wire_key a string"},
        {json{{"$var", 1}}, "$var a number"},
        {json{{"$var", "region"}, {"b", 1}}, "two keys"},
        {json::object(), "no key"},
        {json(5), "a number"},
        {json(true), "a boolean"},
        {json(nullptr), "null"},
        {json::array(), "an array"},
    };
    for (const auto& [part, label] : bad) {
        for (const char* at : {"/definitions/0/path_segments/0", "/definitions/0/query/0/value",
                               "/definitions/0/headers/0/value/0"}) {
            auto j = full();
            j[json::json_pointer{at}] = part;
            INFO(label << " at " << at);
            CHECK(fault_of(j).code == Fault::BadPart);
        }
    }
    // $wire_key true is a part, judged by the validator by where it sits.
    auto j = full();
    def0(j)["query"][0]["value"] = json{{"$wire_key", true}};
    const auto f = fault_of(j);
    CHECK(f.code == Fault::Definition);
    CHECK(f.definition == Def::WireKeyWithoutClass);
}

TEST_CASE("T-PACK request id placeholder: a body leaf parses, any other place is refused",
          "[outbound_pack]") {
    // A body leaf of a definition with a receiver-dedup guarantee (header carrier) and of one
    // with none.
    auto j = full();
    def0(j)["body_template"]["trace"] = json{{"$request_id", true}};
    const auto r = parse(j);
    REQUIRE(r.has_value());
    CHECK(r->definitions()[0].body_template ==
          json::parse(R"({"title":{"$var":"title"},"n":3,"trace":{"$request_id":true}})"));

    // A class none mutation: the placeholder needs no guarantee and no evidence note.
    const auto none = json::parse(R"json({
      "pack_format": 1, "registry_version": 6, "name": "plain_api", "version": 1,
      "definitions": [{
        "id": "create_record", "effect": "mutation", "method": "post",
        "path_segments": ["api", "records"],
        "body_template": {"trace": {"$request_id": true}},
        "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"}],
        "extraction": [{"name": "ref", "source": "json_pointer", "pointer": "/id",
                        "is_reference": true}],
        "guarantee": {"class": "none"}
      }]
    })json");
    expect_ok(none);

    // Not a path segment, a query value or a header part: those parts read $var and $wire_key
    // only.
    for (const char* at : {"/definitions/0/path_segments/0", "/definitions/0/query/0/value",
                           "/definitions/0/headers/0/value/0"}) {
        auto bad = full();
        bad[json::json_pointer{at}] = json{{"$request_id", true}};
        INFO(at);
        CHECK(fault_of(bad).code == Fault::BadPart);
    }

    // In the body, any value but true is a placeholder fault from the validator.
    for (const auto& value : {json(false), json("true"), json(1), json(nullptr)}) {
        auto bad = full();
        def0(bad)["body_template"]["trace"] = json{{"$request_id", value}};
        INFO(value.dump());
        const auto f = fault_of(bad);
        CHECK(f.code == Fault::Definition);
        CHECK(f.definition == Def::BadPlaceholder);
    }
}

// ---------------------------------------------------------------------------------------------
// Strict JSON, caps and counts
// ---------------------------------------------------------------------------------------------

TEST_CASE("T-PACK strict JSON faults are passed through", "[outbound_pack]") {
    const std::string good = kMinimal;
    std::string deep = "{\"a\":";
    for (int i = 0; i < 40; ++i)
        deep += '[';
    for (int i = 0; i < 40; ++i)
        deep += ']';
    deep += '}';
    std::string wide = "[0";
    for (int i = 0; i < 100'001; ++i)
        wide += ",0";
    wide += ']';
    const std::vector<std::pair<std::string, JsonFault>> rows = {
        {R"({"a":1,"a":2})", JsonFault::DuplicateKey},
        {deep, JsonFault::TooDeep},
        {wide, JsonFault::TooManyValues},
        {"{\"a\":\"\xC0\xAF\"}", JsonFault::NotUtf8},
        {"\xEF\xBB\xBF" + good, JsonFault::Malformed},
        {good + "x", JsonFault::Malformed},
        {R"({"a":"\u0000"})", JsonFault::Malformed},
        {"", JsonFault::Malformed},
    };
    for (const auto& [text, expect] : rows) {
        const auto f = fault_of(text);
        INFO(json_fault_name(expect));
        CHECK(f.code == Fault::Json);
        CHECK(f.json == expect);
        CHECK(f.where.empty());
        CHECK(f.definition_id.empty());
    }
}

TEST_CASE("T-PACK byte cap: exactly kMaxPackBytes accepted, one more refused", "[outbound_pack]") {
    std::string text = kMinimal;
    text.resize(kMaxPackBytes, ' ');
    CHECK(parse_pack(text).has_value());
    text += ' ';
    const auto f = fault_of(text);
    CHECK(f.code == Fault::Json);
    CHECK(f.json == JsonFault::TooLarge);
}

TEST_CASE("T-PACK definition count: 64 accepted, 65 refused, 0 refused", "[outbound_pack]") {
    const auto ok = parse(pack_of(64));
    REQUIRE(ok.has_value());
    CHECK(ok->definitions().size() == 64);
    const auto f = fault_of(pack_of(65));
    CHECK(f.code == Fault::Definition);
    CHECK(f.definition == Def::TooManyEntries);
    CHECK(f.where == "definitions");
    const auto none = fault_of(pack_of(0));
    CHECK(none.code == Fault::NoDefinitions);
    CHECK(none.where == "definitions");
}

TEST_CASE("T-PACK header value parts: 16 accepted, 17 refused", "[outbound_pack]") {
    auto j = minimal();
    def0(j)["headers"] = json::array({json{{"name", "X-H"}, {"value", json::array()}}});
    for (int i = 0; i < 16; ++i)
        def0(j)["headers"][0]["value"].push_back("a");
    expect_ok(j);
    def0(j)["headers"][0]["value"].push_back("a");
    const auto f = fault_of(j);
    CHECK(f.code == Fault::Definition);
    CHECK(f.definition == Def::TooManyEntries);
    CHECK(f.where == "definitions[0].headers[0].value");
}

TEST_CASE("T-PACK body template depth: 29 accepted, 30 refused", "[outbound_pack]") {
    auto j = minimal();
    def0(j)["effect"] = "mutation";
    def0(j)["method"] = "post";
    def0(j)["repeat_safe"] = true;
    def0(j)["body_template"] = nested_array(29);
    expect_ok(j);
    def0(j)["body_template"] = nested_array(30);
    const auto f = fault_of(j);
    CHECK(f.code == Fault::Json);
    CHECK(f.json == JsonFault::TooDeep);
}

TEST_CASE("T-PACK pack_format and registry_version: the accepted range; below, above and "
          "missing refused; a future format with unknown keys reports the version",
          "[outbound_pack]") {
    static_assert(kPackFormatVersion == 1);
    static_assert(kOutboundRegistryVersion == 8);
    static_assert(kMinOutboundRegistryVersion == 6);
    expect_ok(minimal());
    for (const int version : {6, 7, 8}) {
        auto j = minimal();
        j["registry_version"] = version;
        INFO(version);
        expect_ok(j);
        CHECK(parse(j)->registry_version() == static_cast<std::uint32_t>(version));
    }
    const auto with = [](const char* key, json v) {
        auto j = minimal();
        j[key] = std::move(v);
        return fault_of(j).code;
    };
    CHECK(with("pack_format", 0) == Fault::PackFormatVersion);
    CHECK(with("pack_format", 2) == Fault::PackFormatVersion);
    CHECK(with("pack_format", -1) == Fault::PackFormatVersion);
    CHECK(with("pack_format", "1") == Fault::WrongType);
    CHECK(with("registry_version", 5) == Fault::RegistryVersionTooOld);
    CHECK(with("registry_version", 4) == Fault::RegistryVersionTooOld);
    CHECK(with("registry_version", 3) == Fault::RegistryVersionTooOld);
    CHECK(with("registry_version", 0) == Fault::RegistryVersionTooOld);
    CHECK(with("registry_version", -4) == Fault::RegistryVersionTooOld);
    CHECK(with("registry_version", 9) == Fault::RegistryVersionTooNew);
    CHECK(with("registry_version", UINT64_MAX) == Fault::RegistryVersionTooNew);
    for (const char* key : {"pack_format", "registry_version"}) {
        auto j = minimal();
        j.erase(key);
        CHECK(fault_of(j).code == Fault::MissingKey);
    }
    // A later format or registry may add keys and names: the version is reported, not the key.
    auto j = minimal();
    j["pack_format"] = 2;
    j["added_later"] = 1;
    def0(j)["added_later"] = 1;
    CHECK(fault_of(j).code == Fault::PackFormatVersion);
    j = minimal();
    j["registry_version"] = 9;
    j["added_later"] = 1;
    CHECK(fault_of(j).code == Fault::RegistryVersionTooNew);
    // pack_format is judged first.
    j["pack_format"] = 2;
    CHECK(fault_of(j).code == Fault::PackFormatVersion);
}

// ---------------------------------------------------------------------------------------------
// Response conditions (registry version 7)
// ---------------------------------------------------------------------------------------------

namespace {

/// A version 7 pack: every operator, a count, a set, and a first-element reference.
json conditional() {
    auto j = example();
    j["registry_version"] = 7;
    def0(j)["rules"] = json::parse(R"json([
      {"status_lo": 200, "status_hi": 200, "outcome": "rejected",
       "when": [{"pointer": "/state", "op": "in", "values": ["failed", "void"]}]},
      {"status_lo": 200, "status_hi": 200, "pointer": "/ok", "literal": true, "outcome": "delivered",
       "when": [{"count": {"list": "/items", "field": "/state", "equals": "failed"},
                 "op": "eq", "value": 0},
                {"pointer": "/state", "op": "ne", "value": null},
                {"pointer": "/n", "op": "ge", "value": -2},
                {"pointer": "/n", "op": "lt", "value": 9}]},
      {"status_lo": 400, "status_hi": 401, "outcome": "rejected"}])json");
    def0(j)["extraction"] = json::parse(R"json([
      {"name": "ref", "source": "first_element", "list": "/items", "field": "/state",
       "equals": "new", "pointer": "/id", "is_reference": true}])json");
    return j;
}
json& when0(json& j) {
    return def0(j)["rules"][0]["when"][0];
}
json& count1(json& j) {
    return def0(j)["rules"][1]["when"][0];
}
json& first0(json& j) {
    return def0(j)["extraction"][0];
}

} // namespace

TEST_CASE("T-PACK conditions: every key is read into the model", "[outbound_pack]") {
    const auto pack = parse(conditional());
    if (!pack.has_value())
        FAIL(pack_fault_name(pack.error().code) << " at " << pack.error().where);
    CHECK(pack->registry_version() == 7);
    const auto& d = pack->definitions()[0];
    REQUIRE(d.rules.size() == 3);

    REQUIRE(d.rules[0].when.size() == 1);
    const auto& in = d.rules[0].when[0];
    CHECK_FALSE(d.rules[0].pointer.has_value());
    REQUIRE(in.pointer.has_value());
    CHECK(in.pointer->text == "/state");
    CHECK_FALSE(in.count.has_value());
    CHECK(in.op == ConditionOp::InSet);
    CHECK(in.values == std::vector<RuleLiteral>{"failed"s, "void"s});

    const auto& all = d.rules[1].when;
    REQUIRE(all.size() == 4);
    CHECK(d.rules[1].pointer->text == "/ok");
    REQUIRE(all[0].count.has_value());
    CHECK_FALSE(all[0].pointer.has_value());
    CHECK(all[0].count->list.text == "/items");
    CHECK(all[0].count->field.text == "/state");
    CHECK(all[0].count->equals == RuleLiteral{"failed"s});
    CHECK(all[0].op == ConditionOp::Equal);
    CHECK(all[0].values == std::vector<RuleLiteral>{std::int64_t{0}});
    CHECK(all[1].op == ConditionOp::NotEqual);
    CHECK(all[1].values == std::vector<RuleLiteral>{std::monostate{}});
    CHECK(all[2].op == ConditionOp::GreaterOrEqual);
    CHECK(all[2].values == std::vector<RuleLiteral>{std::int64_t{-2}});
    CHECK(all[3].op == ConditionOp::Less);
    CHECK(d.rules[2].when.empty());

    REQUIRE(d.extraction.size() == 1);
    const auto& e = d.extraction[0];
    CHECK(e.source == ExtractionSource::FirstElement);
    CHECK(e.is_reference);
    CHECK(e.pointer->text == "/id");
    REQUIRE(e.first.has_value());
    CHECK(e.first->list.text == "/items");
    CHECK(e.first->field.text == "/state");
    CHECK(e.first->equals == RuleLiteral{"new"s});
}

TEST_CASE("T-PACK conditions: a pack that states version 6 may use none", "[outbound_pack]") {
    auto j = conditional();
    j["registry_version"] = 6;
    auto f = fault_of(j);
    CHECK(f.code == Fault::UnknownKey);
    CHECK(f.where == "definitions[0].rules[0]");
    for (auto& rule : def0(j)["rules"])
        rule.erase("when");
    def0(j)["rules"].erase(0);
    f = fault_of(j);
    CHECK(f.code == Fault::UnknownName);
    CHECK(f.where == "definitions[0].extraction[0].source");
    first0(j) = {{"name", "ref"}, {"source", "json_pointer"}, {"pointer", "/id"}};
    expect_ok(j);
    // The same pack under version 7 is accepted, and keeps the number it states.
    j["registry_version"] = 7;
    expect_ok(j);
    CHECK(parse(j)->registry_version() == 7);
    CHECK(parse(minimal())->registry_version() == 6);
}

TEST_CASE("T-PACK conditions: strict keys, types and names", "[outbound_pack]") {
    const char* const kWhen = "definitions[0].rules[0].when[0]";
    const char* const kCount = "definitions[0].rules[1].when[0].count";
    const char* const kFirst = "definitions[0].extraction[0]";
    run(
        {
            {"when not an array", [](json& j) { def0(j)["rules"][0]["when"] = when0(j); },
             Fault::WrongType},
            {"when null", [](json& j) { def0(j)["rules"][0]["when"] = nullptr; }, Fault::WrongType},
            {"when empty", [](json& j) { def0(j)["rules"][0]["when"] = json::array(); },
             Fault::MissingKey, "definitions[0].rules[0].when"},
            {"condition not an object", [](json& j) { when0(j) = "x"; }, Fault::WrongType, kWhen},
            {"unknown key", [](json& j) { when0(j)["not"] = true; }, Fault::UnknownKey, kWhen},
            {"no op", [](json& j) { when0(j).erase("op"); }, Fault::MissingKey},
            {"unknown op", [](json& j) { when0(j)["op"] = "contains"; }, Fault::UnknownName},
            {"op spelled as a symbol", [](json& j) { when0(j)["op"] = "=="; }, Fault::UnknownName},
            {"no subject", [](json& j) { when0(j).erase("pointer"); }, Fault::MissingKey},
            {"two subjects",
             [](json& j) { when0(j)["count"] = def0(j)["rules"][1]["when"][0]["count"]; },
             Fault::UnknownKey, kWhen},
            {"in with value", [](json& j) { when0(j)["value"] = "failed"; }, Fault::UnknownKey,
             kWhen},
            {"in without values", [](json& j) { when0(j).erase("values"); }, Fault::MissingKey},
            {"eq with values", [](json& j) { when0(j)["op"] = "eq"; }, Fault::UnknownKey, kWhen},
            {"eq without value", [](json& j) { count1(j).erase("value"); }, Fault::MissingKey},
            {"values not an array", [](json& j) { when0(j)["values"] = "failed"; },
             Fault::WrongType},
            {"a float value", [](json& j) { count1(j)["value"] = 0.5; }, Fault::WrongType},
            {"an object in a set", [](json& j) { when0(j)["values"][1] = json::object(); },
             Fault::WrongType},
            {"bad pointer", [](json& j) { when0(j)["pointer"] = "state"; }, Fault::BadPointer},
            {"count not an object", [](json& j) { count1(j)["count"] = "/items"; },
             Fault::WrongType, kCount},
            {"count with an unknown key", [](json& j) { count1(j)["count"]["op"] = "eq"; },
             Fault::UnknownKey, kCount},
            {"count without a list", [](json& j) { count1(j)["count"].erase("list"); },
             Fault::MissingKey},
            {"count without a field", [](json& j) { count1(j)["count"].erase("field"); },
             Fault::MissingKey},
            {"count without equals", [](json& j) { count1(j)["count"].erase("equals"); },
             Fault::MissingKey},
            {"first element without a list", [](json& j) { first0(j).erase("list"); },
             Fault::MissingKey},
            {"first element without a field", [](json& j) { first0(j).erase("field"); },
             Fault::MissingKey},
            {"first element without equals", [](json& j) { first0(j).erase("equals"); },
             Fault::MissingKey},
            {"first element without a pointer", [](json& j) { first0(j).erase("pointer"); },
             Fault::MissingKey},
            {"first element with a header", [](json& j) { first0(j)["header"] = "Location"; },
             Fault::UnknownKey, kFirst},
            {"a list on another source", [](json& j) { first0(j)["source"] = "json_pointer"; },
             Fault::UnknownKey, kFirst},
            {"a list on a header source",
             [](json& j) {
                 first0(j) = {{"name", "ref"},
                              {"source", "response_header"},
                              {"header", "Location"},
                              {"list", "/items"}};
             },
             Fault::UnknownKey, kFirst},
        },
        conditional);
}

TEST_CASE("T-PACK conditions: the validator's fault keeps its code and place", "[outbound_pack]") {
    auto j = conditional();
    when0(j)["values"] = {"failed", 1};
    const auto f = fault_of(j);
    CHECK(f.code == Fault::Definition);
    CHECK(f.definition == Def::ConditionFault);
    CHECK(f.where == "definitions[0].rules[0].when[0]");
}

// ---------------------------------------------------------------------------------------------
// Jobs (registry version 8)
// ---------------------------------------------------------------------------------------------

namespace {

json& job0(json& j) {
    return def0(j)["job"];
}
/// The read that asks about the job.
json& poll1(json& j) {
    return def1(j);
}

/// A refusal of the validator: the pack fault code is always Definition.
struct DefRow {
    const char* label;
    std::function<void(json&)> edit;
    Def code;
    const char* where = nullptr; ///< nullptr: not checked
};

/// Each edit gives a pack the validator refuses, with the code (and place) written out. `base`
/// builds the pack an edit is applied to.
void run_def(const std::vector<DefRow>& rows, const std::function<json()>& base = job_pack) {
    for (const auto& row : rows) {
        json j = base();
        row.edit(j);
        INFO(row.label);
        const auto f = fault_of(j);
        CHECK(pack_fault_name(f.code) == pack_fault_name(Fault::Definition));
        REQUIRE(f.definition.has_value());
        CHECK(definition_fault_name(*f.definition) == definition_fault_name(row.code));
        if (row.where != nullptr)
            CHECK(f.where == row.where);
    }
}

json started_rule(int lo, int hi) {
    return json{{"status_lo", lo}, {"status_hi", hi}, {"outcome", "job_started"}};
}

/// `n` conditions that each compare one value.
json plain_conditions(int n) {
    json out = json::array();
    for (int i = 0; i < n; ++i)
        out.push_back(json{{"pointer", "/state"}, {"op", "eq"}, {"value", "done"}});
    return out;
}

/// `n` conditions that each count a list: the validator counts them as lists read.
json count_conditions(int n) {
    json out = json::array();
    for (int i = 0; i < n; ++i)
        out.push_back(json{{"count", json{{"list", "/items"}, {"field", "/s"}, {"equals", "x"}}},
                           {"op", "eq"},
                           {"value", 0}});
    return out;
}

} // namespace

TEST_CASE("T-PACK jobs: every key is read into the model", "[outbound_pack]") {
    const auto pack = parse(job_pack());
    if (!pack.has_value())
        FAIL(pack_fault_name(pack.error().code) << " at " << pack.error().where);
    CHECK(pack->registry_version() == 8);
    const auto& start = pack->definitions()[0];
    REQUIRE(start.rules.size() == 2);
    CHECK(start.rules[0].outcome == RuleOutcome::JobStarted);
    CHECK(start.rules[0].status_lo == 202);
    REQUIRE(start.job.has_value());
    const auto& job = *start.job;
    CHECK(job.reference.text == "/job/id");
    CHECK(job.poll == "read_job");
    CHECK(job.interval == std::chrono::seconds{30});
    CHECK(job.max_wait == std::chrono::seconds{3600});
    CHECK(job.failed_has_no_effect);
    REQUIRE(job.succeeded.size() == 1);
    CHECK(job.succeeded[0].pointer->text == "/state");
    CHECK(job.succeeded[0].op == ConditionOp::Equal);
    CHECK(job.succeeded[0].values == std::vector<RuleLiteral>{"done"s});
    REQUIRE(job.partial.size() == 1);
    CHECK(job.partial[0].values == std::vector<RuleLiteral>{"done_with_errors"s});
    REQUIRE(job.failed.size() == 1);
    CHECK(job.failed[0].op == ConditionOp::InSet);
    CHECK(job.failed[0].values == std::vector<RuleLiteral>{"failed"s, "cancelled"s});
    REQUIRE(job.running.size() == 1);
    CHECK(job.running[0].values == std::vector<RuleLiteral>{"queued"s, "running"s});

    const auto& poll = pack->definitions()[1];
    REQUIRE(poll.path_segments.size() == 3);
    CHECK(std::holds_alternative<JobRef>(poll.path_segments[1]));
    CHECK(is_job_poll(poll));
    CHECK_FALSE(is_job_poll(start));
    CHECK_FALSE(poll.job.has_value());
}

TEST_CASE("T-PACK jobs: the optional keys may be absent, and a job reference may be a query value",
          "[outbound_pack]") {
    auto j = job_pack();
    job0(j).erase("partial");
    job0(j).erase("failed_has_no_effect");
    auto pack = parse(j);
    REQUIRE(pack.has_value());
    CHECK(pack->definitions()[0].job->partial.empty());
    CHECK_FALSE(pack->definitions()[0].job->failed_has_no_effect);

    job0(j)["failed_has_no_effect"] = false;
    pack = parse(j);
    REQUIRE(pack.has_value());
    CHECK_FALSE(pack->definitions()[0].job->failed_has_no_effect);

    j = job_pack();
    poll1(j)["path_segments"] = json::array({"jobs", "state"});
    poll1(j)["query"] = json::array({json{{"name", "id"}, {"value", json{{"$job_ref", true}}}}});
    pack = parse(j);
    REQUIRE(pack.has_value());
    CHECK(is_job_poll(pack->definitions()[1]));
    CHECK(std::holds_alternative<JobRef>(pack->definitions()[1].query[0].value));
}

TEST_CASE("T-PACK jobs: a class ReceiverDedup mutation may carry a job", "[outbound_pack]") {
    auto j = job_pack();
    j["evidence"] = json::parse(R"json({"receiver_dedup": {"source": "recorded_test",
        "reference": "run 2", "note": "Replayed twice, one record."}})json");
    def0(j)["guarantee"] = json::parse(R"json({"class": "receiver_dedup", "carrier": "header",
        "header": "Idempotency-Key", "scope": "account", "same_key_diff": "refused",
        "window_seconds": 3600})json");
    expect_ok(j);
}

TEST_CASE("T-PACK jobs: a pack that states version 6 or 7 may use none", "[outbound_pack]") {
    for (const int version : {6, 7}) {
        INFO(version);
        // `job`: an unknown key of the definition.
        auto j = job_pack();
        j["registry_version"] = version;
        auto f = fault_of(j);
        CHECK(f.code == Fault::UnknownKey);
        CHECK(f.where == "definitions[0]");

        // `job_started`: an enumerator the version does not have.
        j = job_pack();
        j["registry_version"] = version;
        def0(j).erase("job");
        f = fault_of(j);
        CHECK(f.code == Fault::UnknownName);
        CHECK(f.where == "definitions[0].rules[0].outcome");

        // `$job_ref`: a part the version does not have, in a path segment, a query value and a
        // header value.
        def0(j)["rules"][0]["outcome"] = "delivered";
        def0(j)["rules"][0]["status_lo"] = 201;
        def0(j)["rules"][0]["status_hi"] = 201;
        f = fault_of(j);
        CHECK(f.code == Fault::BadPart);
        CHECK(f.where == "definitions[1].path_segments[1]");
        poll1(j)["path_segments"] = json::array({"jobs", "state"});
        poll1(j)["query"] =
            json::array({json{{"name", "id"}, {"value", json{{"$job_ref", true}}}}});
        f = fault_of(j);
        CHECK(f.code == Fault::BadPart);
        CHECK(f.where == "definitions[1].query[0].value");
        poll1(j).erase("query");
        poll1(j)["headers"] = json::array(
            {json{{"name", "X-Job"}, {"value", json::array({json{{"$job_ref", true}}})}}});
        f = fault_of(j);
        CHECK(f.code == Fault::BadPart);
        CHECK(f.where == "definitions[1].headers[0].value[0]");

        // With none of the three the same pack is accepted, and keeps the number it states.
        poll1(j).erase("headers");
        expect_ok(j);
        CHECK(parse(j)->registry_version() == static_cast<std::uint32_t>(version));
    }
    // At 8 the same words parse.
    expect_ok(job_pack());
}

TEST_CASE("T-PACK jobs: strict keys, types and names", "[outbound_pack]") {
    const char* const kJobAt = "definitions[0].job";
    run(
        {
            {"job not an object", [](json& j) { def0(j)["job"] = "x"; }, Fault::WrongType, kJobAt},
            {"job null", [](json& j) { def0(j)["job"] = nullptr; }, Fault::WrongType, kJobAt},
            {"job an array", [](json& j) { def0(j)["job"] = json::array(); }, Fault::WrongType,
             kJobAt},
            {"unknown key", [](json& j) { job0(j)["retries"] = 3; }, Fault::UnknownKey, kJobAt},
            {"no reference", [](json& j) { job0(j).erase("reference"); }, Fault::MissingKey,
             "definitions[0].job.reference"},
            {"no poll", [](json& j) { job0(j).erase("poll"); }, Fault::MissingKey,
             "definitions[0].job.poll"},
            {"no interval", [](json& j) { job0(j).erase("interval_seconds"); }, Fault::MissingKey,
             "definitions[0].job.interval_seconds"},
            {"no max wait", [](json& j) { job0(j).erase("max_wait_seconds"); }, Fault::MissingKey,
             "definitions[0].job.max_wait_seconds"},
            {"no succeeded", [](json& j) { job0(j).erase("succeeded"); }, Fault::MissingKey,
             "definitions[0].job.succeeded"},
            {"no failed", [](json& j) { job0(j).erase("failed"); }, Fault::MissingKey,
             "definitions[0].job.failed"},
            {"no running", [](json& j) { job0(j).erase("running"); }, Fault::MissingKey,
             "definitions[0].job.running"},
            {"reference not a string", [](json& j) { job0(j)["reference"] = 5; }, Fault::WrongType,
             "definitions[0].job.reference"},
            {"reference not a pointer", [](json& j) { job0(j)["reference"] = "job/id"; },
             Fault::BadPointer, "definitions[0].job.reference"},
            {"poll not a string", [](json& j) { job0(j)["poll"] = 5; }, Fault::WrongType,
             "definitions[0].job.poll"},
            {"interval a string", [](json& j) { job0(j)["interval_seconds"] = "30"; },
             Fault::WrongType, "definitions[0].job.interval_seconds"},
            {"interval a float", [](json& j) { job0(j)["interval_seconds"] = 30.5; },
             Fault::WrongType},
            {"interval past int64",
             [](json& j) { job0(j)["interval_seconds"] = 9223372036854775808ULL; },
             Fault::BadNumber, "definitions[0].job.interval_seconds"},
            {"max wait a string", [](json& j) { job0(j)["max_wait_seconds"] = "3600"; },
             Fault::WrongType, "definitions[0].job.max_wait_seconds"},
            {"max wait a float", [](json& j) { job0(j)["max_wait_seconds"] = 60.5; },
             Fault::WrongType},
            {"max wait past int64",
             [](json& j) { job0(j)["max_wait_seconds"] = 9223372036854775808ULL; },
             Fault::BadNumber, "definitions[0].job.max_wait_seconds"},
            {"failed_has_no_effect a string",
             [](json& j) { job0(j)["failed_has_no_effect"] = "yes"; }, Fault::WrongType,
             "definitions[0].job.failed_has_no_effect"},
            {"succeeded not an array", [](json& j) { job0(j)["succeeded"] = "done"; },
             Fault::WrongType, "definitions[0].job.succeeded"},
            {"succeeded empty", [](json& j) { job0(j)["succeeded"] = json::array(); },
             Fault::MissingKey, "definitions[0].job.succeeded"},
            {"failed empty", [](json& j) { job0(j)["failed"] = json::array(); }, Fault::MissingKey,
             "definitions[0].job.failed"},
            {"running empty", [](json& j) { job0(j)["running"] = json::array(); },
             Fault::MissingKey, "definitions[0].job.running"},
            {"partial empty", [](json& j) { job0(j)["partial"] = json::array(); },
             Fault::MissingKey, "definitions[0].job.partial"},
            {"partial null", [](json& j) { job0(j)["partial"] = nullptr; }, Fault::WrongType,
             "definitions[0].job.partial"},
            {"a condition not an object", [](json& j) { job0(j)["succeeded"][0] = "x"; },
             Fault::WrongType, "definitions[0].job.succeeded[0]"},
            {"a condition with an unknown key", [](json& j) { job0(j)["failed"][0]["not"] = true; },
             Fault::UnknownKey, "definitions[0].job.failed[0]"},
            {"a condition with no op", [](json& j) { job0(j)["running"][0].erase("op"); },
             Fault::MissingKey},
            {"a condition with an unknown op",
             [](json& j) { job0(j)["partial"][0]["op"] = "contains"; }, Fault::UnknownName,
             "definitions[0].job.partial[0].op"},
            {"in with value", [](json& j) { job0(j)["failed"][0]["value"] = "failed"; },
             Fault::UnknownKey, "definitions[0].job.failed[0]"},
            {"eq with values",
             [](json& j) { job0(j)["succeeded"][0]["values"] = json::array({"x"}); },
             Fault::UnknownKey, "definitions[0].job.succeeded[0]"},
            {"a bad pointer in a condition",
             [](json& j) { job0(j)["succeeded"][0]["pointer"] = "state"; }, Fault::BadPointer,
             "definitions[0].job.succeeded[0].pointer"},
            {"job_ref false",
             [](json& j) {
                 poll1(j)["path_segments"][1] = json{{"$job_ref", false}};
             },
             Fault::BadPart, "definitions[1].path_segments[1]"},
            {"job_ref a string",
             [](json& j) {
                 poll1(j)["path_segments"][1] = json{{"$job_ref", "true"}};
             },
             Fault::BadPart},
            {"job_ref a number",
             [](json& j) {
                 poll1(j)["path_segments"][1] = json{{"$job_ref", 1}};
             },
             Fault::BadPart},
            {"job_ref beside another key",
             [](json& j) {
                 poll1(j)["path_segments"][1] = json{{"$job_ref", true}, {"b", 1}};
             },
             Fault::BadPart},
            {"another spelling",
             [](json& j) {
                 poll1(j)["path_segments"][1] = json{{"$jobref", true}};
             },
             Fault::BadPart},
        },
        job_pack);
}

TEST_CASE("T-PACK jobs: the example on the pack format page loads", "[outbound_pack]") {
    const auto pack = parse(doc_job_pack());
    REQUIRE(pack.has_value());
    CHECK(pack->registry_version() == 8U);
    REQUIRE(pack->definitions().size() == 2);
    const auto& start = pack->definitions()[0];
    REQUIRE(start.job.has_value());
    CHECK(start.job->poll == "check_export");
    CHECK(start.job->reference.text == "/job/id");
    CHECK(start.job->interval == std::chrono::seconds{30});
    CHECK(start.job->max_wait == std::chrono::seconds{3600});
    CHECK(start.job->succeeded.size() == 1);
    CHECK(start.job->partial.size() == 1);
    CHECK(start.job->failed.size() == 1);
    CHECK(start.job->running.size() == 1);
    CHECK(is_job_poll(pack->definitions()[1]));
}

namespace {

json rule_json(int lo, int hi, const char* outcome) {
    return json{{"status_lo", lo}, {"status_hi", hi}, {"outcome", outcome}};
}
/// `rule` with the conditions `when`.
json with_when(json rule, json when) {
    rule["when"] = std::move(when);
    return rule;
}
/// A pack whose start definition holds `extra` after its own two rules (a job_started on 202 and a
/// rejected on 422).
json job_pack_with(json extra) {
    auto j = job_pack();
    def0(j)["rules"].push_back(std::move(extra));
    return j;
}

} // namespace

TEST_CASE("T-PACK jobs: a delivered rule on a status that starts a job must pin a value",
          "[outbound_pack]") {
    const auto pins = json::array({json{{"pointer", "/state"}, {"op", "eq"}, {"value", "done"}}});
    const auto in_set =
        json::array({json{{"pointer", "/state"}, {"op", "in"}, {"values", json::array({"done"})}}});
    const auto ne = json::array({json{{"pointer", "/state"}, {"op", "ne"}, {"value", "x"}}});
    const auto counts = count_conditions(1);
    run_def({
        {"unconditional, over the started status",
         [&](json& j) { def0(j)["rules"].push_back(rule_json(200, 202, "delivered")); },
         Def::RuleOutcomeNotAllowed, "definitions[0].rules[2]"},
        {"unconditional, on the started status alone",
         [&](json& j) { def0(j)["rules"].push_back(rule_json(202, 202, "delivered")); },
         Def::RuleOutcomeNotAllowed, "definitions[0].rules[2]"},
        {"a pointer and nothing else",
         [&](json& j) {
             auto r = rule_json(202, 202, "delivered");
             r["pointer"] = "/state";
             def0(j)["rules"].push_back(r);
         },
         Def::RuleOutcomeNotAllowed, "definitions[0].rules[2]"},
        {"conditions that pin nothing: ne",
         [&](json& j) {
             def0(j)["rules"].push_back(with_when(rule_json(202, 202, "delivered"), ne));
         },
         Def::RuleOutcomeNotAllowed, "definitions[0].rules[2]"},
        {"conditions that pin nothing: a count",
         [&](json& j) {
             def0(j)["rules"].push_back(with_when(rule_json(202, 202, "delivered"), counts));
         },
         Def::RuleOutcomeNotAllowed, "definitions[0].rules[2]"},
        {"before the rule that starts the job",
         [&](json& j) {
             def0(j)["rules"].insert(def0(j)["rules"].begin(), rule_json(200, 202, "delivered"));
         },
         Def::RuleOutcomeNotAllowed, "definitions[0].rules[0]"},
    });
    // The twins: a value pinned by a literal or by a condition, a status the job does not start
    // on, and a definition with no job.
    auto literal = rule_json(202, 202, "delivered");
    literal["pointer"] = "/state";
    literal["literal"] = "done";
    expect_ok(job_pack_with(literal));
    expect_ok(job_pack_with(with_when(rule_json(202, 202, "delivered"), pins)));
    expect_ok(job_pack_with(with_when(rule_json(200, 202, "delivered"), in_set)));
    expect_ok(job_pack_with(rule_json(200, 200, "delivered")));
    auto no_job = job_pack();
    def0(no_job).erase("job");
    def0(no_job)["rules"][0] = rule_json(200, 202, "delivered");
    expect_ok(no_job);
}

TEST_CASE("T-PACK jobs: a rejected rule that covers a success status must pin a value",
          "[outbound_pack]") {
    const auto pins = json::array({json{{"pointer", "/error"}, {"op", "eq"}, {"value", "yes"}}});
    const auto ne = json::array({json{{"pointer", "/error"}, {"op", "ne"}, {"value", "no"}}});
    // A pointer alone is enough for a definition with no job, and not for one with a job: the
    // answer that started the job could carry it.
    const auto pointer_only = [](int lo, int hi) {
        auto r = rule_json(lo, hi, "rejected");
        r["pointer"] = "/error";
        return r;
    };
    run_def({
        {"a pointer and nothing else, over every success",
         [&](json& j) { def0(j)["rules"].push_back(pointer_only(200, 299)); },
         Def::RuleOutcomeNotAllowed, "definitions[0].rules[2]"},
        {"a pointer and nothing else, on one success",
         [&](json& j) { def0(j)["rules"].push_back(pointer_only(200, 200)); },
         Def::RuleOutcomeNotAllowed, "definitions[0].rules[2]"},
        {"a pointer and nothing else, before the rule that starts the job",
         [&](json& j) {
             def0(j)["rules"].insert(def0(j)["rules"].begin(), pointer_only(200, 299));
         },
         Def::RuleOutcomeNotAllowed, "definitions[0].rules[0]"},
        {"a pointer and a condition that pins nothing: ne",
         [&](json& j) {
             auto r = with_when(rule_json(200, 299, "rejected"), ne);
             r["pointer"] = "/error";
             def0(j)["rules"].push_back(r);
         },
         Def::RuleOutcomeNotAllowed, "definitions[0].rules[2]"},
    });
    // The twins: pinned by a literal or by a condition, a status that is not a success (the
    // pack's own 422), and a definition with no job.
    auto literal = pointer_only(200, 299);
    literal["literal"] = "yes";
    expect_ok(job_pack_with(literal));
    expect_ok(job_pack_with(with_when(rule_json(200, 299, "rejected"), pins)));
    expect_ok(job_pack_with(pointer_only(400, 400)));
    expect_ok(job_pack());
    auto no_job = job_pack();
    def0(no_job).erase("job");
    def0(no_job)["rules"][0] = rule_json(200, 202, "delivered");
    def0(no_job)["rules"].push_back(pointer_only(203, 299));
    expect_ok(no_job);
}

TEST_CASE("T-PACK jobs: the validator's refusals keep their code and place", "[outbound_pack]") {
    run_def({
        // Where a job may stand.
        {"on a mutation that is repeat_safe",
         [](json& j) {
             def0(j).erase("guarantee");
             def0(j)["repeat_safe"] = true;
         },
         Def::JobFault, "definitions[0].job"},
        {"on a read", [](json& j) { poll1(j)["job"] = job0(j); }, Def::JobFault,
         "definitions[1].job"},
        {"no job_started rule", [](json& j) { def0(j)["rules"][0]["outcome"] = "delivered"; },
         Def::JobFault, "definitions[0].rules"},
        {"reference at the root", [](json& j) { job0(j)["reference"] = ""; }, Def::JobFault,
         "definitions[0].job.reference"},
        // The poll.
        {"poll names nothing", [](json& j) { job0(j)["poll"] = "nope"; }, Def::JobFault,
         "definitions[0].job.poll"},
        {"poll is not an identifier", [](json& j) { job0(j)["poll"] = "Bad-Id"; }, Def::JobFault,
         "definitions[0].job.poll"},
        {"poll names the mutation", [](json& j) { job0(j)["poll"] = "start_job"; }, Def::JobFault,
         "definitions[0].job.poll"},
        {"poll holds no job reference",
         [](json& j) {
             poll1(j)["path_segments"] = json::array({"jobs", "state"});
         },
         Def::JobFault, "definitions[0].job.poll"},
        // The bounds.
        {"interval 9 seconds", [](json& j) { job0(j)["interval_seconds"] = 9; },
         Def::BoundOutOfRange, "definitions[0].job.interval_seconds"},
        {"interval 3601 seconds", [](json& j) { job0(j)["interval_seconds"] = 3601; },
         Def::BoundOutOfRange, "definitions[0].job.interval_seconds"},
        {"interval negative", [](json& j) { job0(j)["interval_seconds"] = -1; },
         Def::BoundOutOfRange, "definitions[0].job.interval_seconds"},
        {"max wait 59 seconds", [](json& j) { job0(j)["max_wait_seconds"] = 59; },
         Def::BoundOutOfRange, "definitions[0].job.max_wait_seconds"},
        {"max wait 7 days and a second", [](json& j) { job0(j)["max_wait_seconds"] = 604801; },
         Def::BoundOutOfRange, "definitions[0].job.max_wait_seconds"},
        {"interval above max wait",
         [](json& j) {
             job0(j)["interval_seconds"] = 120;
             job0(j)["max_wait_seconds"] = 60;
         },
         Def::BoundOutOfRange, "definitions[0].job.interval_seconds"},
        // The condition sets.
        {"five conditions in succeeded",
         [](json& j) { job0(j)["succeeded"] = plain_conditions(5); }, Def::ConditionFault,
         "definitions[0].job.succeeded"},
        {"five conditions in partial", [](json& j) { job0(j)["partial"] = plain_conditions(5); },
         Def::ConditionFault, "definitions[0].job.partial"},
        {"a bad condition in failed",
         [](json& j) {
             job0(j)["failed"].push_back(
                 json{{"pointer", "/state"}, {"op", "in"}, {"values", json::array({"a", 1})}});
         },
         Def::ConditionFault, "definitions[0].job.failed[1]"},
        {"a bad condition in partial",
         [](json& j) {
             job0(j)["partial"] =
                 json::array({json{{"pointer", "/state"}, {"op", "lt"}, {"value", "text"}}});
         },
         Def::ConditionFault, "definitions[0].job.partial[0]"},
        {"more lists than the budget allows",
         [](json& j) {
             job0(j)["succeeded"] = count_conditions(3);
             job0(j)["failed"] = count_conditions(3);
             job0(j)["running"] = count_conditions(3);
             job0(j)["partial"] = count_conditions(2);
         },
         Def::ConditionFault, "definitions[0].job"},
        // Job_started.
        {"job_started without a job", [](json& j) { def0(j).erase("job"); },
         Def::RuleOutcomeNotAllowed, "definitions[0].rules[0]"},
        {"job_started below 200", [](json& j) { def0(j)["rules"][0] = started_rule(199, 202); },
         Def::RuleOutcomeNotAllowed, "definitions[0].rules[0]"},
        {"job_started above 202", [](json& j) { def0(j)["rules"][0] = started_rule(200, 203); },
         Def::RuleOutcomeNotAllowed, "definitions[0].rules[0]"},
        {"job_started on a redirect", [](json& j) { def0(j)["rules"][0] = started_rule(302, 302); },
         Def::RuleOutcomeNotAllowed, "definitions[0].rules[0]"},
        {"job_started on a read",
         [](json& j) { poll1(j)["rules"] = json::array({started_rule(200, 200)}); },
         Def::RuleOutcomeNotAllowed, "definitions[1].rules[0]"},
        // Where a job reference may stand.
        {"a second job reference in the poll",
         [](json& j) {
             poll1(j)["path_segments"].push_back(json{{"$job_ref", true}});
         },
         Def::JobRefFault},
        {"a job reference in the path and in the query of the poll",
         [](json& j) {
             poll1(j)["query"] =
                 json::array({json{{"name", "id"}, {"value", json{{"$job_ref", true}}}}});
         },
         Def::JobRefFault},
        {"a job reference in a header value",
         [](json& j) {
             poll1(j)["headers"] = json::array(
                 {json{{"name", "X-Job"}, {"value", json::array({json{{"$job_ref", true}}})}}});
         },
         Def::JobRefFault},
        {"a job reference in a path segment of the mutation",
         [](json& j) {
             def0(j)["path_segments"].push_back(json{{"$job_ref", true}});
         },
         Def::JobRefFault},
        {"a job reference in a query value of the mutation",
         [](json& j) {
             def0(j)["query"] =
                 json::array({json{{"name", "id"}, {"value", json{{"$job_ref", true}}}}});
         },
         Def::JobRefFault},
        {"a job reference in the body",
         [](json& j) {
             def0(j)["body_template"] =
                 json{{"title", json{{"$var", "title"}}}, {"id", json{{"$job_ref", true}}}};
         },
         Def::JobRefFault},
        {"a job reference in a read that is not a GET",
         [](json& j) { poll1(j)["method"] = "head"; }, Def::JobRefFault},
        {"a job reference in a read with a variable",
         [](json& j) {
             poll1(j)["variables"] = json::array(
                 {json{{"name", "x"}, {"type", "boolean"}, {"data_class", "operational"}}});
             poll1(j)["query"] = json::array({json{{"name", "x"}, {"value", json{{"$var", "x"}}}}});
         },
         Def::JobRefFault},
    });
}

TEST_CASE("T-PACK jobs: a class ProbeReconcile mutation may not carry a job", "[outbound_pack]") {
    auto j = probe();
    j["registry_version"] = 8;
    def0(j)["rules"] = json::array({started_rule(202, 202)});
    const auto source = job_pack();
    def0(j)["job"] = source["definitions"][0]["job"];
    j["definitions"].push_back(source["definitions"][1]);
    const auto f = fault_of(j);
    CHECK(f.code == Fault::Definition);
    CHECK(f.definition == Def::JobFault);
    CHECK(f.where == "definitions[0].job");
}

TEST_CASE("T-PACK jobs: the bounds hold at both edges", "[outbound_pack]") {
    for (const auto& [interval, max_wait] : std::vector<std::pair<int, int>>{
             {10, 60}, {3600, 3600}, {60, 60}, {10, 604800}, {3600, 604800}}) {
        auto j = job_pack();
        job0(j)["interval_seconds"] = interval;
        job0(j)["max_wait_seconds"] = max_wait;
        INFO(interval << " " << max_wait);
        expect_ok(j);
    }
    for (const int status_lo : {200, 201, 202}) {
        auto j = job_pack();
        def0(j)["rules"][0] = started_rule(status_lo, status_lo == 200 ? 202 : status_lo);
        INFO(status_lo);
        expect_ok(j);
    }
    // Ten lists is the most a poll answer may read; the eleventh is refused (see the refusals).
    auto j = job_pack();
    job0(j)["succeeded"] = count_conditions(3);
    job0(j)["failed"] = count_conditions(3);
    job0(j)["running"] = count_conditions(3);
    job0(j)["partial"] = count_conditions(1);
    expect_ok(j);
    // Four conditions in a set is the most.
    j = job_pack();
    for (const char* set : {"succeeded", "failed", "running", "partial"})
        job0(j)[set] = plain_conditions(4);
    expect_ok(j);
}

// ---------------------------------------------------------------------------------------------
// Name, evidence
// ---------------------------------------------------------------------------------------------

TEST_CASE("T-PACK pack name is an identifier", "[outbound_pack]") {
    for (const char* bad : {"", "A", "1a", "a-b", "a.b", "a b"}) {
        auto j = minimal();
        j["name"] = bad;
        INFO(bad);
        CHECK(fault_of(j).code == Fault::BadName);
    }
    auto j = minimal();
    j["name"] = std::string(64, 'a');
    expect_ok(j);
    j["name"] = std::string(65, 'a');
    CHECK(fault_of(j).code == Fault::BadName);
}

// ---------------------------------------------------------------------------------------------
// Throttle declaration
// ---------------------------------------------------------------------------------------------

namespace {

/// A complete declaration: both counts, an epoch reset and the definition scope.
json throttle_decl() {
    return json::parse(R"json({
  "limit": "X-RateLimit-Limit", "remaining": "X-RateLimit-Remaining",
  "reset": {"header": "X-RateLimit-Reset", "form": "epoch_seconds"}, "scope": "definition"
})json");
}

json with_throttle(json t) {
    auto j = minimal();
    j["throttle"] = std::move(t);
    return j;
}

json throttled_pack() {
    return with_throttle(throttle_decl());
}

} // namespace

TEST_CASE("T-PACK throttle: a declaration loads and is exposed", "[outbound_pack]") {
    // No declaration: nothing is exposed.
    for (const auto& j : {minimal(), example(), full()}) {
        const auto r = parse(j);
        REQUIRE(r.has_value());
        CHECK_FALSE(r->throttle().has_value());
    }
    // A full declaration, names kept as written.
    {
        const auto r = parse(throttled_pack());
        REQUIRE(r.has_value());
        REQUIRE(r->throttle().has_value());
        const auto& t = *r->throttle();
        CHECK(t.limit == "X-RateLimit-Limit");
        CHECK(t.remaining == "X-RateLimit-Remaining");
        CHECK(t.reset == "X-RateLimit-Reset");
        CHECK(t.form == ResetForm::EpochSeconds);
        CHECK(t.scope == ThrottleScope::Definition);
    }
    // The scope is optional and defaults to the group.
    {
        auto d = throttle_decl();
        d.erase("scope");
        const auto r = parse(with_throttle(d));
        REQUIRE(r.has_value());
        REQUIRE(r->throttle().has_value());
        CHECK(r->throttle()->scope == ThrottleScope::Group);
    }
    {
        auto d = throttle_decl();
        d["scope"] = "group";
        const auto r = parse(with_throttle(d));
        REQUIRE(r.has_value());
        CHECK(r->throttle()->scope == ThrottleScope::Group);
    }
    // Either count alone is enough; the missing one stays empty.
    {
        auto d = throttle_decl();
        d.erase("limit");
        const auto r = parse(with_throttle(d));
        REQUIRE(r.has_value());
        CHECK(r->throttle()->limit.empty());
        CHECK(r->throttle()->remaining == "X-RateLimit-Remaining");
    }
    {
        auto d = throttle_decl();
        d.erase("remaining");
        const auto r = parse(with_throttle(d));
        REQUIRE(r.has_value());
        CHECK(r->throttle()->limit == "X-RateLimit-Limit");
        CHECK(r->throttle()->remaining.empty());
    }
    // Every reset form by its registry name.
    const std::pair<const char*, ResetForm> forms[] = {{"epoch_seconds", ResetForm::EpochSeconds},
                                                       {"delta_seconds", ResetForm::DeltaSeconds},
                                                       {"http_date", ResetForm::HttpDate}};
    for (const auto& [text, form] : forms) {
        auto d = throttle_decl();
        d["reset"]["form"] = text;
        const auto r = parse(with_throttle(d));
        INFO(text);
        REQUIRE(r.has_value());
        CHECK(r->throttle()->form == form);
    }
    // A declaration sits beside definitions and evidence.
    auto j = example();
    j["throttle"] = throttle_decl();
    const auto both = parse(j);
    REQUIRE(both.has_value());
    CHECK(both->throttle().has_value());
    CHECK(both->receiver_dedup_evidence().has_value());
    CHECK(pack_fault_name(Fault::Throttle) == "throttle");
}

TEST_CASE("T-PACK throttle: every strict rule refuses with its code and place", "[outbound_pack]") {
    // `edit` sets, and `drop` removes, the member of the declaration at a JSON pointer.
    const auto edit = [](const char* pointer, json v) {
        return [pointer, v = std::move(v)](json& j) {
            j["throttle"][json::json_pointer{pointer}] = v;
        };
    };
    const auto drop = [](const char* pointer) {
        return [pointer](json& j) {
            const json::json_pointer p{pointer};
            j["throttle"].at(p.parent_pointer()).erase(p.back());
        };
    };
    run(
        {
            // The shape of the object.
            {"throttle is a number", [](json& j) { j["throttle"] = 5; }, Fault::WrongType,
             "throttle"},
            {"throttle is a string", [](json& j) { j["throttle"] = "x"; }, Fault::WrongType,
             "throttle"},
            {"throttle is an array", [](json& j) { j["throttle"] = json::array(); },
             Fault::WrongType, "throttle"},
            {"throttle is null", [](json& j) { j["throttle"] = nullptr; }, Fault::WrongType,
             "throttle"},
            {"unknown key", edit("/extra", 1), Fault::UnknownKey, "throttle"},
            {"unknown key in reset", edit("/reset/extra", 1), Fault::UnknownKey, "throttle.reset"},
            {"reset is a string", edit("/reset", "X-RateLimit-Reset"), Fault::WrongType,
             "throttle.reset"},
            {"reset is null", edit("/reset", nullptr), Fault::WrongType, "throttle.reset"},
            // A count is required, and the reset with it.
            {"no counts",
             [](json& j) {
                 j["throttle"].erase("limit");
                 j["throttle"].erase("remaining");
             },
             Fault::Throttle, "throttle"},
            {"empty declaration", [](json& j) { j["throttle"] = json::object(); }, Fault::Throttle,
             "throttle"},
            {"a reset alone",
             [](json& j) {
                 j["throttle"] = json{{"reset", throttle_decl()["reset"]}};
             },
             Fault::Throttle, "throttle"},
            {"a scope alone",
             [](json& j) {
                 j["throttle"] = json{{"scope", "group"}};
             },
             Fault::Throttle, "throttle"},
            {"no reset", drop("/reset"), Fault::MissingKey, "throttle.reset"},
            {"no reset header", drop("/reset/header"), Fault::MissingKey, "throttle.reset.header"},
            {"no reset form", drop("/reset/form"), Fault::MissingKey, "throttle.reset.form"},
            // Wrong JSON types.
            {"limit is a number", edit("/limit", 5), Fault::WrongType, "throttle.limit"},
            {"remaining is an array", edit("/remaining", json::array()), Fault::WrongType,
             "throttle.remaining"},
            {"reset header is null", edit("/reset/header", nullptr), Fault::WrongType,
             "throttle.reset.header"},
            {"reset form is a number", edit("/reset/form", 1), Fault::WrongType,
             "throttle.reset.form"},
            {"scope is a number", edit("/scope", 1), Fault::WrongType, "throttle.scope"},
            // Spellings: exact case, closed set.
            {"unknown form", edit("/reset/form", "epoch"), Fault::UnknownName,
             "throttle.reset.form"},
            {"form in another case", edit("/reset/form", "Epoch_Seconds"), Fault::UnknownName,
             "throttle.reset.form"},
            {"empty form", edit("/reset/form", ""), Fault::UnknownName, "throttle.reset.form"},
            {"unknown scope", edit("/scope", "global"), Fault::UnknownName, "throttle.scope"},
            {"scope in another case", edit("/scope", "Group"), Fault::UnknownName,
             "throttle.scope"},
            // Header names: 1 to 64 letters, digits and hyphens.
            {"empty limit name", edit("/limit", ""), Fault::Throttle, "throttle.limit"},
            {"65-byte limit name", edit("/limit", "X" + std::string(64, 'a')), Fault::Throttle,
             "throttle.limit"},
            {"space in a name", edit("/remaining", "X Remaining"), Fault::Throttle,
             "throttle.remaining"},
            {"underscore in a name", edit("/remaining", "X_Remaining"), Fault::Throttle,
             "throttle.remaining"},
            {"colon in a name", edit("/reset/header", "X-Reset:"), Fault::Throttle,
             "throttle.reset.header"},
            {"newline in a name", edit("/limit", "X-Limit\n"), Fault::Throttle, "throttle.limit"},
            {"non-ASCII in a name", edit("/limit", "X-Lim\xC3\xA9t"), Fault::Throttle,
             "throttle.limit"},
            {"empty reset name", edit("/reset/header", ""), Fault::Throttle,
             "throttle.reset.header"},
            // A request header the registry reserves, or a name that reads as a credential.
            {"reserved Content-Type", edit("/limit", "Content-Type"), Fault::Throttle,
             "throttle.limit"},
            {"reserved Host in any case", edit("/remaining", "hOsT"), Fault::Throttle,
             "throttle.remaining"},
            {"reserved Proxy- prefix", edit("/reset/header", "Proxy-Reset"), Fault::Throttle,
             "throttle.reset.header"},
            {"reserved X-Forwarded- prefix", edit("/limit", "X-Forwarded-Limit"), Fault::Throttle,
             "throttle.limit"},
            {"named like authorization", edit("/limit", "X-Authorization-Limit"), Fault::Throttle,
             "throttle.limit"},
            {"named like a token", edit("/remaining", "X-Token-Left"), Fault::Throttle,
             "throttle.remaining"},
            {"named like a token, any case", edit("/remaining", "X-TOKEN-Left"), Fault::Throttle,
             "throttle.remaining"},
            {"named like a bearer", edit("/reset/header", "X-Bearer-Reset"), Fault::Throttle,
             "throttle.reset.header"},
            {"named like a secret", edit("/limit", "X-Secret-Limit"), Fault::Throttle,
             "throttle.limit"},
            {"named like a password", edit("/limit", "X-Password-Limit"), Fault::Throttle,
             "throttle.limit"},
            // The names given must differ.
            {"limit equals remaining", edit("/remaining", "X-RateLimit-Limit"), Fault::Throttle,
             "throttle"},
            {"limit equals remaining in another case", edit("/remaining", "x-ratelimit-limit"),
             Fault::Throttle, "throttle"},
            {"limit equals reset", edit("/reset/header", "X-RateLimit-Limit"), Fault::Throttle,
             "throttle"},
            {"remaining equals reset", edit("/reset/header", "X-RateLimit-Remaining"),
             Fault::Throttle, "throttle"},
        },
        throttled_pack);
    // Equal names are refused only against a name that is given: with one count, a reset of a
    // different name is accepted.
    auto one = throttle_decl();
    one.erase("remaining");
    expect_ok(with_throttle(one));
}

TEST_CASE("T-PACK throttle: name length boundary, and a declaration is root-only",
          "[outbound_pack]") {
    // 64 bytes is accepted, 65 is not (the row above): letters, digits and hyphens.
    auto d = throttle_decl();
    d["limit"] = std::string(64, 'a');
    d["remaining"] = "X-0123456789-" + std::string(10, 'Z');
    expect_ok(with_throttle(d));
    d["limit"] = "a";
    expect_ok(with_throttle(d));
    // The key belongs to the root only.
    auto j = minimal();
    def0(j)["throttle"] = throttle_decl();
    CHECK(fault_of(j).code == Fault::UnknownKey);
    CHECK(fault_of(j).where == "definitions[0]");
    // An older registry version is refused whatever the declaration holds.
    j = throttled_pack();
    j["registry_version"] = 4;
    CHECK(fault_of(j).code == Fault::RegistryVersionTooOld);
}

TEST_CASE("T-PACK throttle: a fault comes before the definitions' and carries no pack value",
          "[outbound_pack]") {
    // The declaration is judged before the definitions, so its fault wins over a bad definition.
    auto j = throttled_pack();
    j["throttle"]["limit"] = "Content-Type";
    def0(j)["method"] = "nope";
    CHECK(fault_of(j).code == Fault::Throttle);
    // With a good declaration the definition's own fault is reported.
    j = throttled_pack();
    def0(j)["method"] = "nope";
    CHECK(fault_of(j).code == Fault::UnknownName);
    CHECK(fault_of(j).where == "definitions[0].method");
    // No place holds a value, a name or an unknown key from the declaration.
    const std::string s = "SENTINEL-7d3b19";
    const std::vector<std::function<void(json&)>> edits = {
        [&](json& t) { t[s] = 1; },
        [&](json& t) { t["reset"][s] = 1; },
        [&](json& t) { t["limit"] = s + " x"; },
        [&](json& t) { t["limit"] = "X-Token-" + s; },
        [&](json& t) { t["remaining"] = s + "\n"; },
        [&](json& t) { t["reset"]["header"] = "Content-Type-" + s + " "; },
        [&](json& t) { t["reset"]["form"] = s; },
        [&](json& t) { t["scope"] = s; },
        [&](json& t) {
            t["limit"] = s;
            t["remaining"] = s;
        },
    };
    for (std::size_t i = 0; i < edits.size(); ++i) {
        auto k = throttled_pack();
        edits[i](k["throttle"]);
        const auto f = fault_of(k);
        INFO("edit " << i << " " << pack_fault_name(f.code) << " at " << f.where);
        CHECK(f.where.find(s) == std::string::npos);
        CHECK(f.definition_id.find(s) == std::string::npos);
    }
}

TEST_CASE("T-PACK evidence: receiver_dedup needs a note; empty, too long, control byte refused; "
          "unused note refused; class none needs none; each EvidenceSource accepted",
          "[outbound_pack]") {
    const auto note = [](const char* key, std::string v) {
        return [key, v = std::move(v)](json& j) {
            j["evidence"]["receiver_dedup"][key] = v;
        };
    };
    run(
        {
            {"no evidence key", [](json& j) { j.erase("evidence"); }, Fault::EvidenceMissing,
             "evidence.receiver_dedup"},
            {"empty evidence object", [](json& j) { j["evidence"] = json::object(); },
             Fault::EvidenceMissing, "evidence.receiver_dedup"},
            {"empty reference", note("reference", ""), Fault::EvidenceInvalid,
             "evidence.receiver_dedup.reference"},
            {"empty note", note("note", ""), Fault::EvidenceInvalid,
             "evidence.receiver_dedup.note"},
            {"reference 257", note("reference", std::string(257, 'r')), Fault::EvidenceInvalid},
            {"note 1025", note("note", std::string(1025, 'n')), Fault::EvidenceInvalid},
            {"LF in reference", note("reference", "a\nb"), Fault::EvidenceInvalid},
            {"DEL in note", note("note", "a\x7F"), Fault::EvidenceInvalid},
        },
        example);
    auto j = example();
    j["evidence"]["receiver_dedup"]["reference"] = std::string(256, 'r');
    j["evidence"]["receiver_dedup"]["note"] = std::string(1024, 'n');
    expect_ok(j);
    j["evidence"]["receiver_dedup"]["note"] = "caf\xC3\xA9";
    expect_ok(j);
    for (std::size_t i = 0; i < static_cast<std::size_t>(EvidenceSource::kCount); ++i) {
        const auto s = static_cast<EvidenceSource>(i);
        auto k = example();
        k["evidence"]["receiver_dedup"]["source"] = name(s);
        const auto r = parse(k);
        REQUIRE(r.has_value());
        CHECK(r->receiver_dedup_evidence()->source == s);
    }
    // A note for a class nothing claims.
    j = minimal();
    j["evidence"] = example()["evidence"];
    const auto unused = fault_of(j);
    CHECK(unused.code == Fault::EvidenceUnused);
    CHECK(unused.where == "evidence.receiver_dedup");
    // Class none needs no note; an empty evidence object claims nothing.
    j = minimal();
    def0(j)["effect"] = "mutation";
    def0(j)["method"] = "post";
    def0(j)["guarantee"] = {{"class", "none"}};
    expect_ok(j);
    j["evidence"] = json::object();
    expect_ok(j);
}

// ---------------------------------------------------------------------------------------------
// Definitions, pointers, what a fault carries
// ---------------------------------------------------------------------------------------------

TEST_CASE("T-PACK one bad definition refuses the whole pack and names its index",
          "[outbound_pack]") {
    auto j = full();
    j["definitions"][2]["method"] = "post"; // a read with POST
    auto f = fault_of(j);
    CHECK(f.code == Fault::Definition);
    CHECK(f.definition == Def::BadMethodForEffect);
    CHECK(f.where == "definitions[2].method");
    CHECK(f.definition_id == "get_record");

    j = full();
    j["definitions"][2]["id"] = "create_record";
    f = fault_of(j);
    CHECK(f.code == Fault::Definition);
    CHECK(f.definition == Def::DuplicateId);
    CHECK(f.where == "definitions[2].id");
    CHECK(f.definition_id == "create_record");

    j = full();
    def0(j)["variables"].push_back(
        {{"name", "spare"}, {"type", "boolean"}, {"data_class", "operational"}});
    f = fault_of(j);
    CHECK(f.code == Fault::Definition);
    CHECK(f.definition == Def::UnusedVariable);
    CHECK(f.where == "definitions[0].variables[4].name");

    // A fault of the parser in a later definition names that definition too.
    j = full();
    j["definitions"][1]["method"] = "nope";
    f = fault_of(j);
    CHECK(f.code == Fault::UnknownName);
    CHECK(f.where == "definitions[1].method");
    CHECK(f.definition_id == "create_keyed");
}

TEST_CASE("T-PACK bad pointer text is BadPointer at each of the three pointer places",
          "[outbound_pack]") {
    const std::pair<const char*, const char*> places[] = {
        {"/definitions/0/rules/0/pointer", "definitions[0].rules[0].pointer"},
        {"/definitions/0/extraction/0/pointer", "definitions[0].extraction[0].pointer"},
        {"/definitions/1/guarantee/body_pointer", "definitions[1].guarantee.body_pointer"}};
    for (const auto& [at, where] : places) {
        for (const std::string& bad :
             {"a"s, "/a~2"s, "/a\nb"s, "/a\x7F"s, "/" + std::string(256, 'a')}) {
            auto j = full();
            j[json::json_pointer{at}] = bad;
            INFO(at);
            const auto f = fault_of(j);
            CHECK(f.code == Fault::BadPointer);
            CHECK(f.where == where);
        }
    }
}

TEST_CASE("T-PACK a fault never carries a pack value", "[outbound_pack]") {
    const std::string s = "SENTINEL-4f9c2e";
    const std::vector<std::function<void(json&)>> edits = {
        [&](json& j) { j[s] = 1; },
        [&](json& j) { j["name"] = s; },
        [&](json& j) { def0(j)[s] = 1; },
        [&](json& j) { def0(j)["id"] = s; },
        [&](json& j) { def0(j)["effect"] = s; },
        [&](json& j) { def0(j)["method"] = s; },
        [&](json& j) { def0(j)["path_segments"][0] = s + "/"; },
        [&](json& j) {
            def0(j)["path_segments"][0] = json{{s, s}};
        },
        [&](json& j) { def0(j)["query"][0]["name"] = s + " x"; },
        [&](json& j) { def0(j)["query"][0]["value"] = s + "\n"; },
        [&](json& j) {
            def0(j)["query"][0]["value"] = json{{"$var", s}};
        },
        [&](json& j) { def0(j)["headers"][0]["name"] = s + " x"; },
        [&](json& j) { def0(j)["headers"][0]["value"][0] = s + "\n"; },
        [&](json& j) { def0(j)["variables"][0]["name"] = s; },
        [&](json& j) { def0(j)["variables"][0]["type"] = s; },
        [&](json& j) {
            def0(j)["body_template"] = json{{s + "\n", 1}};
        },
        [&](json& j) {
            def0(j)["body_template"] = json{{"$var", s}};
        },
        [&](json& j) { def0(j)["rules"][0]["pointer"] = s; },
        [&](json& j) { def0(j)["rules"][0]["literal"] = s + "\n"; },
        [&](json& j) { def0(j)["rules"][0]["outcome"] = s; },
        [&](json& j) { def0(j)["extraction"][0]["name"] = s; },
        [&](json& j) { def0(j)["extraction"][1]["header"] = s + " x"; },
        [&](json& j) { def0(j)["guarantee"]["header"] = s + " x"; },
        [&](json& j) { def0(j)["guarantee"]["scope"] = s; },
        [&](json& j) { j["evidence"][s] = 1; },
        [&](json& j) { j["evidence"]["receiver_dedup"][s] = 1; },
        [&](json& j) { j["evidence"]["receiver_dedup"]["source"] = s; },
        [&](json& j) { j["evidence"]["receiver_dedup"]["note"] = s + "\n"; },
    };
    for (std::size_t i = 0; i < edits.size(); ++i) {
        auto j = full();
        edits[i](j);
        const auto f = fault_of(j);
        INFO("edit " << i << " " << pack_fault_name(f.code) << " at " << f.where);
        CHECK(f.where.find(s) == std::string::npos);
        CHECK(f.definition_id.find(s) == std::string::npos);
    }
    // An id that is not a valid identifier is not echoed; a valid one is.
    auto j = full();
    def0(j)["id"] = "Not An Id";
    def0(j)["extra"] = 1;
    CHECK(fault_of(j).definition_id.empty());
    def0(j)["id"] = "good_id";
    CHECK(fault_of(j).definition_id == "good_id");
}

// ---------------------------------------------------------------------------------------------
// load_packs
// ---------------------------------------------------------------------------------------------

TEST_CASE("T-PACK load_packs: order, first fault names the file, duplicate pack name refused, "
          "empty input gives no packs",
          "[outbound_pack]") {
    using Files = std::vector<std::pair<std::string, std::string>>;
    const auto none = load_packs(Files{});
    REQUIRE(none.has_value());
    CHECK(none->empty());

    const Files two{{"a.json", kMinimal}, {"b.json", kExample}};
    const auto ok = load_packs(two);
    REQUIRE(ok.has_value());
    REQUIRE(ok->size() == 2);
    CHECK((*ok)[0].name() == "tiny");
    CHECK((*ok)[1].name() == "example_api");
    CHECK((*ok)[1].definitions()[0].id == "create_record");

    const Files bad{{"a.json", kMinimal}, {"b.json", "{}"}, {"c.json", "["}};
    const auto f = load_packs(bad);
    REQUIRE_FALSE(f.has_value());
    CHECK(f.error().file == "b.json");
    CHECK(f.error().fault.code == Fault::MissingKey);

    const Files dup{{"a.json", kMinimal}, {"b.json", kExample}, {"c.json", kMinimal}};
    const auto d = load_packs(dup);
    REQUIRE_FALSE(d.has_value());
    CHECK(d.error().file == "c.json");
    CHECK(d.error().fault.code == Fault::DuplicatePackName);
    CHECK(d.error().fault.where == "name");
}

// ---------------------------------------------------------------------------------------------
// Class ProbeReconcile, key filters and probe matches
// ---------------------------------------------------------------------------------------------

namespace {

auto set_at(const char* at, json v) {
    return [at, v = std::move(v)](json& j) {
        j[json::json_pointer{at}] = v;
    };
}

auto erase_at(const char* at, const char* key) {
    return [at, key](json& j) {
        j.at(json::json_pointer{at}).erase(key);
    };
}

} // namespace

TEST_CASE("T-PACK probe class: the documented spelling parses and maps to the model",
          "[outbound_pack][outbound_probe]") {
    const auto r = parse_pack(kProbe);
    REQUIRE(r.has_value());
    CHECK(r->name() == "probe_api");
    // The class needs no evidence note.
    CHECK_FALSE(r->receiver_dedup_evidence().has_value());
    REQUIRE(r->definitions().size() == 2);

    const auto& m = r->definitions()[0];
    CHECK(m.effect == Effect::Mutation);
    REQUIRE(m.guarantee.has_value());
    REQUIRE(std::holds_alternative<ProbeReconcileDecl>(*m.guarantee));
    CHECK(guarantee_class(*m.guarantee) == GuaranteeClass::ProbeReconcile);
    const auto& c = std::get<ProbeReconcileDecl>(*m.guarantee);
    CHECK(c.body_pointer.text == "/ref");
    CHECK(c.probe == "find_record");
    CHECK(c.settle_delay == std::chrono::seconds{30});
    CHECK(c.on_absent == OnAbsent::Hold);
    CHECK_FALSE(m.matches.has_value());

    const auto& p = r->definitions()[1];
    CHECK(p.effect == Effect::Read);
    CHECK_FALSE(p.guarantee.has_value());
    REQUIRE(p.query.size() == 2);
    CHECK(p.query[0].name == "filter");
    REQUIRE(std::holds_alternative<KeyFilter>(p.query[0].value));
    CHECK(std::get<KeyFilter>(p.query[0].value).field == "ref");
    CHECK(std::get<Constant>(p.query[1].value).text == "2");
    REQUIRE(p.matches.has_value());
    CHECK(p.matches->result_pointer.text == "/result");
    CHECK(p.matches->key_pointer.text == "/ref");
    REQUIRE(p.matches->reference_pointer.has_value());
    CHECK(p.matches->reference_pointer->text == "/id");

    // The reference pointer is optional; the result pointer may be the document root.
    auto j = probe();
    def1(j)["matches"].erase("reference_pointer");
    def1(j)["matches"]["result_pointer"] = "";
    const auto q = parse(j);
    REQUIRE(q.has_value());
    REQUIRE(q->definitions().size() == 2);
    REQUIRE(q->definitions()[1].matches.has_value());
    CHECK_FALSE(q->definitions()[1].matches->reference_pointer.has_value());
    CHECK(q->definitions()[1].matches->result_pointer.text.empty());

    // The class sits beside the other two in one pack, with the note the other one needs.
    auto both = full();
    both["definitions"].push_back(probe()["definitions"][0]);
    both["definitions"].push_back(probe()["definitions"][1]);
    expect_ok(both);
    // The wait bounds are both accepted.
    for (const int seconds : {1, 3600}) {
        auto k = probe();
        def0(k)["guarantee"]["settle_delay_seconds"] = seconds;
        INFO(seconds);
        expect_ok(k);
    }
}

TEST_CASE("T-PACK probe class: every enumerator spelling the registry has parses",
          "[outbound_pack][outbound_probe]") {
    for (std::size_t i = 0; i < static_cast<std::size_t>(OnAbsent::kCount); ++i) {
        auto j = probe();
        def0(j)["guarantee"]["on_absent"] = name(static_cast<OnAbsent>(i));
        INFO(name(static_cast<OnAbsent>(i)));
        expect_ok(j);
    }
    // The class name is the registry's, and no other spelling of it parses.
    auto j = probe();
    def0(j)["guarantee"]["class"] = name(GuaranteeClass::ProbeReconcile);
    expect_ok(j);
    for (const char* bad : {"Probe_Reconcile", "probe-reconcile", "probe", "probe_and_reconcile"}) {
        auto k = probe();
        def0(k)["guarantee"]["class"] = bad;
        INFO(bad);
        CHECK(fault_of(k).code == Fault::UnknownName);
    }
    // Unknown on_absent spellings, wrong case, empty and a name that does not exist yet.
    for (const char* bad :
         {"Hold", "HOLD", "resend", "release", "unknown", "kCount", "", " hold"}) {
        auto k = probe();
        def0(k)["guarantee"]["on_absent"] = bad;
        INFO(bad);
        const auto f = fault_of(k);
        CHECK(f.code == Fault::UnknownName);
        CHECK(f.where == "definitions[0].guarantee.on_absent");
    }
}

TEST_CASE("T-PACK probe class: an unknown or misplaced key is refused",
          "[outbound_pack][outbound_probe]") {
    run(
        {
            {"guarantee", set_at("/definitions/0/guarantee/extra", 1), Fault::UnknownKey,
             "definitions[0].guarantee"},
            {"a carrier", set_at("/definitions/0/guarantee/carrier", "header"), Fault::UnknownKey,
             "definitions[0].guarantee"},
            {"a scope", set_at("/definitions/0/guarantee/scope", "account"), Fault::UnknownKey,
             "definitions[0].guarantee"},
            {"a same_key_diff", set_at("/definitions/0/guarantee/same_key_diff", "refused"),
             Fault::UnknownKey, "definitions[0].guarantee"},
            {"a window", set_at("/definitions/0/guarantee/window_seconds", 60), Fault::UnknownKey,
             "definitions[0].guarantee"},
            {"a header", set_at("/definitions/0/guarantee/header", "Idempotency-Key"),
             Fault::UnknownKey, "definitions[0].guarantee"},
            {"matches", set_at("/definitions/1/matches/extra", 1), Fault::UnknownKey,
             "definitions[1].matches"},
            {"matches key of a guarantee",
             set_at("/definitions/0/guarantee/matches", json::object()), Fault::UnknownKey,
             "definitions[0].guarantee"},
            {"the probe keys on class none",
             [](json& j) {
                 def0(j)["guarantee"] = {{"class", "none"}, {"probe", "find_record"}};
             },
             Fault::UnknownKey, "definitions[0].guarantee"},
            {"the settle delay on class none",
             [](json& j) {
                 def0(j)["guarantee"] = {{"class", "none"}, {"settle_delay_seconds", 30}};
             },
             Fault::UnknownKey, "definitions[0].guarantee"},
            {"on_absent on class none",
             [](json& j) {
                 def0(j)["guarantee"] = {{"class", "none"}, {"on_absent", "hold"}};
             },
             Fault::UnknownKey, "definitions[0].guarantee"},
            {"a body pointer on class none",
             [](json& j) {
                 def0(j)["guarantee"] = {{"class", "none"}, {"body_pointer", "/ref"}};
             },
             Fault::UnknownKey, "definitions[0].guarantee"},
        },
        probe);
    // The three keys of the class are refused on a receiver-dedup guarantee, whatever the carrier.
    for (const auto& [key, value] : std::vector<std::pair<const char*, json>>{
             {"probe", "find_record"}, {"settle_delay_seconds", 30}, {"on_absent", "hold"}}) {
        for (const char* at : {"/definitions/0/guarantee", "/definitions/1/guarantee"}) {
            auto j = full();
            j[json::json_pointer{at}][key] = value;
            INFO(key << " at " << at);
            const auto f = fault_of(j);
            CHECK(f.code == Fault::UnknownKey);
            CHECK(f.where == std::string{"definitions["} + at[13] + "].guarantee");
        }
    }
    // A key of the class on a pack whose definition has no guarantee object at all is a plain
    // unknown key of the definition.
    auto j = probe();
    def1(j)["probe"] = "find_record";
    CHECK(fault_of(j).code == Fault::UnknownKey);
    CHECK(fault_of(j).where == "definitions[1]");
}

TEST_CASE("T-PACK probe class: every required key is required, one row per key",
          "[outbound_pack][outbound_probe]") {
    run(
        {
            {"class", erase_at("/definitions/0/guarantee", "class"), Fault::MissingKey,
             "definitions[0].guarantee.class"},
            {"body_pointer", erase_at("/definitions/0/guarantee", "body_pointer"),
             Fault::MissingKey, "definitions[0].guarantee.body_pointer"},
            {"probe", erase_at("/definitions/0/guarantee", "probe"), Fault::MissingKey,
             "definitions[0].guarantee.probe"},
            {"settle_delay_seconds", erase_at("/definitions/0/guarantee", "settle_delay_seconds"),
             Fault::MissingKey, "definitions[0].guarantee.settle_delay_seconds"},
            {"on_absent", erase_at("/definitions/0/guarantee", "on_absent"), Fault::MissingKey,
             "definitions[0].guarantee.on_absent"},
            {"result_pointer", erase_at("/definitions/1/matches", "result_pointer"),
             Fault::MissingKey, "definitions[1].matches.result_pointer"},
            {"key_pointer", erase_at("/definitions/1/matches", "key_pointer"), Fault::MissingKey,
             "definitions[1].matches.key_pointer"},
        },
        probe);
    // An empty guarantee object and an empty matches object name their first missing key.
    auto j = probe();
    def0(j)["guarantee"] = {{"class", "probe_reconcile"}};
    CHECK(fault_of(j).code == Fault::MissingKey);
    j = probe();
    def1(j)["matches"] = json::object();
    CHECK(fault_of(j).code == Fault::MissingKey);
    CHECK(fault_of(j).where == "definitions[1].matches.result_pointer");
}

TEST_CASE("T-PACK probe class: a value of the wrong type, range or spelling is refused",
          "[outbound_pack][outbound_probe]") {
    run(
        {
            {"body_pointer a number", set_at("/definitions/0/guarantee/body_pointer", 1),
             Fault::WrongType, "definitions[0].guarantee.body_pointer"},
            {"body_pointer null", set_at("/definitions/0/guarantee/body_pointer", nullptr),
             Fault::WrongType},
            {"body_pointer text", set_at("/definitions/0/guarantee/body_pointer", "ref"),
             Fault::BadPointer, "definitions[0].guarantee.body_pointer"},
            {"probe a number", set_at("/definitions/0/guarantee/probe", 1), Fault::WrongType,
             "definitions[0].guarantee.probe"},
            {"probe null", set_at("/definitions/0/guarantee/probe", nullptr), Fault::WrongType},
            {"probe an array", set_at("/definitions/0/guarantee/probe", json::array()),
             Fault::WrongType},
            {"settle delay a string", set_at("/definitions/0/guarantee/settle_delay_seconds", "30"),
             Fault::WrongType, "definitions[0].guarantee.settle_delay_seconds"},
            {"settle delay a float", set_at("/definitions/0/guarantee/settle_delay_seconds", 30.5),
             Fault::WrongType},
            {"settle delay null", set_at("/definitions/0/guarantee/settle_delay_seconds", nullptr),
             Fault::WrongType},
            {"settle delay a boolean",
             set_at("/definitions/0/guarantee/settle_delay_seconds", true), Fault::WrongType},
            {"settle delay above int64",
             set_at("/definitions/0/guarantee/settle_delay_seconds", UINT64_MAX), Fault::BadNumber,
             "definitions[0].guarantee.settle_delay_seconds"},
            {"on_absent a number", set_at("/definitions/0/guarantee/on_absent", 0),
             Fault::WrongType, "definitions[0].guarantee.on_absent"},
            {"on_absent null", set_at("/definitions/0/guarantee/on_absent", nullptr),
             Fault::WrongType},
            {"on_absent a boolean", set_at("/definitions/0/guarantee/on_absent", true),
             Fault::WrongType},
            {"class a number", set_at("/definitions/0/guarantee/class", 2), Fault::WrongType},
            {"matches an array", set_at("/definitions/1/matches", json::array()), Fault::WrongType,
             "definitions[1].matches"},
            {"matches a string", set_at("/definitions/1/matches", "a"), Fault::WrongType,
             "definitions[1].matches"},
            {"matches null", set_at("/definitions/1/matches", nullptr), Fault::WrongType,
             "definitions[1].matches"},
            {"result_pointer a number", set_at("/definitions/1/matches/result_pointer", 1),
             Fault::WrongType, "definitions[1].matches.result_pointer"},
            {"result_pointer null", set_at("/definitions/1/matches/result_pointer", nullptr),
             Fault::WrongType},
            {"result_pointer text", set_at("/definitions/1/matches/result_pointer", "result"),
             Fault::BadPointer, "definitions[1].matches.result_pointer"},
            {"key_pointer a number", set_at("/definitions/1/matches/key_pointer", 1),
             Fault::WrongType, "definitions[1].matches.key_pointer"},
            {"key_pointer text", set_at("/definitions/1/matches/key_pointer", "ref"),
             Fault::BadPointer, "definitions[1].matches.key_pointer"},
            {"reference_pointer a number", set_at("/definitions/1/matches/reference_pointer", 1),
             Fault::WrongType, "definitions[1].matches.reference_pointer"},
            {"reference_pointer null", set_at("/definitions/1/matches/reference_pointer", nullptr),
             Fault::WrongType},
            {"reference_pointer text", set_at("/definitions/1/matches/reference_pointer", "id"),
             Fault::BadPointer, "definitions[1].matches.reference_pointer"},
            {"a pointer with a bad escape", set_at("/definitions/1/matches/key_pointer", "/a~2"),
             Fault::BadPointer, "definitions[1].matches.key_pointer"},
        },
        probe);
}

TEST_CASE("T-PACK key filter part: only {\"$key_filter\":\"<field>\"} is a part",
          "[outbound_pack][outbound_probe]") {
    const std::vector<std::pair<json, const char*>> bad = {
        {json{{"$key_filter", 1}}, "a number"},
        {json{{"$key_filter", true}}, "a boolean"},
        {json{{"$key_filter", nullptr}}, "null"},
        {json{{"$key_filter", json::array({"ref"})}}, "an array"},
        {json{{"$key_filter", json::object()}}, "an object"},
        {json{{"$key_filter", "ref"}, {"b", 1}}, "two keys"},
        {json{{"$key_filters", "ref"}}, "a misspelt name"},
        {json{{"$KEY_FILTER", "ref"}}, "another case"},
    };
    for (const auto& [part, label] : bad) {
        auto j = probe();
        def1(j)["query"][0]["value"] = part;
        INFO(label);
        const auto f = fault_of(j);
        CHECK(f.code == Fault::BadPart);
        CHECK(f.where == "definitions[1].query[0].value");
    }
    // Every place a part can stand reads the placeholder; the validator then judges the place.
    const auto where = [](json j, const char* at) {
        j[json::json_pointer{at}] = json{{"$key_filter", "ref"}};
        return fault_of(j);
    };
    for (const char* at : {"/definitions/1/path_segments/0", "/definitions/0/path_segments/0",
                           "/definitions/0/query/0/value"}) {
        auto j = probe();
        if (std::string_view{at} == "/definitions/0/query/0/value")
            def0(j)["query"] = json::array({json{{"name", "q"}, {"value", "x"}}});
        INFO(at);
        const auto f = where(j, at);
        CHECK(f.code == Fault::Definition);
        CHECK(f.definition == Def::KeyFilterFault);
    }
    auto h = probe();
    def1(h)["headers"] = json::array(
        {json{{"name", "X-F"}, {"value", json::array({json{{"$key_filter", "ref"}}})}}});
    CHECK(fault_of(h).definition == Def::KeyFilterFault);
}

TEST_CASE("T-PACK probe class: the validator's refusals reach the pack with their place",
          "[outbound_pack][outbound_probe]") {
    run_def(
        {
            // The wait.
            {"settle delay 0", set_at("/definitions/0/guarantee/settle_delay_seconds", 0),
             Def::BoundOutOfRange},
            {"settle delay -1", set_at("/definitions/0/guarantee/settle_delay_seconds", -1),
             Def::BoundOutOfRange},
            {"settle delay 3601", set_at("/definitions/0/guarantee/settle_delay_seconds", 3601),
             Def::BoundOutOfRange},
            // The key in the body.
            {"body pointer not the key", set_at("/definitions/0/guarantee/body_pointer", "/other"),
             Def::KeyPointerFault},
            {"no wire key in the body", [](json& j) { def0(j)["body_template"].erase("ref"); },
             Def::KeyPointerFault},
            {"two wire keys in the body",
             [](json& j) {
                 def0(j)["body_template"]["again"] = json{{"$wire_key", true}};
             },
             Def::KeyPointerFault},
            // The probe name and the set rule.
            {"probe not an identifier", set_at("/definitions/0/guarantee/probe", "Find Record"),
             Def::ProbeReferenceFault, "definitions[0].guarantee.probe"},
            {"probe empty", set_at("/definitions/0/guarantee/probe", ""), Def::ProbeReferenceFault,
             "definitions[0].guarantee.probe"},
            {"probe names no member", set_at("/definitions/0/guarantee/probe", "missing"),
             Def::ProbeReferenceFault, "definitions[0].guarantee.probe"},
            {"probe names a read without matches",
             [](json& j) {
                 j["definitions"].push_back(
                     json{{"id", "plain_read"}, {"effect", "read"}, {"method", "get"}});
                 def0(j)["guarantee"]["probe"] = "plain_read";
             },
             Def::ProbeReferenceFault, "definitions[0].guarantee.probe"},
            {"probe names the mutation itself",
             set_at("/definitions/0/guarantee/probe", "create_ticket"), Def::ProbeReferenceFault,
             "definitions[0].guarantee.probe"},
            // Where `matches` may stand.
            {"matches on a mutation", [](json& j) { def0(j)["matches"] = def1(j)["matches"]; },
             Def::ProbeMatchFault, "definitions[0].matches"},
            {"matches on a head read", set_at("/definitions/1/method", "head"),
             Def::ProbeMatchFault, "definitions[1].matches"},
            {"matches on a read with a variable",
             [](json& j) {
                 def1(j)["variables"] = json::array(
                     {json{{"name", "x"}, {"type", "boolean"}, {"data_class", "operational"}}});
                 def1(j)["query"][1]["value"] = json{{"$var", "x"}};
             },
             Def::ProbeMatchFault, "definitions[1].matches"},
            // The pointers.
            {"key pointer the root", set_at("/definitions/1/matches/key_pointer", ""),
             Def::ProbeMatchFault, "definitions[1].matches.key_pointer"},
            {"reference pointer the root", set_at("/definitions/1/matches/reference_pointer", ""),
             Def::ProbeMatchFault, "definitions[1].matches.reference_pointer"},
            // The key filter.
            {"no key filter", [](json& j) { def1(j)["query"].erase(0); }, Def::KeyFilterFault,
             "definitions[1].query"},
            {"two key filters",
             [](json& j) {
                 def1(j)["query"].push_back(
                     json{{"name", "alt"}, {"value", json{{"$key_filter", "ref"}}}});
             },
             Def::KeyFilterFault, "definitions[1].query"},
            {"a key filter on a read without matches", [](json& j) { def1(j).erase("matches"); },
             Def::KeyFilterFault},
            {"a key filter on a mutation",
             [](json& j) {
                 def0(j)["query"] =
                     json::array({json{{"name", "f"}, {"value", json{{"$key_filter", "ref"}}}}});
             },
             Def::KeyFilterFault},
            {"a key filter field starting with a digit",
             set_at("/definitions/1/query/0/value/$key_filter", "1ref"), Def::KeyFilterFault},
            {"a key filter field with a space",
             set_at("/definitions/1/query/0/value/$key_filter", "a b"), Def::KeyFilterFault},
            {"a key filter field with an equals sign",
             set_at("/definitions/1/query/0/value/$key_filter", "a=b"), Def::KeyFilterFault},
            {"a key filter field that is empty",
             set_at("/definitions/1/query/0/value/$key_filter", ""), Def::KeyFilterFault},
            {"a key filter field of 65 bytes",
             set_at("/definitions/1/query/0/value/$key_filter", std::string(65, 'a')),
             Def::KeyFilterFault},
        },
        probe);
    // The longest field is 64 bytes.
    auto j = probe();
    def1(j)["query"][0]["value"]["$key_filter"] = std::string(64, 'a');
    expect_ok(j);
    // A probe-and-reconcile mutation whose probe is declared later, or earlier, in the pack.
    j = probe();
    std::swap(j["definitions"][0], j["definitions"][1]);
    expect_ok(j);
    // The fault of a later member names the member's index.
    j = probe();
    const json check_copy = def1(j);
    j["definitions"].push_back(check_copy);
    j["definitions"][2]["id"] = "other_read";
    j["definitions"][2]["matches"]["key_pointer"] = "";
    CHECK(fault_of(j).where == "definitions[2].matches.key_pointer");
    CHECK(fault_of(j).definition_id == "other_read");
}

TEST_CASE("T-PACK probe class: a note is not claimed by the class, and a dedup note still is",
          "[outbound_pack][outbound_probe]") {
    // A note nothing claims is refused, so a probe pack may not carry one.
    auto j = probe();
    j["evidence"] = json{
        {"receiver_dedup",
         json{{"source", "recorded_test"}, {"reference", "run 1"}, {"note", "Replayed twice."}}}};
    CHECK(fault_of(j).code == Fault::EvidenceUnused);
    // A class ProbeReconcile definition does not satisfy a receiver-dedup definition's need.
    auto both = full();
    both.erase("evidence");
    both["definitions"].push_back(probe()["definitions"][0]);
    both["definitions"].push_back(probe()["definitions"][1]);
    CHECK(fault_of(both).code == Fault::EvidenceMissing);
}

TEST_CASE("T-PACK every fault code has a name", "[outbound_pack]") {
    for (std::size_t i = 0; i < static_cast<std::size_t>(Fault::kCount); ++i) {
        INFO("code " << i);
        const auto n = pack_fault_name(static_cast<Fault>(i));
        CHECK(n != "unknown");
        CHECK_FALSE(n.empty());
        for (std::size_t j = 0; j < i; ++j)
            CHECK(pack_fault_name(static_cast<Fault>(j)) != n);
    }
    CHECK(pack_fault_name(Fault::kCount) == "unknown");
    for (std::size_t i = 0; i < static_cast<std::size_t>(Def::kCount); ++i) {
        INFO("definition code " << i);
        const auto n = definition_fault_name(static_cast<Def>(i));
        CHECK(n != "unknown");
        CHECK_FALSE(n.empty());
        for (std::size_t j = 0; j < i; ++j)
            CHECK(definition_fault_name(static_cast<Def>(j)) != n);
    }
    CHECK(definition_fault_name(Def::kCount) == "unknown");
}

TEST_CASE("T-PACK every shipped pack parses", "[outbound_pack]") {
    // Every embedded pack must parse and validate: a pack the strict parser or the definition
    // validator refuses fails here, as it makes the server refuse to start (server.cpp).
    const auto r = load_packs(yuzu::server::kBundledOutboundPacks);
    if (!r.has_value())
        INFO(r.error().file << ": " << pack_fault_name(r.error().fault.code) << " at "
                            << r.error().fault.where);
    REQUIRE(r.has_value());
    CHECK(r->size() == yuzu::server::kBundledOutboundPacks.size());
}

TEST_CASE("pack: registry_version is the number the document declares", "[outbound_pack]") {
    // The accessor returns the number in the document, which is not the pack's version or its
    // definition count, and not a constant: the parser accepts 6, 7 and 8, and each reads back as
    // itself.
    for (const char* text : {kExample, kFull, kMinimal, kProbe}) {
        const auto r = parse_pack(text);
        REQUIRE(r.has_value());
        CHECK(r->registry_version() == 6);
        CHECK(r->registry_version() == json::parse(text)["registry_version"].get<std::uint32_t>());

        auto newer = json::parse(text);
        newer["registry_version"] = 7;
        const auto r7 = parse_pack(newer.dump());
        REQUIRE(r7.has_value());
        CHECK(r7->registry_version() == 7);
        newer["registry_version"] = 8;
        const auto r8 = parse_pack(newer.dump());
        REQUIRE(r8.has_value());
        CHECK(r8->registry_version() == 8);
    }
    {
        const auto r = parse_pack(kJob);
        REQUIRE(r.has_value());
        CHECK(r->registry_version() == 8);
    }
    for (const auto& [file, bytes] : yuzu::server::kBundledOutboundPacks) {
        INFO(file);
        const auto r = parse_pack(bytes);
        REQUIRE(r.has_value());
        CHECK(r->registry_version() == json::parse(bytes)["registry_version"].get<std::uint32_t>());
    }
}

TEST_CASE("catalogue: a definition is found by pack name and id", "[outbound_pack]") {
    const auto make = [](json j, const char* pack_name) {
        j["name"] = pack_name;
        auto r = parse(j);
        REQUIRE(r.has_value());
        return std::move(*r);
    };
    std::vector<Pack> packs;
    packs.push_back(make(minimal(), "first"));
    auto other = minimal();
    other["definitions"][0]["method"] = "head";
    packs.push_back(make(std::move(other), "second"));
    const DefinitionCatalogue catalogue{std::move(packs)};

    const auto* a = catalogue.find("first", "ping");
    const auto* b = catalogue.find("second", "ping");
    REQUIRE(a != nullptr);
    REQUIRE(b != nullptr);
    CHECK(a != b);
    CHECK(a->method == HttpMethod::Get);
    CHECK(b->method == HttpMethod::Head);
    CHECK(catalogue.find("first", "pong") == nullptr);
    CHECK(catalogue.find("third", "ping") == nullptr);
    CHECK(catalogue.find("", "") == nullptr);
    CHECK(DefinitionCatalogue{{}}.find("first", "ping") == nullptr);
}
