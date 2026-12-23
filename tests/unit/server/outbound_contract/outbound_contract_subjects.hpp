#pragma once

/// @file outbound_contract_subjects.hpp
/// The per-vendor data of the vendor contract suite (test_outbound_contract.cpp): one `Subject` for
/// each pack the suite runs over. A subject holds where its pack bytes come from, what the pack
/// declares, the variable values to render with and the request those values must produce, the
/// credential its connection would hold, and the canned responses with the verdict each must
/// draw. Every expected value is written out by hand from the vendor's documented shape and the
/// encoder rules, never taken from the code under test.
///
/// The two subjects:
///  - `servicenow_table`: the shipped pack, read from `kBundledOutboundPacks` (the bytes the server
///    embeds), guarantee class none, Basic auth, two definitions (an incident and a normal change).
///    Both write the Yuzu request id and a constant display name into the record's correlation
///    fields.
///  - `fixture_event_api`: a synthetic second vendor shape read from the test fixture directory
///    (`YUZU_TEST_FIXTURE_DIR`), guarantee class receiver_dedup with a header key carrier, an API
///    key header. It is not embedded in the server.
///
/// This file lives in a subdirectory of tests/unit/server on purpose: vendor-shaped data belongs
/// outside the files the neutrality check of tests/test_outbound_seam_lexical.py covers.
/// The canned vendor answers are test inputs written from the vendor's documented shape; nothing
/// has been run against a real instance.

#include "bundled_content.hpp"
#include "outbound_outcome_rules.hpp"
#include "outbound_registry.hpp"
#include "outbound_render.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::test::outbound_contract {

namespace ob = yuzu::server::outbound;

using Headers = std::vector<std::pair<std::string, std::string>>;

/// The wire key every render in the suite is given. A definition without a receiver-dedup
/// guarantee ignores it (the suite checks that); one with the guarantee needs a valid key.
inline constexpr std::string_view kProbeKey = "wirekey-0123456789";

/// The Yuzu request id every render in the suite is given. A definition without the request id
/// placeholder ignores it (the suite checks that); one with it writes it into the body.
inline constexpr std::string_view kProbeRequestId = "3f2b8c1e-5a47-4d09-9b6e-7c1d2a8e4f60";

/// One declared variable as the pack must declare it, and a valid value to render it with.
struct VariableExpect {
    std::string name;
    ob::VariableType type;
    ob::DataClass data_class;
    std::string value;
};

/// A value that must be refused with `fault` when it replaces the variable's valid value.
struct RefusedValue {
    std::string name;
    std::string value;
    ob::RenderFault fault;
};

/// A value at the edge of the variable's bound that must still render.
struct EdgeValue {
    std::string name;
    std::string value;
};

/// One definition of a pack and the request its valid values must render to (path prefix empty).
struct DefinitionData {
    std::string id;
    std::vector<VariableExpect> variables;
    std::string path_and_query;
    Headers headers; ///< the rendered headers in order, the credential and Content-Type excluded
    std::string body;
    std::vector<RefusedValue> refused;
    std::vector<EdgeValue> edges;
};

/// What a pack declares for the guarantee class of every definition in it.
struct GuaranteeData {
    bool receiver_dedup = false; ///< false: class none (class D)
    std::string header;          ///< receiver_dedup: the key's carrier header
    ob::DedupScope scope = ob::DedupScope::Credential;
    ob::SameKeyDifferentPayload same_key_diff = ob::SameKeyDifferentPayload::Undocumented;
    std::chrono::seconds window{0};
    ob::EvidenceSource evidence_source = ob::EvidenceSource::VendorDocumentation;
    std::string evidence_reference;
};

/// The credential a connection to the vendor would hold, and the header it must arrive in.
struct AuthData {
    ob::AuthScheme scheme = ob::AuthScheme::None;
    std::string header_name; ///< ApiKeyHeader: the header that carries the key
    std::string user;
    std::string secret;
    std::string wire_header;       ///< the header the credential arrives in
    std::string wire_header_value; ///< its exact value
};

/// A canned response and the verdict it must draw from every definition of the subject.
struct ResponseRow {
    int status = 0;
    Headers headers;
    std::string body;
    ob::ContractOutcome outcome = ob::ContractOutcome::Ambiguous;
    bool by_rule = false;
    std::optional<std::size_t> rule_index;
    bool undecidable = false;
    std::optional<std::string> reference;
    std::optional<ob::ExtractFault> fault; ///< the one fault of the reference extraction, if any
    std::optional<std::chrono::seconds> retry_after;
};

struct Subject {
    std::string label;
    std::string pack_name;
    std::uint32_t pack_version = 0;
    std::optional<std::string> (*load)() = nullptr; ///< the pack bytes; nullopt when not found
    GuaranteeData guarantee;
    AuthData auth;
    std::string wire_key_header;     ///< header the wire key travels in; empty: the pack sends none
    std::string reference_name;      ///< the name of the reference extraction
    bool request_id_in_body = false; ///< the pack writes the request id into the body
    std::vector<DefinitionData> definitions;
    ResponseRow success;                   ///< the declared success, rule 0
    std::vector<ResponseRow> declared;     ///< the other declared rules
    std::vector<ResponseRow> maybe_effect; ///< statuses that may have had an effect
    std::vector<ResponseRow> unreadable;   ///< a success that cannot be read
    std::vector<ResponseRow> extraction;   ///< the reference read only from its declared place
};

namespace detail {

inline std::string repeat(char c, std::size_t n) {
    // Parentheses on purpose: braces would pick the initializer_list<char> constructor.
    std::string out(n, c);
    return out;
}

inline ResponseRow row(int status, std::string body, ob::ContractOutcome outcome) {
    ResponseRow r;
    r.status = status;
    r.body = std::move(body);
    r.outcome = outcome;
    return r;
}

/// The row was decided by the rule at `index`.
inline ResponseRow by_rule(ResponseRow r, std::size_t index) {
    r.by_rule = true;
    r.rule_index = index;
    return r;
}

inline ResponseRow with_reference(ResponseRow r, std::string reference) {
    r.reference = std::move(reference);
    return r;
}

inline ResponseRow with_fault(ResponseRow r, ob::ExtractFault fault) {
    r.fault = fault;
    return r;
}

inline ResponseRow with_header(ResponseRow r, std::string name, std::string value) {
    r.headers.emplace_back(std::move(name), std::move(value));
    return r;
}

inline ResponseRow with_retry_after(ResponseRow r, std::chrono::seconds delay) {
    r.retry_after = delay;
    return r;
}

inline ResponseRow undecidable(ResponseRow r) {
    r.undecidable = true;
    return r;
}

/// Statuses that may have had an effect: none is on the validator's no-effect list, so every one
/// reads Ambiguous, by no rule.
inline std::vector<ResponseRow> maybe_effect_rows() {
    std::vector<ResponseRow> out;
    for (const int status : {408, 409, 500, 502, 503, 504}) {
        out.push_back(row(status, R"json({"error":{"message":"not settled"}})json",
                          ob::ContractOutcome::Ambiguous));
    }
    return out;
}

inline std::optional<std::string> read_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        return std::nullopt;
    }
    return std::string{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
}

/// The bytes of the shipped pack file `name`, as the server embeds them.
inline std::optional<std::string> bundled_pack(std::string_view name) {
    for (const auto& [file, bytes] : yuzu::server::kBundledOutboundPacks) {
        if (file == name) {
            return bytes;
        }
    }
    return std::nullopt;
}

inline std::optional<std::string> load_servicenow() {
    return bundled_pack("servicenow-table.json");
}

inline std::optional<std::string> load_fixture() {
    return read_file(std::filesystem::path{YUZU_TEST_FIXTURE_DIR} / "outbound-contract" /
                     "fixture_event_api.json");
}

inline std::vector<ResponseRow> servicenow_declared() {
    using O = ob::ContractOutcome;
    return {
        by_rule(
            row(401, R"json({"error":{"message":"User Not Authenticated"}})json", O::AuthFailed),
            1),
        with_retry_after(with_header(by_rule(row(429, "", O::Throttled), 2), "Retry-After", "30"),
                         std::chrono::seconds{30}),
        by_rule(row(400, R"json({"error":{"message":"Invalid request"}})json", O::Rejected), 3),
        // A 403 or a 404 may follow a record that was created, so the pack reads both as ambiguous
        // (waits for an operator), not as a refusal.
        by_rule(row(403, R"json({"error":{"message":"Insufficient rights"}})json", O::Ambiguous),
                4),
        by_rule(row(404, R"json({"error":{"message":"No Record found"}})json", O::Ambiguous), 4),
    };
}

inline std::vector<ResponseRow> servicenow_unreadable() {
    using O = ob::ContractOutcome;
    return {
        // The 201 rule reads /result/number: nothing there, so no rule matches and the table
        // reads a 2xx as an assumed effect.
        row(201, R"json({"result":{}})json", O::EffectAssumed),
        // A 200 is outside the one status the rule names: no rule reads the body.
        row(200, R"json({"result":{"number":"INC0010001"}})json", O::EffectAssumed),
        row(202, "", O::EffectAssumed),
        row(302, "", O::EffectAssumed),
        // The 201 rule needs a body it can parse: this one is not JSON, and the next is empty.
        undecidable(row(201, "<html>gateway page</html>", O::EffectAssumed)),
        undecidable(row(201, "", O::EffectAssumed)),
    };
}

inline std::vector<ResponseRow> servicenow_extraction() {
    using O = ob::ContractOutcome;
    return {
        // No usable number at the declared place: the rule does not match, nothing is extracted.
        row(201, R"json({"number":"INC0010002"})json", O::EffectAssumed),
        row(201, R"json({"result":{"other":"INC0010002"}})json", O::EffectAssumed),
        row(201, R"json({"result":{"number":null}})json", O::EffectAssumed),
        // Present at the declared place but empty: the rule matches (present, not null), the
        // reference is unreadable, so the success is an assumed effect and the fault is Absent.
        with_fault(by_rule(row(201, R"json({"result":{"number":""}})json", O::EffectAssumed), 0),
                   ob::ExtractFault::Absent),
        // At the bound (1024 bytes) it is kept; one byte over it is refused.
        with_reference(
            by_rule(row(201,
                        R"json({"result":{"number":")json" + repeat('N', 1024) + R"json("}})json",
                        O::Delivered),
                    0),
            repeat('N', 1024)),
        with_fault(
            by_rule(row(201,
                        R"json({"result":{"number":")json" + repeat('N', 1025) + R"json("}})json",
                        O::EffectAssumed),
                    0),
            ob::ExtractFault::TooLong),
    };
}

inline std::vector<ResponseRow> fixture_declared() {
    using O = ob::ContractOutcome;
    return {
        by_rule(row(401, R"json({"error":"bad key"})json", O::AuthFailed), 1),
        with_retry_after(with_header(by_rule(row(429, "", O::Throttled), 2), "Retry-After", "30"),
                         std::chrono::seconds{30}),
        by_rule(row(422, R"json({"error":"bad kind"})json", O::Rejected), 3),
    };
}

inline std::vector<ResponseRow> fixture_unreadable() {
    using O = ob::ContractOutcome;
    return {
        row(202, "{}", O::EffectAssumed),
        row(200, R"json({"id":"evt-1"})json", O::EffectAssumed),
        // 201 is not a status any rule names, so the body is never read.
        row(201, "", O::EffectAssumed),
        row(302, "", O::EffectAssumed),
        undecidable(row(202, "<html>gateway page</html>", O::EffectAssumed)),
        undecidable(row(202, "", O::EffectAssumed)),
    };
}

inline std::vector<ResponseRow> fixture_extraction() {
    using O = ob::ContractOutcome;
    return {
        row(202, R"json({"event":{"id":"evt-9"}})json", O::EffectAssumed),
        row(202, R"json({"other":"evt-9"})json", O::EffectAssumed),
        row(202, R"json({"id":null})json", O::EffectAssumed),
        with_fault(by_rule(row(202, R"json({"id":""})json", O::EffectAssumed), 0),
                   ob::ExtractFault::Absent),
        with_reference(by_rule(row(202, R"json({"id":")json" + repeat('E', 1024) + R"json("})json",
                                   O::Delivered),
                               0),
                       repeat('E', 1024)),
        with_fault(by_rule(row(202, R"json({"id":")json" + repeat('E', 1025) + R"json("})json",
                               O::EffectAssumed),
                           0),
                   ob::ExtractFault::TooLong),
    };
}

inline Subject servicenow_subject() {
    using O = ob::ContractOutcome;
    using VT = ob::VariableType;
    using DC = ob::DataClass;
    using RF = ob::RenderFault;
    Subject s;
    s.label = "servicenow_table";
    s.pack_name = "servicenow_table";
    s.pack_version = 3;
    s.load = &load_servicenow;
    s.guarantee.receiver_dedup = false;
    s.auth.scheme = ob::AuthScheme::Basic;
    s.auth.user = "svc-test";
    s.auth.secret = "pw-test-0001";
    // base64("svc-test:pw-test-0001"), RFC 7617
    s.auth.wire_header = "Authorization";
    s.auth.wire_header_value = "Basic c3ZjLXRlc3Q6cHctdGVzdC0wMDAx";
    s.reference_name = "number";
    s.request_id_in_body = true;

    DefinitionData incident;
    incident.id = "create_incident";
    incident.variables = {
        {"short_description", VT::String, DC::Personal, "Printer on floor 2 is offline"},
        {"description", VT::String, DC::Personal, "Spooler stopped.\nRestart \"did not\" help."},
        {"urgency", VT::Integer, DC::Operational, "2"},
        {"impact", VT::Integer, DC::Operational, "3"},
    };
    incident.path_and_query = "/api/now/table/incident?sysparm_fields=number%2Csys_id";
    incident.headers = {{"Accept", "application/json"}};
    // Keys are sorted; the two trace fields come first, ahead of "description".
    incident.body =
        R"json({"correlation_display":"Yuzu",)json"
        R"json("correlation_id":"3f2b8c1e-5a47-4d09-9b6e-7c1d2a8e4f60",)json"
        R"json("description":"Spooler stopped.\nRestart \"did not\" help.","impact":3,)json"
        R"json("short_description":"Printer on floor 2 is offline","urgency":2})json";
    incident.refused = {
        {"short_description", repeat('a', 161), RF::BadValue},
        {"description", repeat('d', 4001), RF::BadValue},
        {"urgency", "0", RF::BadValue},
        {"urgency", "4", RF::BadValue},
        {"impact", "0", RF::BadValue},
        {"impact", "4", RF::BadValue},
        {"urgency", "high", RF::BadValue},
    };
    incident.edges = {
        {"short_description", repeat('a', 160)},
        {"description", repeat('d', 4000)},
        {"urgency", "1"},
        {"urgency", "3"},
        {"impact", "1"},
        {"impact", "3"},
    };

    DefinitionData change;
    change.id = "create_normal_change";
    change.variables = {
        {"short_description", VT::String, DC::Personal, "Replace core switch firmware"},
        {"description", VT::String, DC::Personal, "Window 22:00-23:00.\nRollback: \"v2.1\"."},
        {"risk", VT::Integer, DC::Operational, "2"},
        {"assignment_group", VT::String, DC::Operational, "5f8e2a1c9d3b4e7f8a6c0b1d2e3f4a5b"},
    };
    change.path_and_query = "/api/now/table/change_request?sysparm_fields=number%2Csys_id";
    change.headers = {{"Accept", "application/json"}};
    // Keys are sorted. The change type is a constant of the definition, never a variable.
    change.body = R"json({"assignment_group":"5f8e2a1c9d3b4e7f8a6c0b1d2e3f4a5b",)json"
                  R"json("correlation_display":"Yuzu",)json"
                  R"json("correlation_id":"3f2b8c1e-5a47-4d09-9b6e-7c1d2a8e4f60",)json"
                  R"json("description":"Window 22:00-23:00.\nRollback: \"v2.1\".","risk":2,)json"
                  R"json("short_description":"Replace core switch firmware","type":"normal"})json";
    change.refused = {
        {"short_description", repeat('a', 161), RF::BadValue},
        {"description", repeat('d', 4001), RF::BadValue},
        {"risk", "0", RF::BadValue},
        // The change risk values are 2 to 4. A 1 sent to a ServiceNow developer instance was
        // stored empty with a 201, so the pack refuses it at submit.
        {"risk", "1", RF::BadValue},
        {"risk", "5", RF::BadValue},
        {"risk", "high", RF::BadValue},
        // A group name pasted where the id belongs is refused before send when it is too long.
        {"assignment_group", repeat('g', 33), RF::BadValue},
    };
    change.edges = {
        {"short_description", repeat('a', 160)},
        {"description", repeat('d', 4000)},
        {"risk", "2"},
        {"risk", "4"},
        {"assignment_group", repeat('g', 32)},
    };

    s.definitions = {std::move(incident), std::move(change)};

    s.success = with_reference(
        by_rule(row(201, R"json({"result":{"number":"INC0010001","sys_id":"0a1b2c"}})json",
                    O::Delivered),
                0),
        "INC0010001");
    s.declared = servicenow_declared();
    s.maybe_effect = maybe_effect_rows();
    s.unreadable = servicenow_unreadable();
    s.extraction = servicenow_extraction();
    return s;
}

inline Subject fixture_subject() {
    using O = ob::ContractOutcome;
    using VT = ob::VariableType;
    using DC = ob::DataClass;
    using RF = ob::RenderFault;
    Subject s;
    s.label = "fixture_event_api";
    s.pack_name = "fixture_event_api";
    s.pack_version = 1;
    s.load = &load_fixture;
    s.guarantee.receiver_dedup = true;
    s.guarantee.header = "Idempotency-Key";
    s.guarantee.scope = ob::DedupScope::Account;
    s.guarantee.same_key_diff = ob::SameKeyDifferentPayload::Refused;
    s.guarantee.window = std::chrono::seconds{86400};
    s.guarantee.evidence_source = ob::EvidenceSource::RecordedTest;
    s.guarantee.evidence_reference = "Synthetic fixture for the vendor contract suite";
    s.auth.scheme = ob::AuthScheme::ApiKeyHeader;
    s.auth.header_name = "X-Api-Key";
    s.auth.secret = "key-test-0123456789";
    s.auth.wire_header = "X-Api-Key";
    s.auth.wire_header_value = "key-test-0123456789";
    s.wire_key_header = "Idempotency-Key";
    s.reference_name = "id";

    DefinitionData event;
    event.id = "post_event";
    event.variables = {
        {"kind", VT::String, DC::Operational, "deploy"},
        {"n", VT::Integer, DC::Operational, "7"},
    };
    event.path_and_query = "/v1/events";
    event.headers = {{"Idempotency-Key", std::string{kProbeKey}}};
    event.body = R"json({"kind":"deploy","n":7})json";
    event.refused = {
        {"kind", repeat('k', 65), RF::BadValue},
        {"n", "-1", RF::BadValue},
        {"n", "1001", RF::BadValue},
    };
    event.edges = {
        {"kind", repeat('k', 64)},
        {"n", "0"},
        {"n", "1000"},
    };
    s.definitions = {std::move(event)};

    s.success =
        with_reference(by_rule(row(202, R"json({"id":"evt-1"})json", O::Delivered), 0), "evt-1");
    s.declared = fixture_declared();
    s.maybe_effect = maybe_effect_rows();
    s.unreadable = fixture_unreadable();
    s.extraction = fixture_extraction();
    return s;
}

} // namespace detail

/// Both subjects, built once.
inline const std::vector<Subject>& subjects() {
    static const std::vector<Subject> kAll = {detail::servicenow_subject(),
                                              detail::fixture_subject()};
    return kAll;
}

} // namespace yuzu::test::outbound_contract
