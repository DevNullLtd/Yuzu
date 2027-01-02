/**
 * test_outbound_contract.cpp -- PR 1.11 (outbound REST engine): the vendor contract suite. One set
 * of neutral cases runs over two packs, the shipped ServiceNow pack and a synthetic fixture pack of
 * another guarantee class; only the data in outbound_contract_subjects.hpp differs between them.
 * Each case says what a pack must make the engine do with one vendor's request and answers:
 * which definitions it declares and with what class, the exact request it renders, how each
 * declared answer and each answer that may have had an effect is read, and where the vendor's
 * reference is read from.
 *
 * A third pack, a job API read from the fixture directory, has its own cases at the end of the pure
 * layer: a mutation that only starts a job, the read that asks about it, and how each answer is
 * read.
 *
 * Two layers. The pure layer (pack parse, render, response evaluation) has no sockets. The wire
 * layer sends the rendered request over loopback to the fake vendor through the real transport;
 * it is compiled out when OUTBOUND_CONTRACT_PURE_ONLY is defined, so the mutation script can
 * build the pure layer alone. Loopback only (127.0.0.1, a fixed lookup); no PostgreSQL. Linux,
 * like the server (ADR-0035).
 *
 * What is not repeated here: the transport's own fault cases (test_outbound_transport.cpp), the
 * sender's handling of an ambiguous send (test_outbound_sender.cpp), the evaluator's tables
 * (test_outbound_outcome_rules.cpp) and the pack parser's refusals (test_outbound_pack.cpp).
 * Expected values are written out by hand, never derived from the code under test.
 */
#include "outbound_contract_subjects.hpp"

#include "outbound_outcome_rules.hpp"
#include "outbound_pack.hpp"
#include "outbound_registry.hpp"
#include "outbound_render.hpp"
#include "outbound_request_definition.hpp"

#ifndef OUTBOUND_CONTRACT_PURE_ONLY
#include "../outbound_test_support.hpp"
#include "bundled_content.hpp"
#include "outbound_credential_injection.hpp"
#include "outbound_prepare.hpp"
#endif

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

using namespace yuzu::test::outbound_contract;
using Out = ob::ContractOutcome;

namespace {

const std::string kProbeKeyText{kProbeKey};

ob::EvalContext ctx() {
    const std::chrono::system_clock::time_point now{std::chrono::seconds{1'000'000'000}};
    return ob::EvalContext{now, now + std::chrono::hours{1}};
}

std::string lower(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return s;
}

/// The subject's pack, parsed. Fails the test when the bytes are not found or are refused.
ob::Pack load_pack(const Subject& s) {
    REQUIRE(s.load != nullptr);
    const auto bytes = s.load();
    INFO("pack bytes not found for " << s.label);
    REQUIRE(bytes.has_value());
    auto parsed = ob::parse_pack(*bytes);
    std::string why;
    if (!parsed.has_value()) {
        why = std::string{ob::pack_fault_name(parsed.error().code)} + " at " + parsed.error().where;
    }
    INFO(s.label << " refused: " << why);
    REQUIRE(parsed.has_value());
    return std::move(*parsed);
}

/// The definition `id` of `pack`. Fails the test when there is none.
const ob::RequestDefinition& find_def(const ob::Pack& pack, std::string_view id) {
    for (const auto& d : pack.definitions()) {
        if (d.id == id) {
            return d;
        }
    }
    INFO("no definition " << id);
    REQUIRE(false);
    return pack.definitions().front(); // unreachable: REQUIRE(false) ends the test case
}

ob::VariableValues values_of(const DefinitionData& d) {
    ob::VariableValues out;
    for (const auto& v : d.variables) {
        out[v.name] = v.value;
    }
    return out;
}

ob::AuthInjection injection_of(const Subject& s) {
    return ob::AuthInjection{s.auth.scheme, s.auth.header_name};
}

std::expected<ob::RenderedRequest, ob::RenderFault> render_with(const ob::RequestDefinition& def,
                                                                const Subject& s,
                                                                const ob::VariableValues& vars,
                                                                std::string_view prefix = "") {
    return ob::render(def,
                      ob::RenderInput{prefix, injection_of(s), vars, kProbeKey, kProbeRequestId});
}

ob::ResponseVerdict judge(const ob::RequestDefinition& def, const ResponseRow& r) {
    return ob::evaluate_response(
        def, ob::CompleteResponse{r.status, ob::HeaderView{r.headers}, r.body, false}, ctx());
}

/// What `r` says the verdict is, checked against the evaluator's.
void check_row(const ob::RequestDefinition& def, const Subject& s, const ResponseRow& r) {
    INFO(s.label << "/" << def.id << " status " << r.status << " body " << r.body.substr(0, 60));
    const auto v = judge(def, r);
    CHECK(v.evaluation.outcome == r.outcome);
    CHECK(v.evaluation.by_rule == r.by_rule);
    CHECK(v.evaluation.rule_index == r.rule_index);
    CHECK(v.evaluation.undecidable == r.undecidable);
    CHECK(v.extracted.reference == r.reference);
    if (r.fault.has_value()) {
        REQUIRE(v.extracted.faults.size() == 1);
        CHECK(v.extracted.faults[0] ==
              std::pair<std::string, ob::ExtractFault>{s.reference_name, *r.fault});
    } else {
        CHECK(v.extracted.faults.empty());
    }
    if (r.retry_after.has_value()) {
        REQUIRE(v.evaluation.retry_after.has_value());
        CHECK(v.evaluation.retry_after->delay == *r.retry_after);
    } else {
        CHECK_FALSE(v.evaluation.retry_after.has_value());
    }
}

/// Every header named `name` (compared ignoring case) in a request head, as it was sent.
std::vector<std::string> header_values(const std::string& head, std::string_view name) {
    std::vector<std::string> out;
    std::size_t end = head.find("\r\n");
    while (end != std::string::npos) {
        const std::size_t start = end + 2;
        end = head.find("\r\n", start);
        if (end == std::string::npos || end == start) {
            break;
        }
        const std::string_view line{head.data() + start, end - start};
        const auto colon = line.find(':');
        if (colon == std::string_view::npos ||
            lower(std::string{line.substr(0, colon)}) != lower(std::string{name})) {
            continue;
        }
        auto value = line.substr(colon + 1);
        if (!value.empty() && value.front() == ' ') {
            value.remove_prefix(1);
        }
        out.emplace_back(value);
    }
    return out;
}

} // namespace

// ── Pure layer ───────────────────────────────────────────────────────────────

TEST_CASE("T-CON pack: loads, definitions found by id, class as declared", "[outbound_contract]") {
    for (const auto& s : subjects()) {
        INFO(s.label);
        auto pack = load_pack(s);
        CHECK(pack.name() == s.pack_name);
        CHECK(pack.version() == s.pack_version);
        CHECK(pack.definitions().size() == s.definitions.size());
        const auto evidence = pack.receiver_dedup_evidence();
        std::vector<ob::Pack> packs;
        packs.push_back(std::move(pack));
        const ob::DefinitionCatalogue catalogue{std::move(packs)};
        REQUIRE(catalogue.find_pack(s.pack_name) != nullptr);
        for (const auto& d : s.definitions) {
            INFO(d.id);
            const auto* def = catalogue.find(s.pack_name, d.id);
            REQUIRE(def != nullptr);
            CHECK(def->effect == ob::Effect::Mutation);
            CHECK(def->method == ob::HttpMethod::Post);
            CHECK_FALSE(def->repeat_safe);
            // The declared variables, in order, with their types and data classes.
            REQUIRE(def->variables.size() == d.variables.size());
            for (std::size_t i = 0; i < d.variables.size(); ++i) {
                INFO("variable " << d.variables[i].name);
                CHECK(def->variables[i].name == d.variables[i].name);
                CHECK(def->variables[i].type == d.variables[i].type);
                CHECK(def->variables[i].data_class == d.variables[i].data_class);
            }
            // The guarantee class.
            REQUIRE(def->guarantee.has_value());
            if (s.guarantee.receiver_dedup) {
                const auto* g = std::get_if<ob::ReceiverDedupDecl>(&*def->guarantee);
                REQUIRE(g != nullptr);
                CHECK(g->carrier == ob::KeyCarrier::Header);
                CHECK(g->header == s.guarantee.header);
                CHECK(g->scope == s.guarantee.scope);
                CHECK(g->same_key_diff == s.guarantee.same_key_diff);
                CHECK(g->window == s.guarantee.window);
            } else {
                CHECK(std::holds_alternative<ob::NoGuaranteeDecl>(*def->guarantee));
            }
        }
        CHECK(catalogue.find(s.pack_name, "no_such_definition") == nullptr);
        // The evidence note is there for the class that needs one and for no other.
        if (s.guarantee.receiver_dedup) {
            REQUIRE(evidence.has_value());
            CHECK(evidence->source == s.guarantee.evidence_source);
            CHECK(evidence->reference == s.guarantee.evidence_reference);
            CHECK_FALSE(evidence->note.empty());
        } else {
            CHECK_FALSE(evidence.has_value());
        }
    }
}

TEST_CASE("T-CON render: target, headers and body byte for byte", "[outbound_contract]") {
    for (const auto& s : subjects()) {
        const auto pack = load_pack(s);
        for (const auto& d : s.definitions) {
            INFO(s.label << "/" << d.id);
            const auto& def = find_def(pack, d.id);
            const auto vars = values_of(d);
            const auto r = render_with(def, s, vars);
            REQUIRE(r.has_value());
            CHECK(r->method == ob::HttpMethod::Post);
            CHECK(r->path_and_query == d.path_and_query);
            CHECK(r->headers == d.headers);
            CHECK(r->body == d.body);
            CHECK(r->content_type == "application/json");
            CHECK(r->auth.scheme == s.auth.scheme);
            CHECK(r->auth.header_name == s.auth.header_name);
            // The path prefix of the connection goes in front of the pack's path; an empty prefix
            // and the root prefix both leave it as it is.
            const auto prefixed = render_with(def, s, vars, "/x");
            REQUIRE(prefixed.has_value());
            CHECK(prefixed->path_and_query == "/x" + d.path_and_query);
            const auto root = render_with(def, s, vars, "/");
            REQUIRE(root.has_value());
            CHECK(root->path_and_query == d.path_and_query);
        }
    }
}

TEST_CASE("T-CON render: bounds refuse", "[outbound_contract]") {
    for (const auto& s : subjects()) {
        const auto pack = load_pack(s);
        for (const auto& d : s.definitions) {
            INFO(s.label << "/" << d.id);
            const auto& def = find_def(pack, d.id);
            const auto base = values_of(d);
            for (const auto& bad : d.refused) {
                INFO("value for " << bad.name << " of " << bad.value.size() << " bytes");
                auto vars = base;
                vars[bad.name] = bad.value;
                const auto r = render_with(def, s, vars);
                REQUIRE_FALSE(r.has_value());
                CHECK(r.error() == bad.fault);
            }
            for (const auto& edge : d.edges) {
                INFO("edge value for " << edge.name << " of " << edge.value.size() << " bytes");
                auto vars = base;
                vars[edge.name] = edge.value;
                CHECK(render_with(def, s, vars).has_value());
            }
            for (const auto& v : d.variables) {
                INFO("without " << v.name);
                auto vars = base;
                vars.erase(v.name);
                const auto r = render_with(def, s, vars);
                REQUIRE_FALSE(r.has_value());
                CHECK(r.error() == ob::RenderFault::MissingVariable);
            }
            auto extra = base;
            extra["not_declared"] = "x";
            const auto r = render_with(def, s, extra);
            REQUIRE_FALSE(r.has_value());
            CHECK(r.error() == ob::RenderFault::UnknownVariable);
        }
    }
}

TEST_CASE("T-CON render: the request id goes in the body only, once, and only when declared",
          "[outbound_contract]") {
    constexpr std::string_view kOtherId = "00000000-1111-2222-3333-444444444444";
    for (const auto& s : subjects()) {
        const auto pack = load_pack(s);
        for (const auto& d : s.definitions) {
            INFO(s.label << "/" << d.id);
            const auto& def = find_def(pack, d.id);
            const auto vars = values_of(d);
            const auto with_id = [&](std::string_view id) {
                return ob::render(def, ob::RenderInput{"", injection_of(s), vars, kProbeKey, id});
            };
            const auto base = with_id(kProbeRequestId);
            REQUIRE(base.has_value());
            if (!s.request_id_in_body) {
                // No placeholder: the id is ignored, even an empty or a malformed one.
                CHECK(base->body.find(kProbeRequestId) == std::string::npos);
                for (const std::string_view id : {std::string_view{}, std::string_view{"a/b"}}) {
                    const auto r = with_id(id);
                    REQUIRE(r.has_value());
                    CHECK(r->body == base->body);
                }
                continue;
            }
            // The id is written exactly once, in the body, as a JSON string, and nowhere else.
            const auto count = [](const std::string& text, std::string_view needle) {
                std::size_t n = 0;
                for (auto at = text.find(needle); at != std::string::npos;
                     at = text.find(needle, at + needle.size())) {
                    ++n;
                }
                return n;
            };
            CHECK(count(base->body, kProbeRequestId) == 1);
            CHECK(base->body.find("\"correlation_id\":\"" + std::string{kProbeRequestId} + "\"") !=
                  std::string::npos);
            CHECK(base->path_and_query.find(kProbeRequestId) == std::string::npos);
            for (const auto& h : base->headers) {
                CHECK(h.second.find(kProbeRequestId) == std::string::npos);
            }
            // A different id changes the body at that one place and nothing else.
            const auto other = with_id(kOtherId);
            REQUIRE(other.has_value());
            std::string expected = base->body;
            expected.replace(expected.find(kProbeRequestId), kProbeRequestId.size(), kOtherId);
            CHECK(other->body == expected);
            CHECK(other->path_and_query == base->path_and_query);
            CHECK(other->headers == base->headers);
            // The id is a value the server supplies; one the encoder would not accept as a key
            // is refused, and a body is never sent with an empty trace.
            for (const std::string& id :
                 {std::string{}, std::string{"a/b"}, std::string{"a b"}, std::string(65, 'x')}) {
                INFO("id of " << id.size() << " bytes");
                const auto r = with_id(id);
                REQUIRE_FALSE(r.has_value());
                CHECK(r.error() == ob::RenderFault::BadServerValue);
            }
            CHECK(with_id(std::string(64, 'x')).has_value());
        }
    }
}

TEST_CASE("T-CON class D sends no key; class A sends the wire key", "[outbound_contract]") {
    for (const auto& s : subjects()) {
        const auto pack = load_pack(s);
        for (const auto& d : s.definitions) {
            INFO(s.label << "/" << d.id);
            const auto& def = find_def(pack, d.id);
            const auto vars = values_of(d);
            const auto r = render_with(def, s, vars);
            REQUIRE(r.has_value());
            std::size_t key_headers = 0;
            for (const auto& [name, value] : r->headers) {
                if (lower(name) == "idempotency-key") {
                    ++key_headers;
                }
            }
            if (s.wire_key_header.empty()) {
                // Class D: the key given to the renderer is written nowhere.
                CHECK(key_headers == 0);
                CHECK(r->headers == d.headers);
                CHECK(r->path_and_query.find(kProbeKeyText) == std::string::npos);
                CHECK(r->body.find(kProbeKeyText) == std::string::npos);
                for (const auto& h : r->headers) {
                    CHECK(h.second.find(kProbeKeyText) == std::string::npos);
                }
            } else {
                // Class A: the key is in its declared header exactly once, with the key's value.
                std::size_t declared = 0;
                for (const auto& [name, value] : r->headers) {
                    if (lower(name) == lower(s.wire_key_header)) {
                        ++declared;
                        CHECK(value == kProbeKeyText);
                    }
                }
                CHECK(declared == 1);
                CHECK(r->body.find(kProbeKeyText) == std::string::npos);
                // No valid key, no request.
                const auto none =
                    ob::render(def, ob::RenderInput{"", injection_of(s), vars, std::string_view{},
                                                    kProbeRequestId});
                REQUIRE_FALSE(none.has_value());
                CHECK(none.error() == ob::RenderFault::BadWireKey);
            }
        }
    }
}

TEST_CASE("T-CON outcome: each declared rule", "[outbound_contract]") {
    for (const auto& s : subjects()) {
        const auto pack = load_pack(s);
        for (const auto& d : s.definitions) {
            const auto& def = find_def(pack, d.id);
            check_row(def, s, s.success);
            for (const auto& row : s.declared) {
                check_row(def, s, row);
            }
        }
    }
}

TEST_CASE("T-CON outcome: maybe-effect statuses are never read as no-effect",
          "[outbound_contract]") {
    for (const auto& s : subjects()) {
        const auto pack = load_pack(s);
        for (const auto& d : s.definitions) {
            const auto& def = find_def(pack, d.id);
            for (const auto& row : s.maybe_effect) {
                check_row(def, s, row);
                const auto v = judge(def, row);
                CHECK(v.evaluation.outcome != Out::Rejected);
                CHECK(v.evaluation.outcome != Out::NoEffect);
            }
        }
    }
}

TEST_CASE("T-CON outcome: a success that cannot be read is assumed, not rejected",
          "[outbound_contract]") {
    for (const auto& s : subjects()) {
        const auto pack = load_pack(s);
        for (const auto& d : s.definitions) {
            const auto& def = find_def(pack, d.id);
            for (const auto& row : s.unreadable) {
                check_row(def, s, row);
            }
        }
    }
}

TEST_CASE("T-CON extraction: reference only from the declared place", "[outbound_contract]") {
    for (const auto& s : subjects()) {
        const auto pack = load_pack(s);
        for (const auto& d : s.definitions) {
            const auto& def = find_def(pack, d.id);
            // The pack names exactly one extraction and it is the reference.
            REQUIRE(def.extraction.size() == 1);
            CHECK(def.extraction[0].name == s.reference_name);
            CHECK(def.extraction[0].is_reference);
            for (const auto& row : s.extraction) {
                check_row(def, s, row);
            }
        }
    }
}

// ── Job API fixture ──────────────────────────────────────────────────────────
// A third pack, read from the fixture directory: a mutation that only starts a job (answer 202,
// class none) and the read that asks about it. Its own cases follow; the cases above run over the
// two packs that start no job. The canned answers are test inputs written by hand from an
// invented vendor's shape; nothing has been run against a real service.

namespace {

std::string job_fixture_bytes() {
    const auto bytes = detail::read_file(std::filesystem::path{YUZU_TEST_FIXTURE_DIR} /
                                         "outbound-contract" / "fixture_job_api.json");
    INFO("fixture_job_api.json not found");
    REQUIRE(bytes.has_value());
    return *bytes;
}

ob::Pack load_job_pack() {
    auto parsed = ob::parse_pack(job_fixture_bytes());
    std::string why;
    if (!parsed.has_value()) {
        why = std::string{ob::pack_fault_name(parsed.error().code)} + " at " + parsed.error().where;
    }
    INFO("fixture_job_api refused: " << why);
    REQUIRE(parsed.has_value());
    return std::move(*parsed);
}

ob::VariableValues export_values() {
    return {{"dataset", "sales_2026"}, {"row_limit", "250"}};
}

std::expected<ob::RenderedRequest, ob::RenderFault> render_job(const ob::RequestDefinition& def,
                                                               const ob::VariableValues& vars,
                                                               std::string_view job_ref,
                                                               std::string_view prefix = "") {
    return ob::render(def, ob::RenderInput{prefix, {}, vars, kProbeKey, kProbeRequestId, job_ref});
}

ob::ResponseVerdict judge_start(const ob::RequestDefinition& start, int status,
                                const std::string& body, const Headers& headers = {}) {
    return ob::evaluate_response(
        start, ob::CompleteResponse{status, ob::HeaderView{headers}, body, false}, ctx());
}

ob::JobVerdict judge_poll(const ob::RequestDefinition& start, const ob::RequestDefinition& poll,
                          int status, const std::string& body, const Headers& headers = {}) {
    return ob::evaluate_job_poll(
        start, poll, ob::CompleteResponse{status, ob::HeaderView{headers}, body, false}, ctx());
}

/// A poll answer body of the fixture vendor.
std::string poll_body(std::string_view phase, int skipped, int error_code) {
    return std::string{R"json({"phase":")json"} + std::string{phase} + R"json(","skipped":)json" +
           std::to_string(skipped) + R"json(,"error_code":)json" + std::to_string(error_code) + "}";
}

} // namespace

TEST_CASE("T-CON job: the pack loads and declares the start, the poll and how to read it",
          "[outbound_contract]") {
    const auto pack = load_job_pack();
    CHECK(pack.name() == "fixture_job_api");
    CHECK(pack.version() == 1);
    CHECK(pack.registry_version() == 8);
    CHECK_FALSE(pack.receiver_dedup_evidence().has_value());
    REQUIRE(pack.definitions().size() == 2);

    const auto& start = find_def(pack, "start_export");
    CHECK(start.effect == ob::Effect::Mutation);
    CHECK(start.method == ob::HttpMethod::Post);
    REQUIRE(start.guarantee.has_value());
    CHECK(std::holds_alternative<ob::NoGuaranteeDecl>(*start.guarantee));
    CHECK_FALSE(ob::is_job_poll(start));
    REQUIRE(start.job.has_value());
    CHECK(start.job->reference.text == "/export/token");
    CHECK(start.job->poll == "check_export");
    CHECK(start.job->interval == std::chrono::seconds{15});
    CHECK(start.job->max_wait == std::chrono::seconds{7200});
    CHECK(start.job->failed_has_no_effect);
    CHECK(start.job->succeeded.size() == 3);
    CHECK(start.job->partial.size() == 3);
    CHECK(start.job->failed.size() == 1);
    CHECK(start.job->running.size() == 1);

    const auto& poll = find_def(pack, "check_export");
    CHECK(poll.effect == ob::Effect::Read);
    CHECK(poll.method == ob::HttpMethod::Get);
    CHECK(poll.variables.empty());
    CHECK_FALSE(poll.job.has_value());
    CHECK(ob::is_job_poll(poll));
}

TEST_CASE("T-CON job: the start and the poll render byte for byte", "[outbound_contract]") {
    const auto pack = load_job_pack();
    const auto& start = find_def(pack, "start_export");
    const auto& poll = find_def(pack, "check_export");

    // The start carries no key, no header and no reference; a reference given to it is ignored.
    for (const std::string_view ref : {std::string_view{}, std::string_view{"a/b"}}) {
        const auto r = render_job(start, export_values(), ref);
        REQUIRE(r.has_value());
        CHECK(r->method == ob::HttpMethod::Post);
        CHECK(r->path_and_query == "/v2/exports");
        CHECK(r->headers.empty());
        CHECK(r->body == R"json({"dataset":"sales_2026","limit":250})json");
        CHECK(r->content_type == "application/json");
    }
    // Its bounds, both sides.
    auto vars = export_values();
    for (const auto& [name, value, ok] : std::vector<std::tuple<std::string, std::string, bool>>{
             {"row_limit", "0", false},
             {"row_limit", "1", true},
             {"row_limit", "5000", true},
             {"row_limit", "5001", false},
             {"dataset", std::string(48, 'd'), true},
             {"dataset", std::string(49, 'd'), false}}) {
        INFO(name << "=" << value.size() << " bytes");
        vars = export_values();
        vars[name] = value;
        const auto r = render_job(start, vars, "");
        CHECK(r.has_value() == ok);
        if (!ok) {
            REQUIRE_FALSE(r.has_value());
            CHECK(r.error() == ob::RenderFault::BadValue);
        }
    }

    // The poll holds the reference as one query value and nothing else.
    const ob::VariableValues none;
    auto r = render_job(poll, none, "exp-7f3a9c");
    REQUIRE(r.has_value());
    CHECK(r->method == ob::HttpMethod::Get);
    CHECK(r->path_and_query == "/v2/exports/status?token=exp-7f3a9c");
    CHECK(r->headers.empty());
    CHECK(r->body.empty());
    CHECK(r->content_type.empty());
    r = render_job(poll, none, "exp-7f3a9c", "/x");
    REQUIRE(r.has_value());
    CHECK(r->path_and_query == "/x/v2/exports/status?token=exp-7f3a9c");
    // A reference that needs encoding is one value; it cannot add a parameter or a path.
    r = render_job(poll, none, "ab:12&x=1@z");
    REQUIRE(r.has_value());
    CHECK(r->path_and_query == "/v2/exports/status?token=ab%3A12%26x%3D1%40z");
    // At the cap it renders, one byte over it and in each refused form it does not.
    CHECK(render_job(poll, none, std::string(256, 'e')).has_value());
    for (const std::string& bad :
         {std::string{}, std::string(257, 'e'), std::string{"a/b"}, std::string{"a\\b"},
          std::string{"a%2Fb"}, std::string{"a?b"}, std::string{"a#b"}, std::string{"."},
          std::string{".."}, std::string{"a b"}}) {
        INFO(bad.size() << " bytes: " << bad.substr(0, 8));
        const auto refused = render_job(poll, none, bad);
        REQUIRE_FALSE(refused.has_value());
        CHECK(refused.error() == ob::RenderFault::BadServerValue);
    }
}

TEST_CASE("T-CON job: the start answer is a started job or an unclear send, never delivered",
          "[outbound_contract]") {
    const auto pack = load_job_pack();
    const auto& start = find_def(pack, "start_export");

    // 202 with a readable reference: the job started, by the first rule.
    auto v = judge_start(start, 202, R"json({"export":{"token":"exp-7f3a9c"}})json");
    CHECK(v.evaluation.outcome == Out::JobStarted);
    CHECK(v.evaluation.by_rule);
    CHECK(v.evaluation.rule_index == std::optional<std::size_t>{0});
    CHECK_FALSE(v.evaluation.undecidable);
    REQUIRE(v.job.has_value());
    CHECK(v.job->reference == std::optional<std::string>{"exp-7f3a9c"});

    // The reference at the cap is kept; one byte over it, or in a refused form, is not a reference.
    v = judge_start(start, 202,
                    R"json({"export":{"token":")json" + std::string(256, 'T') + R"json("}})json");
    CHECK(v.evaluation.outcome == Out::JobStarted);
    REQUIRE(v.job.has_value());
    CHECK(v.job->reference == std::optional<std::string>{std::string(256, 'T')});
    for (const std::string& token :
         {std::string(257, 'T'), std::string{}, std::string{"a/b"}, std::string{"a\\b"},
          std::string{"a%2Fb"}, std::string{"a?b"}, std::string{"a#b"}, std::string{"."},
          std::string{".."}, std::string{"a b"}}) {
        INFO(token.size() << " bytes: " << token.substr(0, 8));
        v = judge_start(start, 202, R"json({"export":{"token":")json" + token + R"json("}})json");
        CHECK(v.evaluation.outcome == Out::Ambiguous);
        CHECK(v.evaluation.undecidable);
        REQUIRE(v.job.has_value());
        CHECK_FALSE(v.job->reference.has_value());
    }
    // No reference at the declared place, or a null there.
    for (const std::string& body :
         {std::string{R"json({"export":{}})json"},
          std::string{R"json({"export":{"token":null}})json"},
          std::string{R"json({"token":"exp-1"})json"}, std::string{"{}"}}) {
        INFO(body);
        v = judge_start(start, 202, body);
        CHECK(v.evaluation.outcome == Out::Ambiguous);
        CHECK(v.evaluation.undecidable);
        REQUIRE(v.job.has_value());
        CHECK_FALSE(v.job->reference.has_value());
    }
    // A body that is not JSON, or none: still an unclear send and never a started job.
    for (const std::string& body : {std::string{"<html>gateway page</html>"}, std::string{}}) {
        v = judge_start(start, 202, body);
        CHECK(v.evaluation.outcome == Out::Ambiguous);
        CHECK(v.evaluation.undecidable);
    }

    // Where the rules say nothing about a success or a redirect, a job definition does not assume.
    const std::string ok_body = R"json({"export":{"token":"exp-7f3a9c"}})json";
    for (const int status : {200, 201, 204, 302, 303}) {
        INFO(status);
        v = judge_start(start, status, ok_body);
        CHECK(v.evaluation.outcome == Out::Ambiguous);
        CHECK_FALSE(v.evaluation.by_rule);
        CHECK_FALSE(v.job.has_value());
    }
    // A status that may have had an effect reads as unclear, as for any mutation.
    for (const int status : {408, 409, 500, 502, 503, 504}) {
        INFO(status);
        v = judge_start(start, status, "");
        CHECK(v.evaluation.outcome == Out::Ambiguous);
        CHECK_FALSE(v.job.has_value());
    }
    // The vendor's own refusals keep their rows.
    v = judge_start(start, 401, "");
    CHECK(v.evaluation.outcome == Out::AuthFailed);
    v = judge_start(start, 422, "");
    CHECK(v.evaluation.outcome == Out::Rejected);
    v = judge_start(start, 429, "", {{"Retry-After", "30"}});
    CHECK(v.evaluation.outcome == Out::Throttled);
    REQUIRE(v.evaluation.retry_after.has_value());
    CHECK(v.evaluation.retry_after->delay == std::chrono::seconds{30});
    CHECK_FALSE(v.job.has_value());

    // Every status the evaluator can be asked about: a job start is never delivered, never
    // assumed, and sets `job` only for the status the rule names.
    for (int status = 100; status <= 599; ++status) {
        v = judge_start(start, status, ok_body);
        INFO(status);
        CHECK(v.evaluation.outcome != Out::Delivered);
        CHECK(v.evaluation.outcome != Out::EffectAssumed);
        CHECK(v.job.has_value() == (status == 202));
    }
}

TEST_CASE("T-CON job: the poll answer is one finding or unclear", "[outbound_contract]") {
    const auto pack = load_job_pack();
    const auto& start = find_def(pack, "start_export");
    const auto& poll = find_def(pack, "check_export");

    struct Case {
        const char* label;
        std::string body;
        ob::JobFinding finding;
    };
    using F = ob::JobFinding;
    const std::vector<Case> cases = {
        {"queued", poll_body("queued", 0, 0), F::Running},
        {"working", poll_body("working", 0, 0), F::Running},
        {"finished whole", poll_body("finished", 0, 0), F::Succeeded},
        {"finished with rows skipped", poll_body("finished", 14, 0), F::Partial},
        {"finished with one row skipped", poll_body("finished", 1, 0), F::Partial},
        {"aborted with an error", poll_body("aborted", 0, 3), F::Failed},
        {"finished with an error", poll_body("finished", 0, 2), F::Failed},
        // None of the four holds.
        {"a phase no set names", poll_body("paused", 0, 0), F::Unclear},
        {"an empty object", "{}", F::Unclear},
        {"an array", "[]", F::Unclear},
        {"a null", "null", F::Unclear},
        // Two hold at once: the order the sets are written in decides nothing.
        {"running and failed", poll_body("working", 0, 3), F::Unclear},
        {"queued and failed", poll_body("queued", 5, 1), F::Unclear},
        // One is in doubt, whatever the others say.
        {"a phase of another type", R"json({"phase":7,"skipped":0,"error_code":0})json",
         F::Unclear},
        {"a count of another type",
         R"json({"phase":"finished","skipped":"many","error_code":0})json", F::Unclear},
        {"an error code of another type",
         R"json({"phase":"working","skipped":0,"error_code":"3"})json", F::Unclear},
        {"a float count", R"json({"phase":"finished","skipped":1.5,"error_code":0})json",
         F::Unclear},
    };
    for (const auto& c : cases) {
        for (const int status : {200, 201, 202}) {
            INFO(c.label << " at " << status);
            const auto v = judge_poll(start, poll, status, c.body);
            CHECK(v.evaluation.outcome == Out::Delivered);
            CHECK_FALSE(v.evaluation.undecidable);
            REQUIRE(v.finding.has_value());
            CHECK(*v.finding == c.finding);
        }
    }
    // Every finding is reached by some answer above.
    for (const auto finding : {F::Succeeded, F::Partial, F::Failed, F::Running, F::Unclear}) {
        CHECK(std::ranges::any_of(cases, [&](const Case& c) { return c.finding == finding; }));
    }
}

TEST_CASE("T-CON job: a poll answer that is no answer is no finding", "[outbound_contract]") {
    const auto pack = load_job_pack();
    const auto& start = find_def(pack, "start_export");
    const auto& poll = find_def(pack, "check_export");
    const std::string good = poll_body("finished", 0, 0);

    // A success status outside 200 to 202, an empty body and a body that is not JSON are read
    // failures, however the body would have been read.
    struct Row {
        int status;
        std::string body;
    };
    for (const auto& row : std::vector<Row>{{204, good},
                                            {203, good},
                                            {206, good},
                                            {299, good},
                                            {200, ""},
                                            {200, "<html>gateway page</html>"},
                                            {200, "{\"phase\":"}}) {
        INFO(row.status << " " << row.body.substr(0, 12));
        const auto v = judge_poll(start, poll, row.status, row.body);
        CHECK(v.evaluation.outcome == Out::ReadFailed);
        CHECK(v.evaluation.undecidable);
        CHECK_FALSE(v.finding.has_value());
    }
    // A body that is not identity-encoded is not read.
    const std::string body = good;
    const auto encoded = ob::evaluate_job_poll(
        start, poll, ob::CompleteResponse{200, ob::HeaderView{}, body, true}, ctx());
    CHECK(encoded.evaluation.outcome == Out::ReadFailed);
    CHECK_FALSE(encoded.finding.has_value());

    // The poll's own table decides the rest, and none of it is a finding.
    struct Pass {
        int status;
        Out outcome;
    };
    for (const auto& row : std::vector<Pass>{{401, Out::AuthFailed},
                                             {429, Out::Throttled},
                                             {404, Out::Rejected},
                                             {422, Out::Rejected},
                                             {408, Out::ReadFailed},
                                             {500, Out::ReadFailed},
                                             {503, Out::ReadFailed},
                                             {302, Out::ReadFailed}}) {
        INFO(row.status);
        const auto v = judge_poll(start, poll, row.status, good);
        CHECK(v.evaluation.outcome == row.outcome);
        CHECK_FALSE(v.finding.has_value());
    }
    const auto throttled = judge_poll(start, poll, 429, "", {{"Retry-After", "30"}});
    CHECK(throttled.evaluation.outcome == Out::Throttled);
    REQUIRE(throttled.evaluation.retry_after.has_value());
    CHECK(throttled.evaluation.retry_after->delay == std::chrono::seconds{30});

    // The poll read is never judged delivered by the general entry point.
    const auto general = judge_start(poll, 200, good);
    CHECK(general.evaluation.outcome != Out::Delivered);
}

TEST_CASE("T-CON job: a pair that is not a start and its poll gives no finding",
          "[outbound_contract]") {
    const auto pack = load_job_pack();
    const auto& start = find_def(pack, "start_export");
    const auto& poll = find_def(pack, "check_export");
    const std::string good = poll_body("finished", 0, 0);

    const auto expect_none = [&](const ob::JobVerdict& v) {
        CHECK(v.evaluation.outcome == Out::ReadFailed);
        CHECK(v.evaluation.undecidable);
        CHECK_FALSE(v.finding.has_value());
    };
    // Swapped, or the same definition twice.
    expect_none(judge_poll(poll, start, 200, good));
    expect_none(judge_poll(poll, poll, 200, good));
    expect_none(judge_poll(start, start, 200, good));
    // The start names another read.
    auto other = start;
    other.job->poll = "check_other";
    expect_none(judge_poll(other, poll, 200, good));
    // A read that is not a poll, with the right id.
    auto not_a_poll = poll;
    not_a_poll.query.clear();
    expect_none(judge_poll(start, not_a_poll, 200, good));
    // A definition the validator refuses.
    auto broken = start;
    broken.job->interval = std::chrono::seconds{1};
    expect_none(judge_poll(broken, poll, 200, good));
}

// ── Wire layer ───────────────────────────────────────────────────────────────

#ifndef OUTBOUND_CONTRACT_PURE_ONLY

namespace {

namespace tst = yuzu::test::outbound;
namespace fv = yuzu::test::fake_vendor;
using namespace std::chrono_literals;
using Reason = ob::OutcomeReason;
using SendOutcome = ob::SendOutcome;

/// The definition's request made ready for a listener on `port`: rendered with its valid values,
/// turned into the transport's request, and given the subject's credential.
ob::PreparedSend prepare_to(const ob::RequestDefinition& def, const Subject& s,
                            const DefinitionData& d, int port) {
    const auto vars = values_of(d);
    auto rendered = render_with(def, s, vars);
    REQUIRE(rendered.has_value());
    auto prepared =
        ob::to_prepared_request(std::move(*rendered), "http", "127.0.0.1:" + std::to_string(port),
                                yuzu::server::DestinationPolicy::legacy_delivery());
    REQUIRE(prepared.has_value());
    const std::vector<std::uint8_t> user(s.auth.user.begin(), s.auth.user.end());
    const std::vector<std::uint8_t> secret(s.auth.secret.begin(), s.auth.secret.end());
    REQUIRE(ob::inject_credential(prepared->request, prepared->auth,
                                  ob::CredentialView{std::span<const std::uint8_t>{user},
                                                     std::span<const std::uint8_t>{secret}})
                .has_value());
    return std::move(*prepared);
}

ob::HttplibOutboundTransport make_transport() {
    return ob::HttplibOutboundTransport(tst::test_config(), tst::fixed_lookup({"127.0.0.1"}),
                                        std::make_shared<tst::net::ResolverPool>());
}

fv::ListenerOptions answering(const ResponseRow& row) {
    fv::Response answer;
    answer.status = row.status;
    answer.headers = row.headers;
    answer.body = row.body;
    fv::ListenerOptions opts;
    opts.fallback = fv::Script::respond(answer);
    return opts;
}

} // namespace

TEST_CASE("T-CON wire: request on the wire", "[outbound_contract][outbound_contract_wire]") {
    for (const auto& s : subjects()) {
        const auto pack = load_pack(s);
        for (const auto& d : s.definitions) {
            INFO(s.label << "/" << d.id);
            const auto& def = find_def(pack, d.id);
            fv::Listener l;
            REQUIRE(l.ok());
            auto prepared = prepare_to(def, s, d, l.port());
            auto t = make_transport();
            const auto res = t.send(prepared.request, tst::deadline_in(3s));
            CHECK(res.core.outcome == SendOutcome::Definite);

            const auto cs = tst::settled(l, 1);
            INFO(tst::describe(cs));
            REQUIRE(cs.size() == 1);
            CHECK(l.accepted() == 1); // no other connection
            const auto& head = cs[0].request_head;
            const auto eol = head.find("\r\n");
            REQUIRE(eol != std::string::npos);
            CHECK(head.substr(0, eol) == "POST " + d.path_and_query + " HTTP/1.1");
            // Each rendered header, the content headers and the credential arrive with their
            // exact values (the transport and httplib add others of their own).
            for (const auto& [name, value] : d.headers) {
                const auto got = header_values(head, name);
                CHECK(std::ranges::find(got, value) != got.end());
            }
            {
                const auto types = header_values(head, "Content-Type");
                CHECK(std::ranges::find(types, "application/json") != types.end());
            }
            CHECK(header_values(head, "Content-Length") ==
                  std::vector<std::string>{std::to_string(d.body.size())});
            CHECK(header_values(head, s.auth.wire_header) ==
                  std::vector<std::string>{s.auth.wire_header_value});
            // The wire key travels in its header exactly once, or nowhere.
            CHECK(header_values(head, "Idempotency-Key").size() ==
                  (s.wire_key_header.empty() ? 0U : 1U));
            // The body arrives whole. The fixture records its length, not its bytes.
            CHECK(cs[0].body_complete);
            CHECK(cs[0].body_bytes_received == d.body.size());
        }
    }
}

TEST_CASE("T-CON wire: clean success delivers with the reference",
          "[outbound_contract][outbound_contract_wire]") {
    for (const auto& s : subjects()) {
        const auto pack = load_pack(s);
        for (const auto& d : s.definitions) {
            INFO(s.label << "/" << d.id);
            const auto& def = find_def(pack, d.id);
            fv::Listener l{answering(s.success)};
            REQUIRE(l.ok());
            auto prepared = prepare_to(def, s, d, l.port());
            auto t = make_transport();
            const auto res = t.send(prepared.request, tst::deadline_in(3s));
            REQUIRE(res.core.outcome == SendOutcome::Definite);
            const auto v = ob::classify_send_result(def, res, ctx());
            CHECK(v.transport_reason == Reason::Complete);
            CHECK(v.verdict.evaluation.outcome == Out::Delivered);
            CHECK(v.verdict.evaluation.by_rule);
            CHECK(v.verdict.evaluation.rule_index == s.success.rule_index);
            CHECK(v.verdict.extracted.reference == s.success.reference);
            CHECK(v.verdict.extracted.faults.empty());
        }
    }
}

TEST_CASE("T-CON wire: vendor reads the request and closes with no answer is ambiguous",
          "[outbound_contract][outbound_contract_wire]") {
    for (const auto& s : subjects()) {
        const auto pack = load_pack(s);
        for (const auto& d : s.definitions) {
            INFO(s.label << "/" << d.id);
            const auto& def = find_def(pack, d.id);
            // The vendor reads the whole request and closes without answering.
            fv::ListenerOptions opts;
            opts.fallback = fv::Script::fin_after(fv::Read::Request);
            fv::Listener l{opts};
            REQUIRE(l.ok());
            auto prepared = prepare_to(def, s, d, l.port());
            auto t = make_transport();
            const auto res = t.send(prepared.request, tst::deadline_in(3s));
            CHECK(res.core.outcome == SendOutcome::Ambiguous);
            CHECK(tst::one_of(res.core.reason,
                              {Reason::ReconnectRefused, Reason::ErrorAfterHeaderWriter,
                               Reason::ErrorNotAllowListed}));
            const auto v = ob::classify_send_result(def, res, ctx());
            CHECK(v.verdict.evaluation.outcome == Out::Ambiguous);
            CHECK_FALSE(v.verdict.evaluation.by_rule);
            // The request reached the vendor once and was not sent again.
            const auto cs = tst::settled(l, 1);
            INFO(tst::describe(cs));
            CHECK(l.accepted() == 1);
            REQUIRE(cs.size() == 1);
            CHECK(cs[0].app_bytes_received > 0);
        }
    }
}

TEST_CASE("T-CON wire: refused connection is not sent",
          "[outbound_contract][outbound_contract_wire]") {
    for (const auto& s : subjects()) {
        const auto pack = load_pack(s);
        for (const auto& d : s.definitions) {
            INFO(s.label << "/" << d.id);
            const auto& def = find_def(pack, d.id);
            fv::RefusedPort refused;
            REQUIRE(refused.ok());
            auto prepared = prepare_to(def, s, d, refused.port());
            auto t = make_transport();
            const auto res = t.send(prepared.request, tst::deadline_in(3s));
            CHECK(res.core.outcome == SendOutcome::NotSent);
            CHECK(res.core.reason == Reason::PreWriteError);
            const auto v = ob::classify_send_result(def, res, ctx());
            CHECK(v.verdict.evaluation.outcome == Out::NoEffect);
        }
    }
}

TEST_CASE("T-CON wire: a 5xx with a body is ambiguous, a 2xx over the cap is assumed",
          "[outbound_contract][outbound_contract_wire]") {
    for (const auto& s : subjects()) {
        const auto pack = load_pack(s);
        for (const auto& d : s.definitions) {
            INFO(s.label << "/" << d.id);
            const auto& def = find_def(pack, d.id);
            {
                ResponseRow overloaded;
                overloaded.status = 503;
                overloaded.body = R"json({"error":{"message":"overloaded"}})json";
                fv::Listener l{answering(overloaded)};
                REQUIRE(l.ok());
                auto prepared = prepare_to(def, s, d, l.port());
                auto t = make_transport();
                const auto res = t.send(prepared.request, tst::deadline_in(3s));
                REQUIRE(res.core.outcome == SendOutcome::Definite);
                CHECK(res.core.status == 503);
                const auto v = ob::classify_send_result(def, res, ctx());
                CHECK(v.verdict.evaluation.outcome == Out::Ambiguous);
                CHECK_FALSE(v.verdict.evaluation.by_rule);
                CHECK_FALSE(v.verdict.evaluation.undecidable);
            }
            {
                // The declared success status with a body one byte over the transport's cap.
                fv::Response big;
                big.status = s.success.status;
                big.filler_bytes = ob::kMaxResponseBodyBytes + 1;
                fv::ListenerOptions opts;
                opts.fallback = fv::Script::respond(big);
                fv::Listener l{opts};
                REQUIRE(l.ok());
                auto prepared = prepare_to(def, s, d, l.port());
                auto t = make_transport();
                const auto res = t.send(prepared.request, tst::deadline_in(5s));
                CHECK(res.core.outcome == SendOutcome::EffectAssumed);
                CHECK(res.core.reason == Reason::SuccessOverCap);
                const auto v = ob::classify_send_result(def, res, ctx());
                CHECK(v.verdict.evaluation.outcome == Out::EffectAssumed);
                CHECK_FALSE(v.verdict.extracted.reference.has_value());
            }
        }
    }
}

TEST_CASE("T-CON job: a shipped pack uses no job word unless it states the version that has them",
          "[outbound_contract]") {
    CHECK_FALSE(yuzu::server::kBundledOutboundPacks.empty());
    for (const auto& [file, bytes] : yuzu::server::kBundledOutboundPacks) {
        INFO(file);
        const auto r = ob::parse_pack(bytes);
        REQUIRE(r.has_value());
        CHECK(r->registry_version() >= ob::kMinOutboundRegistryVersion);
        if (r->registry_version() >= ob::kJobsRegistryVersion)
            continue;
        for (const auto& d : r->definitions()) {
            INFO(d.id);
            CHECK_FALSE(d.job.has_value());
            CHECK_FALSE(ob::is_job_poll(d));
            for (const auto& rule : d.rules)
                CHECK(rule.outcome != ob::RuleOutcome::JobStarted);
        }
    }
}

#endif // OUTBOUND_CONTRACT_PURE_ONLY
