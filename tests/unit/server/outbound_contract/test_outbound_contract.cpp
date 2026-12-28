/**
 * test_outbound_contract.cpp -- PR 1.11 (outbound REST engine): the vendor contract suite. One set
 * of neutral cases runs over two packs, the shipped ServiceNow pack and a synthetic fixture pack of
 * another guarantee class; only the data in outbound_contract_subjects.hpp differs between them.
 * Each case says what a pack must make the engine do with one vendor's request and answers:
 * which definitions it declares and with what class, the exact request it renders, how each
 * declared answer and each answer that may have had an effect is read, and where the vendor's
 * reference is read from.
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
#include <span>
#include <string>
#include <string_view>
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

#endif // OUTBOUND_CONTRACT_PURE_ONLY
