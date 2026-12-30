// libFuzzer harness for the outbound REST engine's pack parser and response evaluator:
// server/core/src/outbound_pack.cpp, outbound_request_definition.cpp, outbound_conditions.cpp and
// outbound_outcome_rules.cpp. The body of a vendor's response arrives from the network; a pack is a
// file the server reads at start.
//
// Input: a pack, a line holding only "%%", then a response body. Without that line the whole input
// is a body, judged by the pack below, so the evaluator is reached from the first run.
//
// Every definition of an accepted pack judges the body under a status of each kind that the
// evaluator tells apart. Nothing here is guarded: neither the parser nor the evaluator may throw on
// any bytes. Checked besides memory safety and UB: the same input gives the same answer; an answer
// that could not be decided is never "delivered" or "rejected" and never a record count, and on a
// mutation it is ambiguous when a rule for the status has conditions; a rule whose conditions are in
// doubt, reached first, stops the evaluation; and one whose conditions hold, reached first, is the
// rule that decides. The last two are held against conditions_hold, so they check how its answer is
// used, not the comparison itself: the unit tests check that.
//
// Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh, with the OpenSSL stand-in
// headers of tests/fuzz/openssl_stub first on the include path. Keep the two in sync.

#include "outbound_conditions.hpp"
#include "outbound_outcome_rules.hpp"
#include "outbound_pack.hpp"
#include "outbound_strict_json.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string_view>

namespace {

namespace ob = yuzu::server::outbound;

constexpr std::string_view kPack = R"json({
  "pack_format": 1, "registry_version": 7, "name": "fuzz_api", "version": 1,
  "definitions": [
   {"id": "create_record", "effect": "mutation", "method": "post", "path_segments": ["records"],
    "rules": [
      {"status_lo": 200, "status_hi": 200, "outcome": "rejected",
       "when": [{"pointer": "/state", "op": "in", "values": ["failed", "void"]}]},
      {"status_lo": 200, "status_hi": 200, "outcome": "delivered",
       "when": [{"count": {"list": "/items", "field": "/state", "equals": "failed"},
                 "op": "eq", "value": 0},
                {"pointer": "/n", "op": "ge", "value": 1}]},
      {"status_lo": 201, "status_hi": 201, "outcome": "delivered",
       "when": [{"count": {"list": "", "field": "/a/b", "equals": null}, "op": "lt", "value": 2}]}],
    "extraction": [
      {"name": "ref", "source": "first_element", "list": "/items", "field": "/state",
       "equals": "new", "pointer": "/id", "is_reference": true},
      {"name": "note", "source": "json_pointer", "pointer": "/note"}],
    "guarantee": {"class": "none"}},
   {"id": "get_record", "effect": "read", "method": "get", "path_segments": ["records"],
    "rules": [{"status_lo": 200, "status_hi": 299, "outcome": "rejected",
               "when": [{"pointer": "/error", "op": "eq", "value": true}]}]},
   {"id": "find_record", "effect": "read", "method": "get", "path_segments": ["records"],
    "query": [{"name": "filter", "value": {"$key_filter": "ref"}}],
    "matches": {"result_pointer": "/items", "key_pointer": "/ref", "reference_pointer": "/id"}}
  ]
})json";

/// What the rules of `def` say of `doc` before the first one that has a pointer of its own.
struct Leading {
    ob::Truth holds = ob::Truth::False; ///< the first answer that is not False, if any
    std::size_t rule = 0;               ///< the rule that gave it
};
Leading leading_rules(const ob::RequestDefinition& def, int status, const nlohmann::json& doc) {
    ob::VisitBudget budget;
    for (std::size_t i = 0; i < def.rules.size(); ++i) {
        const auto& rule = def.rules[i];
        if (status < rule.status_lo || status > rule.status_hi)
            continue;
        if (rule.pointer.has_value())
            break;
        const auto holds = ob::conditions_hold(rule.when, doc, budget);
        if (holds != ob::Truth::False)
            return {holds, i};
    }
    return {};
}

void judge(const ob::RequestDefinition& def, std::string_view body) {
    using Out = ob::ContractOutcome;
    const std::chrono::system_clock::time_point now{std::chrono::seconds{1'000'000'000}};
    const ob::EvalContext ctx{now, now + std::chrono::hours{1}};
    const auto doc = ob::parse_strict(body, ob::kMaxResponseBodyBytes);
    for (const int status : {100, 200, 201, 302, 400, 401, 404, 408, 429, 500}) {
        const ob::CompleteResponse response{status, {}, body, false};
        const auto once = ob::evaluate_response(def, response, ctx);
        const auto again = ob::evaluate_response(def, response, ctx);
        if (once.evaluation.outcome != again.evaluation.outcome ||
            once.evaluation.undecidable != again.evaluation.undecidable ||
            once.extracted.reference != again.extracted.reference)
            std::abort();
        if (once.evaluation.undecidable &&
            (once.evaluation.outcome == Out::Delivered || once.evaluation.outcome == Out::Rejected))
            std::abort();
        const bool conditional = std::ranges::any_of(def.rules, [&](const auto& rule) {
            return !rule.when.empty() && status >= rule.status_lo && status <= rule.status_hi;
        });
        if (once.evaluation.undecidable && conditional && def.effect == ob::Effect::Mutation &&
            once.evaluation.outcome != Out::Ambiguous)
            std::abort();
        const auto lead = doc.has_value() ? leading_rules(def, status, *doc) : Leading{};
        if (lead.holds == ob::Truth::Doubt &&
            (!once.evaluation.undecidable ||
             (def.effect == ob::Effect::Mutation && once.evaluation.outcome != Out::Ambiguous)))
            std::abort();
        // A read with `matches` never names the rule that says delivered.
        if (lead.holds == ob::Truth::True && !def.matches.has_value() &&
            once.evaluation.rule_index != std::optional{lead.rule})
            std::abort();
        if (def.matches.has_value()) {
            const auto probe = ob::evaluate_probe(def, "abc123", response, ctx);
            if (probe.finding.has_value() &&
                (probe.evaluation.undecidable || probe.evaluation.outcome != Out::Delivered))
                std::abort();
        }
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    static const auto built_in = ob::parse_pack(kPack);
    if (!built_in.has_value())
        std::abort(); // the pack above must stay valid, or the evaluator is not reached
    const std::string_view in(reinterpret_cast<const char*>(data), size);
    constexpr std::string_view kSplit = "\n%%\n";
    const auto at = in.find(kSplit);
    if (at == std::string_view::npos) {
        for (const auto& def : built_in->definitions())
            judge(def, in);
        return 0;
    }
    const auto pack = ob::parse_pack(in.substr(0, at));
    if (!pack.has_value())
        return 0;
    for (const auto& def : pack->definitions())
        judge(def, in.substr(at + kSplit.size()));
    return 0;
}
