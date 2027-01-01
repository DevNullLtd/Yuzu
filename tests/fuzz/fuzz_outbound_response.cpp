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
// mutation it is ambiguous when a rule for the status has conditions; a rule whose conditions are
// in doubt, reached first, stops the evaluation; and one whose conditions hold, reached first, is
// the rule that decides, except that the rule of a job poll that says "delivered" is never read
// that way by evaluate_response: the answer is a read that failed, undecidable, with no rule
// named, because evaluate_job_poll alone reads a poll's answer. The last two are held against
// conditions_hold, so they check how its answer is used, not the comparison itself: the unit
// tests check that.
//
// Jobs: a definition with a `job` block never answers "effect assumed"; a started job has a job
// reference that passes is_job_reference, and a job with no readable reference is unclear; a job
// poll is never "delivered" by evaluate_response; under evaluate_job_poll a finding is set exactly
// when the outcome is "delivered" (and then only on 200, 201 or 202). A finding other than
// "unclear" is the one set of the job that holds while every other set is false, and when exactly
// one set holds and none is in doubt the finding is that set's, both judged again here against
// conditions_hold. The poll's own rules share one visit budget with the four sets; the second
// judging takes that into account.
//
// Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh, with the OpenSSL stand-in
// headers of tests/fuzz/openssl_stub first on the include path. Keep the two in sync.

#include "outbound_conditions.hpp"
#include "outbound_outcome_rules.hpp"
#include "outbound_pack.hpp"
#include "outbound_strict_json.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace {

namespace ob = yuzu::server::outbound;

constexpr std::string_view kPack = R"json({
  "pack_format": 1, "registry_version": 8, "name": "fuzz_api", "version": 1,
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
    "matches": {"result_pointer": "/items", "key_pointer": "/ref", "reference_pointer": "/id"}},
   {"id": "start_job", "effect": "mutation", "method": "post", "path_segments": ["jobs"],
    "rules": [
      {"status_lo": 200, "status_hi": 200, "pointer": "/id", "outcome": "delivered"},
      {"status_lo": 202, "status_hi": 202, "outcome": "job_started"},
      {"status_lo": 302, "status_hi": 302, "outcome": "effect_assumed"}],
    "extraction": [{"name": "ref", "source": "json_pointer", "pointer": "/id",
                    "is_reference": true}],
    "job": {"reference": "/job/id", "poll": "check_job", "interval_seconds": 30,
            "max_wait_seconds": 3600,
            "succeeded": [{"pointer": "/state", "op": "eq", "value": "done"}],
            "partial": [{"count": {"list": "/items", "field": "/state", "equals": "failed"},
                         "op": "gt", "value": 0}],
            "failed": [{"pointer": "/state", "op": "eq", "value": "failed"}],
            "running": [{"pointer": "/state", "op": "in", "values": ["queued", "running"]}]},
    "guarantee": {"class": "none"}},
   {"id": "check_job", "effect": "read", "method": "get",
    "path_segments": ["jobs", {"$job_ref": true}]}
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

/// What a job's start answer may be. A definition with no job never starts one.
void check_start_verdict(const ob::RequestDefinition& def, int status,
                         const ob::ResponseVerdict& v) {
    using Out = ob::ContractOutcome;
    if (!def.job.has_value()) {
        if (v.job.has_value() || v.evaluation.outcome == Out::JobStarted)
            std::abort();
        return;
    }
    if (v.evaluation.outcome == Out::EffectAssumed) // a job never assumes its effect
        std::abort();
    if (v.evaluation.outcome == Out::JobStarted) {
        if (!v.job.has_value() || !v.job->reference.has_value() ||
            !ob::is_job_reference(*v.job->reference) || v.evaluation.undecidable ||
            !v.evaluation.by_rule || status < 200 || status > 202)
            std::abort();
    } else if (v.job.has_value() &&
               (v.job->reference.has_value() || v.evaluation.outcome != Out::Ambiguous ||
                !v.evaluation.undecidable)) {
        std::abort(); // a job found with no readable reference is unclear, never started
    }
}

/// The answer to the poll of `start`, judged again against conditions_hold.
void judge_job_poll(const ob::RequestDefinition& start, const ob::RequestDefinition& poll,
                    int status, std::string_view body, const ob::EvalContext& ctx,
                    const std::expected<nlohmann::json, ob::JsonFault>& doc) {
    using Out = ob::ContractOutcome;
    const ob::CompleteResponse response{status, {}, body, false};
    const auto v = ob::evaluate_job_poll(start, poll, response, ctx);
    const auto again = ob::evaluate_job_poll(start, poll, response, ctx);
    if (v.finding != again.finding || v.evaluation.outcome != again.evaluation.outcome)
        std::abort();
    if (v.finding.has_value() != (v.evaluation.outcome == Out::Delivered))
        std::abort();
    if (!v.finding.has_value())
        return;
    if (v.evaluation.undecidable || status < 200 || status > 202 || !doc.has_value())
        std::abort();
    const ob::JobDecl& job = *start.job;
    const std::array<const std::vector<ob::Condition>*, 4> sets{&job.succeeded, &job.partial,
                                                                &job.failed, &job.running};
    // Judges the four sets on `budget`: how many hold, which one is the last to, and whether any is
    // in doubt.
    struct Held {
        std::size_t holding = 0;
        std::size_t which = 4;
        bool doubt = false;
    };
    const auto judge_sets = [&](ob::VisitBudget& budget) {
        Held held;
        for (std::size_t i = 0; i < sets.size(); ++i) {
            const auto truth =
                sets[i]->empty() ? ob::Truth::False : ob::conditions_hold(*sets[i], *doc, budget);
            if (truth == ob::Truth::Doubt)
                held.doubt = true;
            if (truth == ob::Truth::True) {
                ++held.holding;
                held.which = i;
            }
        }
        return held;
    };
    // The findings follow the order of the sets: succeeded, partial, failed, running.
    if (*v.finding != ob::JobFinding::Unclear) {
        // The evaluator had at most a whole budget, so a whole budget here gives the same answers
        // for the sets it read as certain.
        ob::VisitBudget budget;
        const auto held = judge_sets(budget);
        if (held.doubt || held.holding != 1 || static_cast<std::size_t>(*v.finding) != held.which)
            std::abort();
        return;
    }
    // Unclear is right for no set, two or more, or a set in doubt. It is also the answer when the
    // poll's own rules spent visits the sets needed, so the budget here is taken down by every rule
    // of the poll that covers the status and has conditions, which is at least what they spent.
    ob::VisitBudget budget;
    for (const auto& rule : poll.rules) {
        if (status >= rule.status_lo && status <= rule.status_hi && !rule.when.empty())
            static_cast<void>(ob::conditions_hold(rule.when, *doc, budget));
    }
    const auto held = judge_sets(budget);
    if (!held.doubt && held.holding == 1)
        std::abort();
}

void judge(const ob::RequestDefinition& def, std::string_view body,
           std::span<const ob::RequestDefinition> pack) {
    using Out = ob::ContractOutcome;
    const std::chrono::system_clock::time_point now{std::chrono::seconds{1'000'000'000}};
    const ob::EvalContext ctx{now, now + std::chrono::hours{1}};
    const auto doc = ob::parse_strict(body, ob::kMaxResponseBodyBytes);
    const ob::RequestDefinition* poll = nullptr;
    if (def.job.has_value()) {
        const auto it = std::ranges::find(pack, def.job->poll, &ob::RequestDefinition::id);
        if (it != pack.end())
            poll = &*it;
    }
    for (const int status : {100, 200, 201, 202, 302, 400, 401, 404, 408, 429, 500}) {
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
        check_start_verdict(def, status, once);
        // A job poll is judged by evaluate_job_poll alone, never "delivered" here.
        if (ob::is_job_poll(def) && once.evaluation.outcome == Out::Delivered)
            std::abort();
        if (poll != nullptr)
            judge_job_poll(def, *poll, status, body, ctx, doc);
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
        // A read with `matches` never names the rule that says delivered. Nor does a job poll: its
        // "delivered" answer is a read that failed, undecidable, with no rule named. Any other rule
        // of a poll is named as for any read.
        if (lead.holds == ob::Truth::True && !def.matches.has_value()) {
            const auto& ev = once.evaluation;
            if (ob::is_job_poll(def) &&
                def.rules[lead.rule].outcome == ob::RuleOutcome::Delivered) {
                if (ev.outcome != Out::ReadFailed || !ev.undecidable || ev.by_rule ||
                    ev.rule_index.has_value())
                    std::abort();
            } else if (ev.rule_index != std::optional{lead.rule}) {
                std::abort();
            }
        }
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
            judge(def, in, built_in->definitions());
        return 0;
    }
    const auto pack = ob::parse_pack(in.substr(0, at));
    if (!pack.has_value())
        return 0;
    for (const auto& def : pack->definitions())
        judge(def, in.substr(at + kSplit.size()), pack->definitions());
    return 0;
}
