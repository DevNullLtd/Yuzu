/**
 * test_outbound_outcome_rules.cpp -- PR 1.1c-2 (outbound REST engine): the response evaluator of
 * outbound_outcome_rules.hpp. evaluate_response() says what one complete response means for the
 * request that drew it, under the rules of that request's definition: the ordered rules, the
 * not-processed list, the table for a response no rule matched, a body that cannot be read, the
 * reference extraction that can turn a success into an assumed effect, and the Retry-After fact.
 * Each case below is one way a response could be read wrongly (an ambiguous answer read as "it did
 * not happen", an unreadable body read as a decision), and most have a positive twin.
 *
 * evaluate_job_poll() reads the answer to a job poll: the four condition sets of a `job` block are
 * judged together, and a finding other than "unclear" needs exactly one of them to hold. Each of
 * its cases is a way a job could be read as done, or as failed, on an answer that does not say so.
 *
 * Pure: no I/O, no network, no clock. Fixtures are neutral and hand-written; every expected
 * outcome is written out, never derived from the evaluator or from the validator's predicate.
 */
#include "outbound_outcome_rules.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <limits>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include "outbound_request_definition.hpp"
#include "outbound_sweep_support.hpp"

using namespace yuzu::server::outbound;
using nlohmann::json;
using namespace std::string_literals;
using Out = ContractOutcome;
using Hdrs = std::vector<std::pair<std::string, std::string>>;

namespace {

PackPointer ptr(std::string_view text) {
    auto p = parse_pack_pointer(text);
    REQUIRE(p.has_value());
    return *p;
}

OutcomeRule status_rule(std::uint16_t lo, std::uint16_t hi, RuleOutcome o) {
    return OutcomeRule{lo, hi, std::nullopt, std::nullopt, o};
}
OutcomeRule ptr_rule(std::uint16_t lo, std::uint16_t hi, std::string_view p, RuleOutcome o) {
    return OutcomeRule{lo, hi, ptr(p), std::nullopt, o};
}
OutcomeRule lit_rule(std::uint16_t lo, std::uint16_t hi, std::string_view p, RuleLiteral lit,
                     RuleOutcome o) {
    return OutcomeRule{lo, hi, ptr(p), std::move(lit), o};
}

/// A rule with conditions and no pointer of its own.
OutcomeRule when_rule(std::uint16_t lo, std::uint16_t hi, std::vector<Condition> when,
                      RuleOutcome o) {
    OutcomeRule r = status_rule(lo, hi, o);
    r.when = std::move(when);
    return r;
}
Condition cond(std::string_view p, ConditionOp op, RuleLiteral value) {
    Condition c;
    c.pointer = ptr(p);
    c.op = op;
    c.values = {std::move(value)};
    return c;
}
/// How many elements of /items have the /state `state`, compared with `n`.
Condition count_cond(std::string state, ConditionOp op, std::int64_t n) {
    Condition c;
    c.count = ElementMatch{ptr("/items"), ptr("/state"), std::move(state)};
    c.op = op;
    c.values = {n};
    return c;
}

ExtractionSpec json_spec(std::string name, std::string_view p, bool reference = false) {
    ExtractionSpec e;
    e.name = std::move(name);
    e.source = ExtractionSource::JsonPointer;
    e.pointer = ptr(p);
    e.is_reference = reference;
    return e;
}
ExtractionSpec header_spec(std::string name, std::string header, bool reference = false) {
    ExtractionSpec e;
    e.name = std::move(name);
    e.source = ExtractionSource::ResponseHeader;
    e.header = std::move(header);
    e.is_reference = reference;
    return e;
}

/// A valid class D mutation with the given rules. It must pass validation: the evaluator's
/// precondition.
RequestDefinition mutation(std::vector<OutcomeRule> rules,
                           std::vector<std::uint16_t> not_processed = {},
                           std::vector<ExtractionSpec> extraction = {}) {
    RequestDefinition d;
    d.id = "create_item";
    d.effect = Effect::Mutation;
    d.method = HttpMethod::Post;
    d.path_segments = {Constant{"items"}};
    d.rules = std::move(rules);
    d.not_processed = std::move(not_processed);
    d.extraction = std::move(extraction);
    d.guarantee = NoGuaranteeDecl{};
    const auto fault = validate_definition(d);
    INFO("fixture fault at " << (fault ? fault->where : ""));
    REQUIRE_FALSE(fault.has_value());
    return d;
}

/// A valid plain read.
RequestDefinition read(std::vector<OutcomeRule> rules) {
    RequestDefinition d;
    d.id = "get_item";
    d.effect = Effect::Read;
    d.method = HttpMethod::Get;
    d.path_segments = {Constant{"items"}};
    d.rules = std::move(rules);
    const auto fault = validate_definition(d);
    INFO("fixture fault at " << (fault ? fault->where : ""));
    REQUIRE_FALSE(fault.has_value());
    return d;
}

struct Resp {
    int status = 200;
    std::string body;
    Hdrs headers;
    bool not_identity = false;
};

EvalContext ctx() {
    const std::chrono::system_clock::time_point now{std::chrono::seconds{1'000'000'000}};
    return EvalContext{now, now + std::chrono::hours{1}};
}

ResponseVerdict eval(const RequestDefinition& d, const Resp& r) {
    return evaluate_response(
        d, CompleteResponse{r.status, HeaderView{r.headers}, r.body, r.not_identity}, ctx());
}

/// The outcome of `d` for a response of `status` with `body`, and whether a rule decided it.
struct Got {
    Out outcome;
    bool by_rule;
    std::optional<std::size_t> rule_index;
    bool undecidable;
};
Got got(const RequestDefinition& d, int status, std::string body = "") {
    const auto v = eval(d, Resp{status, std::move(body), {}, false});
    return {v.evaluation.outcome, v.evaluation.by_rule, v.evaluation.rule_index,
            v.evaluation.undecidable};
}

/// The same response and a status-only unmatched check: no rule matched.
void check_unmatched(const Got& g, Out want) {
    CHECK(g.outcome == want);
    CHECK_FALSE(g.by_rule);
    CHECK_FALSE(g.rule_index.has_value());
    CHECK_FALSE(g.undecidable);
}

// --- probe fixtures ---------------------------------------------------------------------------

constexpr std::string_view kKey = "abc123";

/// A valid probe read: it filters on the key and matches rows under /result by their /ref.
RequestDefinition probe_read(std::vector<OutcomeRule> rules = {},
                             std::optional<std::string_view> reference = "/id",
                             std::string_view result = "/result") {
    RequestDefinition d;
    d.id = "find_record";
    d.effect = Effect::Read;
    d.method = HttpMethod::Get;
    d.path_segments = {Constant{"records"}};
    d.query = {QueryParam{"filter", KeyFilter{"ref"}}, QueryParam{"limit", Constant{"2"}}};
    d.rules = std::move(rules);
    ProbeMatch m{ptr(result), ptr("/ref"), std::nullopt};
    if (reference.has_value())
        m.reference_pointer = ptr(*reference);
    d.matches = std::move(m);
    const auto fault = validate_definition(d);
    INFO("fixture fault at " << (fault ? fault->where : ""));
    REQUIRE_FALSE(fault.has_value());
    return d;
}

ProbeVerdict probe(const RequestDefinition& d, const Resp& r, std::string_view key = kKey) {
    return evaluate_probe(
        d, key, CompleteResponse{r.status, HeaderView{r.headers}, r.body, r.not_identity}, ctx());
}
ProbeVerdict probe(const RequestDefinition& d, int status, std::string body,
                   std::string_view key = kKey) {
    return probe(d, Resp{status, std::move(body), {}, false}, key);
}

/// The answer is no finding: ReadFailed, undecidable, no rule named, nothing else set.
void check_no_finding(const ProbeVerdict& v) {
    CHECK(v.evaluation.outcome == Out::ReadFailed);
    CHECK(v.evaluation.undecidable);
    CHECK_FALSE(v.evaluation.by_rule);
    CHECK_FALSE(v.evaluation.rule_index.has_value());
    CHECK_FALSE(v.finding.has_value());
    CHECK_FALSE(v.reference.has_value());
    CHECK_FALSE(v.reference_fault.has_value());
}

/// A passed-through verdict: not Delivered, undecidable not set, no finding.
void check_passed_through(const ProbeVerdict& v, Out want) {
    CHECK(v.evaluation.outcome == want);
    CHECK_FALSE(v.evaluation.undecidable);
    CHECK_FALSE(v.finding.has_value());
    CHECK_FALSE(v.reference.has_value());
    CHECK_FALSE(v.reference_fault.has_value());
}

// --- job fixtures -----------------------------------------------------------------------------

constexpr std::string_view kStarted = R"({"job":{"id":"job-17"}})";

std::vector<Condition> state_is(std::string value) {
    return {cond("/state", ConditionOp::Equal, std::move(value))};
}

/// A job whose poll answer says its state at /state: done, partial, failed or running.
JobDecl job_decl(std::string poll = "check_job") {
    JobDecl j;
    j.reference = ptr("/job/id");
    j.poll = std::move(poll);
    j.interval = std::chrono::seconds{30};
    j.max_wait = std::chrono::seconds{3600};
    j.succeeded = state_is("done");
    j.partial = state_is("partial");
    j.failed = state_is("failed");
    j.running = state_is("running");
    return j;
}

/// A valid class D mutation that only starts a job.
RequestDefinition job_start(JobDecl job, std::vector<OutcomeRule> rules) {
    RequestDefinition d;
    d.id = "start_job";
    d.effect = Effect::Mutation;
    d.method = HttpMethod::Post;
    d.path_segments = {Constant{"jobs"}};
    d.rules = std::move(rules);
    d.guarantee = NoGuaranteeDecl{};
    d.job = std::move(job);
    const auto fault = validate_definition(d);
    INFO("fixture fault at " << (fault ? fault->where : ""));
    REQUIRE_FALSE(fault.has_value());
    return d;
}
/// The same, started by a 202.
RequestDefinition job_start() {
    return job_start(job_decl(), {status_rule(202, 202, RuleOutcome::JobStarted)});
}

/// A valid job poll: GET jobs/<the job's reference>.
RequestDefinition job_poll(std::vector<OutcomeRule> rules = {}) {
    RequestDefinition d;
    d.id = "check_job";
    d.effect = Effect::Read;
    d.method = HttpMethod::Get;
    d.path_segments = {Constant{"jobs"}, JobRef{}};
    d.rules = std::move(rules);
    const auto fault = validate_definition(d);
    INFO("fixture fault at " << (fault ? fault->where : ""));
    REQUIRE_FALSE(fault.has_value());
    return d;
}

/// A start answer whose reference is `id`.
std::string started_with(const json& id) {
    return json{{"job", {{"id", id}}}}.dump();
}

JobVerdict poll_job(const RequestDefinition& start, const RequestDefinition& poll, const Resp& r) {
    return evaluate_job_poll(
        start, poll, CompleteResponse{r.status, HeaderView{r.headers}, r.body, r.not_identity},
        ctx());
}
JobVerdict poll_job(const RequestDefinition& start, const RequestDefinition& poll, int status,
                    std::string body) {
    return poll_job(start, poll, Resp{status, std::move(body), {}, false});
}
/// The usual pair: the start of job_start() and its poll.
JobVerdict poll_job(int status, std::string body) {
    return poll_job(job_start(), job_poll(), status, std::move(body));
}

/// The answer is no finding: ReadFailed, undecidable, no rule named, nothing else set.
void check_job_unreadable(const JobVerdict& v) {
    CHECK(v.evaluation.outcome == Out::ReadFailed);
    CHECK(v.evaluation.undecidable);
    CHECK_FALSE(v.evaluation.by_rule);
    CHECK_FALSE(v.evaluation.rule_index.has_value());
    CHECK_FALSE(v.finding.has_value());
}

/// A passed-through verdict: not Delivered, undecidable not set, no finding.
void check_job_passed_through(const JobVerdict& v, Out want) {
    CHECK(v.evaluation.outcome == want);
    CHECK_FALSE(v.evaluation.undecidable);
    CHECK_FALSE(v.finding.has_value());
}

/// A readable answer with this finding.
void check_job_found(const JobVerdict& v, JobFinding want) {
    CHECK(v.evaluation.outcome == Out::Delivered);
    CHECK_FALSE(v.evaluation.undecidable);
    REQUIRE(v.finding.has_value());
    CHECK(*v.finding == want);
}

} // namespace

TEST_CASE("T21 rules: first match wins, rule_index, by_rule", "[outbound_outcome]") {
    const auto d = mutation({status_rule(200, 299, RuleOutcome::Delivered),
                             ptr_rule(200, 299, "/x", RuleOutcome::Rejected)});
    const auto g = got(d, 200);
    CHECK(g.outcome == Out::Delivered);
    CHECK(g.by_rule);
    CHECK(g.rule_index == std::optional<std::size_t>{0});
    CHECK_FALSE(g.undecidable);

    // The first rule's range does not hold the status: the second decides, with its own index.
    const auto d2 = mutation({status_rule(300, 399, RuleOutcome::EffectAssumed),
                              status_rule(200, 299, RuleOutcome::Delivered)});
    const auto g2 = got(d2, 204);
    CHECK(g2.outcome == Out::Delivered);
    CHECK(g2.rule_index == std::optional<std::size_t>{1});

    // The range is inclusive at both ends and no rule reaches past it.
    CHECK(got(d2, 200).by_rule);
    CHECK(got(d2, 299).by_rule);
    check_unmatched(got(d2, 199), Out::Ambiguous);
    check_unmatched(got(mutation({status_rule(201, 202, RuleOutcome::Delivered)}), 203),
                    Out::EffectAssumed);

    // No rule matched: by_rule is false, there is no rule index.
    check_unmatched(got(mutation({}), 200), Out::EffectAssumed);
}

TEST_CASE("when: a true condition decides, a false one falls through, doubt stops",
          "[outbound_outcome]") {
    // A later rule and the status table both say "delivered" or "assumed": what doubt must not
    // reach.
    const auto d = mutation({when_rule(200, 200, {cond("/state", ConditionOp::Equal, "failed"s)},
                                       RuleOutcome::Rejected),
                             status_rule(200, 200, RuleOutcome::Delivered)});
    const auto yes = got(d, 200, R"({"state":"failed"})");
    CHECK(yes.outcome == Out::Rejected);
    CHECK(yes.rule_index == std::optional<std::size_t>{0});
    CHECK_FALSE(yes.undecidable);
    for (const char* body : {R"({"state":"ok"})", R"({"state":null})", "{}"}) {
        INFO(body);
        const auto no = got(d, 200, body);
        CHECK(no.outcome == Out::Delivered);
        CHECK(no.rule_index == std::optional<std::size_t>{1});
    }
    for (const char* body : {R"({"state":7})", R"({"state":{}})", "[]", "7", "", "not json"}) {
        INFO(body);
        const auto doubt = got(d, 200, body);
        CHECK(doubt.outcome == Out::Ambiguous);
        CHECK(doubt.undecidable);
        CHECK_FALSE(doubt.by_rule);
        CHECK_FALSE(doubt.rule_index.has_value());
    }
    // Another status never reads the body.
    check_unmatched(got(d, 500, "not json"), Out::Ambiguous);
}

TEST_CASE("when: a success that a condition cannot be read from is ambiguous, whatever the order",
          "[outbound_outcome]") {
    const auto delivered =
        when_rule(200, 200, {count_cond("failed", ConditionOp::Equal, 0)}, RuleOutcome::Delivered);
    const auto rejected =
        when_rule(200, 200, {cond("/state", ConditionOp::Equal, "failed"s)}, RuleOutcome::Rejected);
    std::string long_list = R"({"state":"done","items":[)";
    for (int i = 0; i < 1'001; ++i)
        long_list += i == 0 ? R"({"state":"ok"})" : R"(,{"state":"ok"})";
    long_list += "]}";
    const auto unclear = [](const Got& e) {
        return e.outcome == Out::Ambiguous && e.undecidable && !e.by_rule;
    };
    // The delivered rule first: a list it cannot read hides the refusal after it, and is unclear.
    const auto first = mutation({delivered, rejected});
    CHECK(unclear(got(first, 200, R"({"state":"failed","items":"x"})")));
    CHECK(unclear(got(first, 200, R"({"state":"done","items":[{}]})")));
    CHECK(unclear(got(first, 200, long_list)));
    // The refusal first: it decides before the list is read.
    const auto last = mutation({rejected, delivered});
    CHECK(got(last, 200, R"({"state":"failed","items":"x"})").outcome == Out::Rejected);
    CHECK(unclear(got(last, 200, R"({"state":"done","items":"x"})")));
    // A rule with a pointer and no conditions assumes the effect when the body is not usable; with
    // conditions beside the pointer it does not.
    auto rule = lit_rule(200, 200, "/ok", true, RuleOutcome::Delivered);
    CHECK(got(mutation({rule}), 200, "not json").outcome == Out::EffectAssumed);
    rule.when = {cond("/n", ConditionOp::Equal, std::int64_t{1})};
    CHECK(unclear(got(mutation({rule}), 200, "not json")));
}

TEST_CASE("when: an unusable 2xx body is unclear when any rule for the status has conditions",
          "[outbound_outcome]") {
    const auto refusal = lit_rule(200, 200, "/error", true, RuleOutcome::Rejected);
    const auto delivered =
        when_rule(200, 200, {count_cond("failed", ConditionOp::Equal, 0)}, RuleOutcome::Delivered);
    for (const char* body : {"", "<html>", R"({"items":[],"items":[]})"}) {
        INFO(body);
        for (const auto& d : {mutation({refusal, delivered}), mutation({delivered, refusal})}) {
            const auto e = got(d, 200, body);
            CHECK(e.outcome == Out::Ambiguous);
            CHECK(e.undecidable);
            CHECK_FALSE(e.by_rule);
        }
        // Conditions on another status say nothing of this one.
        auto other = delivered;
        other.status_lo = other.status_hi = 201;
        CHECK(got(mutation({refusal, other}), 200, body).outcome == Out::EffectAssumed);
    }
    // A readable body is judged by the rules in order.
    CHECK(got(mutation({refusal, delivered}), 200, R"({"error":true,"items":[]})").outcome ==
          Out::Rejected);
    CHECK(got(mutation({refusal, delivered}), 200, R"({"items":[]})").outcome == Out::Delivered);
}

TEST_CASE("when: refusal, unclear and delivered rules in the order the pack page shows",
          "[outbound_outcome]") {
    Condition done = cond("/state", ConditionOp::InSet, "done"s);
    done.values.push_back("closed"s);
    const auto d =
        mutation({when_rule(200, 200, {cond("/state", ConditionOp::Equal, "failed"s)},
                            RuleOutcome::Rejected),
                  when_rule(200, 200, {count_cond("failed", ConditionOp::Greater, 0)},
                            RuleOutcome::Ambiguous),
                  when_rule(200, 200, {done, count_cond("failed", ConditionOp::Equal, 0)},
                            RuleOutcome::Delivered)});
    CHECK(got(d, 200, R"({"state":"failed","items":"x"})").outcome == Out::Rejected);
    CHECK(got(d, 200, R"({"state":"done","items":[{"state":"failed"}]})").outcome ==
          Out::Ambiguous);
    CHECK(got(d, 200, R"({"state":"done","items":[{}]})").outcome == Out::Ambiguous);
    CHECK(got(d, 200, R"({"state":"closed","items":[{"state":"ok"}]})").outcome == Out::Delivered);
    // A state no rule names, and an answer with no list, match no rule.
    check_unmatched(got(d, 200, R"({"state":"new","items":[]})"), Out::EffectAssumed);
    check_unmatched(got(d, 200, R"({"state":"done"})"), Out::EffectAssumed);
}

TEST_CASE("when: a rule may call a success ambiguous", "[outbound_outcome]") {
    const auto d = mutation({when_rule(200, 200, {count_cond("failed", ConditionOp::Greater, 0)},
                                       RuleOutcome::Ambiguous),
                             status_rule(200, 200, RuleOutcome::Delivered)});
    const auto partly = got(d, 200, R"({"items":[{"state":"ok"},{"state":"failed"}]})");
    CHECK(partly.outcome == Out::Ambiguous);
    CHECK(partly.by_rule);
    CHECK_FALSE(partly.undecidable);
    CHECK(got(d, 200, R"({"items":[{"state":"ok"}]})").outcome == Out::Delivered);
}

TEST_CASE("when: doubt on a status that is not a success is ambiguous, and on a read failed",
          "[outbound_outcome]") {
    const auto when = std::vector{cond("/code", ConditionOp::Equal, std::int64_t{4})};
    const auto m = mutation({when_rule(400, 400, when, RuleOutcome::Rejected),
                             status_rule(400, 400, RuleOutcome::Rejected)});
    CHECK(got(m, 400, R"({"code":4})").outcome == Out::Rejected);
    const auto doubt = got(m, 400, R"({"code":"4"})");
    CHECK(doubt.outcome == Out::Ambiguous);
    CHECK(doubt.undecidable);

    const auto r = read({when_rule(200, 200, when, RuleOutcome::Delivered)});
    CHECK(got(r, 200, R"({"code":4})").outcome == Out::Delivered);
    const auto failed = got(r, 200, R"({"code":"4"})");
    CHECK(failed.outcome == Out::ReadFailed);
    CHECK(failed.undecidable);
}

TEST_CASE("when: stands beside the rule's own pointer, and both must hold", "[outbound_outcome]") {
    auto rule = lit_rule(200, 200, "/ok", true, RuleOutcome::Delivered);
    rule.when = {cond("/n", ConditionOp::GreaterOrEqual, std::int64_t{2})};
    const auto d = mutation({rule});
    CHECK(got(d, 200, R"({"ok":true,"n":2})").by_rule);
    check_unmatched(got(d, 200, R"({"ok":true,"n":1})"), Out::EffectAssumed);
    // The pointer is read first: when it does not match, a condition in doubt is not consulted.
    check_unmatched(got(d, 200, R"({"ok":false,"n":"2"})"), Out::EffectAssumed);
    CHECK(got(d, 200, R"({"ok":true,"n":"2"})").undecidable);
}

TEST_CASE("when: a partly failed list is an assumed effect, and a list in doubt says neither",
          "[outbound_outcome]") {
    const auto d = mutation(
        {when_rule(
             200, 200,
             {count_cond("failed", ConditionOp::Equal, 0), cond("/done", ConditionOp::Equal, true)},
             RuleOutcome::Delivered),
         when_rule(200, 200, {cond("/done", ConditionOp::Equal, false)}, RuleOutcome::Rejected)});
    CHECK(got(d, 200, R"({"done":true,"items":[{"state":"ok"}]})").outcome == Out::Delivered);
    CHECK(got(d, 200, R"({"done":true,"items":[]})").outcome == Out::Delivered);
    check_unmatched(got(d, 200, R"({"done":true,"items":[{"state":"failed"}]})"),
                    Out::EffectAssumed);
    check_unmatched(got(d, 200, R"({"done":true})"), Out::EffectAssumed); // no list is not zero
    CHECK(got(d, 200, R"({"done":true,"items":[{}]})").undecidable);
    // A false condition beside the doubt settles that rule, and the next one is read.
    CHECK(got(d, 200, R"({"done":false,"items":[{}]})").outcome == Out::Rejected);
}

TEST_CASE("when: a reference from a first element that is not found leaves the effect assumed",
          "[outbound_outcome]") {
    ExtractionSpec ref = json_spec("ref", "/id", true);
    ref.source = ExtractionSource::FirstElement;
    ref.first = ElementMatch{ptr("/items"), ptr("/state"), "new"s};
    const auto d = mutation({status_rule(200, 200, RuleOutcome::Delivered)}, {}, {ref});
    const auto found =
        eval(d, Resp{200, R"({"items":[{"state":"old","id":1},{"state":"new","id":2}]})", {}});
    CHECK(found.evaluation.outcome == Out::Delivered);
    CHECK(found.extracted.reference == std::optional<std::string>{"2"});
    for (const char* body :
         {R"({"items":[{"state":"old","id":1}]})", R"({"items":[{"id":1}]})", "{}", "not json"}) {
        INFO(body);
        const auto v = eval(d, Resp{200, body, {}});
        CHECK(v.evaluation.outcome == Out::EffectAssumed);
        CHECK_FALSE(v.extracted.reference.has_value());
        REQUIRE(v.extracted.faults.size() == 1);
        CHECK(v.extracted.faults[0].second == ExtractFault::Absent);
    }
}

TEST_CASE("when: a check request reads its rules' conditions, and doubt is no finding",
          "[outbound_outcome]") {
    const auto d = probe_read(
        {when_rule(200, 200, {cond("/partial", ConditionOp::Equal, true)}, RuleOutcome::Rejected)});
    const auto one = probe(d, 200, R"({"result":[{"ref":"abc123","id":"r1"}]})");
    CHECK(one.finding == std::optional{ProbeFinding::One});
    check_passed_through(probe(d, 200, R"({"partial":true,"result":[]})"), Out::Rejected);
    check_no_finding(probe(d, 200, R"({"partial":"yes","result":[]})"));
}

TEST_CASE("T22 pointer rule: absent pointer is no match, present needs not null",
          "[outbound_outcome]") {
    const auto d = mutation({ptr_rule(200, 299, "/id", RuleOutcome::Delivered)});
    for (const char* body : {R"({"id":"a"})", R"({"id":0})", R"({"id":""})", R"({"id":false})",
                             R"({"id":{}})", R"({"id":[]})", R"({"id":1.5})"}) {
        INFO(body);
        const auto g = got(d, 200, body);
        CHECK(g.outcome == Out::Delivered);
        CHECK(g.by_rule);
    }
    // Absent, or present as null: no match, so the 2xx table decides (a mutation: assumed).
    for (const char* body : {R"({"other":1})", R"({"id":null})", R"([])", R"(5)", R"("id")"}) {
        INFO(body);
        check_unmatched(got(d, 200, body), Out::EffectAssumed);
    }
    // The pointer is read at depth, through objects and arrays.
    const auto deep = mutation({ptr_rule(200, 299, "/a/1/b", RuleOutcome::Delivered)});
    CHECK(got(deep, 200, R"({"a":[0,{"b":1}]})").by_rule);
    check_unmatched(got(deep, 200, R"({"a":[0,{"c":1}]})"), Out::EffectAssumed);
    check_unmatched(got(deep, 200, R"({"a":[0]})"), Out::EffectAssumed);
    // A status outside the rule's range does not match, whatever the body.
    check_unmatched(got(d, 404, R"({"id":"a"})"), Out::Rejected);
}

TEST_CASE("T22b literal compare: string, int64, uint64 above INT64_MAX, float never, bool, null",
          "[outbound_outcome]") {
    const auto matches = [](RuleLiteral lit, const char* body) {
        const auto d = mutation({lit_rule(200, 299, "/v", std::move(lit), RuleOutcome::Delivered)});
        INFO(body);
        return got(d, 200, body).by_rule;
    };
    // string: exact
    CHECK(matches("ok"s, R"({"v":"ok"})"));
    CHECK_FALSE(matches("ok"s, R"({"v":"OK"})"));
    CHECK_FALSE(matches("ok"s, R"({"v":"ok "})"));
    CHECK_FALSE(matches("ok"s, R"({"v":1})"));
    CHECK_FALSE(matches("ok"s, R"({"v":null})"));
    CHECK_FALSE(matches("ok"s, R"({})"));
    CHECK_FALSE(matches(""s, R"({"v":null})"));
    CHECK(matches(""s, R"({"v":""})"));
    // int64: equal integers only
    CHECK(matches(std::int64_t{5}, R"({"v":5})"));
    CHECK(matches(std::int64_t{0}, R"({"v":0})"));
    CHECK(matches(std::int64_t{-7}, R"({"v":-7})"));
    CHECK_FALSE(matches(std::int64_t{5}, R"({"v":6})"));
    CHECK_FALSE(matches(std::int64_t{5}, R"({"v":"5"})"));
    CHECK_FALSE(matches(std::int64_t{5}, R"({"v":true})"));
    CHECK_FALSE(matches(std::int64_t{5}, R"({"v":null})"));
    // a float never matches, even one equal in value
    CHECK_FALSE(matches(std::int64_t{5}, R"({"v":5.0})"));
    CHECK_FALSE(matches(std::int64_t{0}, R"({"v":0.0})"));
    CHECK_FALSE(matches(std::int64_t{5}, R"({"v":5e0})"));
    // the int64 range limits
    CHECK(matches(std::numeric_limits<std::int64_t>::max(), R"({"v":9223372036854775807})"));
    CHECK(matches(std::numeric_limits<std::int64_t>::min(), R"({"v":-9223372036854775808})"));
    // an unsigned value above INT64_MAX never matches any int64 literal (not -1, not min, not max)
    for (const std::int64_t lit : {std::int64_t{-1}, std::numeric_limits<std::int64_t>::min(),
                                   std::numeric_limits<std::int64_t>::max(), std::int64_t{0}}) {
        CHECK_FALSE(matches(lit, R"({"v":18446744073709551615})"));
        CHECK_FALSE(matches(lit, R"({"v":9223372036854775808})"));
    }
    // bool: equal bools only
    CHECK(matches(true, R"({"v":true})"));
    CHECK(matches(false, R"({"v":false})"));
    CHECK_FALSE(matches(true, R"({"v":false})"));
    CHECK_FALSE(matches(true, R"({"v":1})"));
    CHECK_FALSE(matches(false, R"({"v":0})"));
    CHECK_FALSE(matches(true, R"({"v":"true"})"));
    // the null literal matches a PRESENT null only
    CHECK(matches(std::monostate{}, R"({"v":null})"));
    CHECK_FALSE(matches(std::monostate{}, R"({})"));
    CHECK_FALSE(matches(std::monostate{}, R"({"v":0})"));
    CHECK_FALSE(matches(std::monostate{}, R"({"v":""})"));
}

TEST_CASE("T22c pointer reads are const lookups: /-, /01, index, scalar step, document unchanged",
          "[outbound_outcome]") {
    const auto at = [](std::string_view p, const char* body) {
        const auto d = mutation({ptr_rule(200, 299, p, RuleOutcome::Delivered)});
        INFO(p << " in " << body);
        return got(d, 200, body).by_rule;
    };
    const char* body = R"({"a":[10,20],"s":"text","n":null})";
    CHECK(at("/a/0", body));
    CHECK(at("/a/1", body));
    CHECK_FALSE(at("/a/2", body));  // out of range
    CHECK_FALSE(at("/a/-", body));  // the "past the end" token reads nothing
    CHECK_FALSE(at("/a/00", body)); // not a canonical index
    CHECK_FALSE(at("/a/01", body));
    CHECK_FALSE(at("/a/+1", body));
    CHECK_FALSE(at("/s/0", body)); // a step into a scalar
    CHECK_FALSE(at("/s/x", body));
    CHECK_FALSE(at("/n/x", body));
    CHECK_FALSE(at("/a/x", body)); // a key on an array
    CHECK_FALSE(at("/b", body));

    // The document is not changed by a read of "/-" or "/01": checked on a const document the
    // test holds, through extract_one (the same const lookup the evaluator uses).
    const json doc = json::parse(body);
    const json before = doc;
    for (const char* p : {"/a/-", "/a/01", "/a/9", "/missing/x", "/s/0"}) {
        const auto r = extract_one(json_spec("x", p), &doc, {});
        INFO(p);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ExtractFault::Absent);
        CHECK(doc == before);
    }
}

TEST_CASE("T23 201 with a body field gives Rejected by rule", "[outbound_outcome]") {
    const auto d = mutation({lit_rule(200, 299, "/status", "failed"s, RuleOutcome::Rejected)});
    const auto g = got(d, 201, R"({"status":"failed"})");
    CHECK(g.outcome == Out::Rejected);
    CHECK(g.by_rule);
    CHECK(g.rule_index == std::optional<std::size_t>{0});
    // The same status without the field is not a rejection: the table says an assumed effect.
    check_unmatched(got(d, 201, R"({"status":"created"})"), Out::EffectAssumed);
    check_unmatched(got(d, 201, R"({})"), Out::EffectAssumed);
}

TEST_CASE("T24 unmatched mutation: every status class", "[outbound_outcome]") {
    const auto d = mutation({});
    const std::vector<std::pair<int, Out>> table = {
        {99, Out::Ambiguous},      {100, Out::Ambiguous},     {199, Out::Ambiguous},
        {200, Out::EffectAssumed}, {204, Out::EffectAssumed}, {299, Out::EffectAssumed},
        {300, Out::EffectAssumed}, {302, Out::EffectAssumed}, {399, Out::EffectAssumed},
        {400, Out::Rejected},      {401, Out::AuthFailed},    {404, Out::Rejected},
        {407, Out::Ambiguous},     {408, Out::Ambiguous},     {409, Out::Ambiguous},
        {429, Out::Throttled},     {499, Out::Ambiguous},     {500, Out::Ambiguous},
        {501, Out::Ambiguous},     {502, Out::Ambiguous},     {503, Out::Ambiguous},
        {504, Out::Ambiguous},     {505, Out::Ambiguous},     {599, Out::Ambiguous},
        {600, Out::Ambiguous},
    };
    for (const auto& [status, want] : table) {
        INFO("status " << status);
        check_unmatched(got(d, status), want);
    }
    // Every status from 0 to 700 against a hand-written oracle: the allow-listed 4xx are Rejected,
    // 401 and 429 have their own rows, 2xx and 3xx are an assumed effect, and every other status
    // (every 1xx, every other 4xx, every 5xx, and a status outside 100-599) is Ambiguous. The exact
    // outcome is checked for each, so none is Delivered or NoEffect.
    const std::set<int> rejected = {400, 403, 404, 405, 406, 410, 411,
                                    412, 413, 414, 415, 422, 428, 431};
    for (int s = 0; s <= 700; ++s) {
        Out want = Out::Ambiguous;
        if (s >= 200 && s <= 399)
            want = Out::EffectAssumed;
        else if (rejected.contains(s))
            want = Out::Rejected;
        else if (s == 401)
            want = Out::AuthFailed;
        else if (s == 429)
            want = Out::Throttled;
        INFO("status " << s);
        check_unmatched(got(d, s), want);
    }
}

TEST_CASE("T24r unmatched read: every status class", "[outbound_outcome]") {
    const auto d = read({});
    const std::vector<std::pair<int, Out>> table = {
        {99, Out::ReadFailed},  {100, Out::ReadFailed}, {199, Out::ReadFailed},
        {200, Out::Delivered},  {204, Out::Delivered},  {299, Out::Delivered},
        {300, Out::ReadFailed}, {302, Out::ReadFailed}, {399, Out::ReadFailed},
        {400, Out::Rejected},   {401, Out::AuthFailed}, {404, Out::Rejected},
        {407, Out::Rejected},   {408, Out::ReadFailed}, {409, Out::Rejected},
        {425, Out::Rejected},   {429, Out::Throttled},  {499, Out::Rejected},
        {500, Out::ReadFailed}, {503, Out::ReadFailed}, {599, Out::ReadFailed},
        {600, Out::ReadFailed},
    };
    for (const auto& [status, want] : table) {
        INFO("status " << status);
        check_unmatched(got(d, status), want);
    }
    for (int s = 0; s <= 700; ++s) {
        Out want = Out::ReadFailed;
        if (s >= 200 && s <= 299)
            want = Out::Delivered;
        else if (s == 401)
            want = Out::AuthFailed;
        else if (s == 429)
            want = Out::Throttled;
        else if (s >= 400 && s <= 499 && s != 408)
            want = Out::Rejected;
        INFO("status " << s);
        check_unmatched(got(d, s), want);
    }
}

TEST_CASE("T25 401 and 429: defaults and rule overrides", "[outbound_outcome]") {
    for (const bool is_mutation : {true, false}) {
        const auto d = is_mutation ? mutation({}) : read({});
        INFO(std::string(is_mutation ? "mutation" : "read"));
        check_unmatched(got(d, 401), Out::AuthFailed);
        check_unmatched(got(d, 429), Out::Throttled);
    }
    // A rule outranks the default, even when it says something else about 401 or 429.
    const auto d = mutation({status_rule(401, 401, RuleOutcome::Ambiguous),
                             status_rule(429, 429, RuleOutcome::Rejected)});
    const auto a = got(d, 401);
    CHECK(a.outcome == Out::Ambiguous);
    CHECK(a.by_rule);
    CHECK(a.rule_index == std::optional<std::size_t>{0});
    const auto b = got(d, 429);
    CHECK(b.outcome == Out::Rejected);
    CHECK(b.by_rule);
    CHECK(b.rule_index == std::optional<std::size_t>{1});
    // A rule that says Throttled or AuthFailed is by rule, with the same outcome as the default.
    const auto d2 = mutation({status_rule(429, 429, RuleOutcome::Throttled),
                              status_rule(401, 401, RuleOutcome::AuthFailed)});
    CHECK(got(d2, 429).by_rule);
    CHECK(got(d2, 401).by_rule);
}

TEST_CASE("T26 not_processed: NoEffect; a rule outranks it; none on a read", "[outbound_outcome]") {
    const auto d = mutation({}, {404, 422});
    check_unmatched(got(d, 404), Out::NoEffect);
    check_unmatched(got(d, 422), Out::NoEffect);
    // A status not on the list follows the table.
    check_unmatched(got(d, 400), Out::Rejected);
    check_unmatched(got(d, 409), Out::Ambiguous);

    // A rule outranks the list, whatever it says (UP10-10): 404 is in not_processed AND a rule
    // reads 404 as Ambiguous; the rule wins.
    const auto both = mutation({status_rule(404, 404, RuleOutcome::Ambiguous)}, {404});
    const auto g = got(both, 404);
    CHECK(g.outcome == Out::Ambiguous);
    CHECK(g.by_rule);
    CHECK(g.rule_index == std::optional<std::size_t>{0});
    // A pointer rule that does not match leaves the list to decide.
    const auto ptr_then_list =
        mutation({lit_rule(404, 404, "/e", "x"s, RuleOutcome::Ambiguous)}, {404});
    check_unmatched(got(ptr_then_list, 404, R"({"e":"y"})"), Out::NoEffect);
    CHECK(got(ptr_then_list, 404, R"({"e":"x"})").by_rule);
    // A pointer rule that cannot be decided stops before the list is read.
    const auto stop = got(ptr_then_list, 404, "");
    CHECK(stop.outcome == Out::Ambiguous);
    CHECK(stop.undecidable);

    // A read has no not-processed list: the validator refuses one, so a hand-built one makes the
    // evaluator read the whole definition as undecidable (ReadFailed), never as NoEffect.
    auto r = read({});
    r.not_processed = {404};
    const auto rg = got(r, 404);
    CHECK(rg.outcome == Out::ReadFailed);
    CHECK(rg.undecidable);
    CHECK_FALSE(rg.by_rule);
}

TEST_CASE("T-3XX redirects: unmatched, Ambiguous rule, EffectAssumed rule, empty body with a "
          "pointer rule",
          "[outbound_outcome]") {
    check_unmatched(got(mutation({}), 302), Out::EffectAssumed);
    check_unmatched(got(read({}), 302), Out::ReadFailed);
    const auto amb = mutation({status_rule(300, 399, RuleOutcome::Ambiguous)});
    const auto a = got(amb, 301);
    CHECK(a.outcome == Out::Ambiguous);
    CHECK(a.by_rule);
    const auto assumed = mutation({status_rule(300, 399, RuleOutcome::EffectAssumed)});
    const auto b = got(assumed, 307);
    CHECK(b.outcome == Out::EffectAssumed);
    CHECK(b.by_rule);
    // A pointer rule on a redirect with an empty body: the body is unusable, a mutation that is not
    // 2xx is Ambiguous.
    const auto with_ptr = mutation({ptr_rule(300, 399, "/location", RuleOutcome::EffectAssumed)});
    const auto c = got(with_ptr, 302, "");
    CHECK(c.outcome == Out::Ambiguous);
    CHECK(c.undecidable);
    CHECK_FALSE(c.by_rule);
    // With a usable body it matches.
    CHECK(got(with_ptr, 302, R"({"location":"/x"})").outcome == Out::EffectAssumed);
}

TEST_CASE("T-408 408 on a mutation is Ambiguous, by rule too", "[outbound_outcome]") {
    check_unmatched(got(mutation({}), 408), Out::Ambiguous);
    const auto d = mutation({status_rule(408, 408, RuleOutcome::Ambiguous)});
    const auto g = got(d, 408);
    CHECK(g.outcome == Out::Ambiguous);
    CHECK(g.by_rule);
    // On a read, 408 is a failed read.
    check_unmatched(got(read({}), 408), Out::ReadFailed);
}

namespace {
/// A mutation with a pointer rule on 2xx, one on 409 and one on 400, and a read with two.
RequestDefinition body_rule_mutation() {
    return mutation({lit_rule(200, 299, "/ok", true, RuleOutcome::Delivered),
                     lit_rule(400, 400, "/e", "bad"s, RuleOutcome::Rejected),
                     lit_rule(409, 409, "/error/code", "dup"s, RuleOutcome::Ambiguous)});
}
RequestDefinition body_rule_read() {
    return read({lit_rule(200, 299, "/ok", true, RuleOutcome::Delivered),
                 lit_rule(404, 404, "/e", "gone"s, RuleOutcome::Rejected)});
}
std::string nested(int depth) {
    return std::string(static_cast<std::size_t>(depth), '[') +
           std::string(static_cast<std::size_t>(depth), ']');
}
} // namespace

TEST_CASE("T-B2 unusable body: duplicate key, non-identity, empty, too deep: mutation 2xx "
          "EffectAssumed, mutation non-2xx Ambiguous, read ReadFailed, all undecidable",
          "[outbound_outcome]") {
    struct Body {
        const char* what;
        std::string text;
        bool not_identity;
    };
    const std::vector<Body> bodies = {
        {"duplicate key", R"({"ok":true,"ok":false})", false},
        {"not identity", R"({"ok":true})", true},
        {"empty", "", false},
        {"too deep", nested(33), false},
        {"malformed", R"({"ok":)", false},
        {"over the cap",
         R"({"ok":true,"pad":")" + std::string(kMaxResponseBodyBytes, 'a') + R"("})", false},
    };
    const auto m = body_rule_mutation();
    const auto r = body_rule_read();
    for (const auto& b : bodies) {
        INFO(b.what);
        const auto resp = [&](int status) {
            return Resp{status, b.text, {}, b.not_identity};
        };
        for (const int status : {200, 201, 299}) {
            const auto v = eval(m, resp(status)).evaluation;
            INFO("mutation " << status);
            CHECK(v.outcome == Out::EffectAssumed);
            CHECK(v.undecidable);
            CHECK_FALSE(v.by_rule);
            CHECK_FALSE(v.rule_index.has_value());
        }
        for (const int status : {400, 409}) {
            const auto v = eval(m, resp(status)).evaluation;
            INFO("mutation " << status);
            CHECK(v.outcome == Out::Ambiguous);
            CHECK(v.undecidable);
            CHECK_FALSE(v.by_rule);
        }
        for (const int status : {200, 404}) {
            const auto v = eval(r, resp(status)).evaluation;
            INFO("read " << status);
            CHECK(v.outcome == Out::ReadFailed);
            CHECK(v.undecidable);
        }
    }
    // The positive twins: exactly at the cap, one level less deep, a clean object.
    const std::string at_cap =
        R"({"ok":true,"pad":")" + std::string(kMaxResponseBodyBytes - 20, 'a') + R"("})";
    REQUIRE(at_cap.size() == kMaxResponseBodyBytes);
    CHECK(got(m, 200, at_cap).by_rule);
    CHECK(
        got(mutation({ptr_rule(200, 299, "/0", RuleOutcome::Delivered)}), 200, nested(32)).by_rule);
    CHECK(got(m, 200, R"({"ok":true})").by_rule);
}

TEST_CASE("T-B2 a status-only rule before a pointer rule still decides", "[outbound_outcome]") {
    const auto d = mutation({status_rule(200, 299, RuleOutcome::Delivered),
                             lit_rule(200, 299, "/x", "y"s, RuleOutcome::Rejected)});
    const auto g = got(d, 200, "");
    CHECK(g.outcome == Out::Delivered);
    CHECK(g.by_rule);
    CHECK(g.rule_index == std::optional<std::size_t>{0});
    CHECK_FALSE(g.undecidable);
    // Reversed, the pointer rule is reached first and the evaluation stops there.
    const auto rev = mutation({lit_rule(200, 299, "/x", "y"s, RuleOutcome::Rejected),
                               status_rule(200, 299, RuleOutcome::Delivered)});
    const auto h = got(rev, 200, "");
    CHECK(h.outcome == Out::EffectAssumed);
    CHECK(h.undecidable);
    CHECK_FALSE(h.by_rule);
}

TEST_CASE("T-B2 a pointer rule outside the status range does not stop", "[outbound_outcome]") {
    const auto d = mutation({lit_rule(409, 409, "/e", "x"s, RuleOutcome::Ambiguous),
                             status_rule(200, 299, RuleOutcome::Delivered)});
    // 200 with an unusable body: the 409 rule is skipped and the second rule decides.
    const auto g = got(d, 200, "");
    CHECK(g.outcome == Out::Delivered);
    CHECK(g.by_rule);
    CHECK(g.rule_index == std::optional<std::size_t>{1});
    CHECK_FALSE(g.undecidable);
    // No rule matches and none was needed: the table decides and nothing is undecidable.
    const auto h = got(d, 500, "");
    CHECK(h.outcome == Out::Ambiguous);
    CHECK_FALSE(h.undecidable);
    CHECK_FALSE(h.by_rule);
}

TEST_CASE("T-B2 retry_after is still filled on an undecidable 429", "[outbound_outcome]") {
    const auto d = mutation({lit_rule(429, 429, "/e", "slow"s, RuleOutcome::Throttled)});
    const auto v = eval(d, Resp{429, "", {{"Retry-After", "30"}}, false});
    CHECK(v.evaluation.outcome == Out::Ambiguous); // R8: no status default is substituted
    CHECK(v.evaluation.undecidable);
    REQUIRE(v.evaluation.retry_after.has_value());
    CHECK(v.evaluation.retry_after->delay == std::chrono::seconds{30});
    CHECK(v.evaluation.retry_after->horizon == std::chrono::seconds{3600});
    CHECK_FALSE(v.evaluation.retry_after->beyond_horizon);
}

TEST_CASE("T30b Retry-After fact on 200, 429, 503 and a 4xx", "[outbound_outcome]") {
    const auto m = mutation({});
    for (const int status : {200, 429, 503, 404, 302}) {
        const auto v = eval(m, Resp{status, "", {{"retry-after", " 120 "}}, false});
        INFO("status " << status);
        REQUIRE(v.evaluation.retry_after.has_value());
        CHECK(v.evaluation.retry_after->delay == std::chrono::seconds{120});
        CHECK_FALSE(v.evaluation.retry_after->beyond_horizon);
    }
    // It never changes the outcome: 429 stays Throttled, 200 stays EffectAssumed.
    CHECK(eval(m, Resp{429, "", {{"Retry-After", "5"}}, false}).evaluation.outcome ==
          Out::Throttled);
    CHECK(eval(m, Resp{200, "", {{"Retry-After", "5"}}, false}).evaluation.outcome ==
          Out::EffectAssumed);
    // A read carries it too.
    const auto r = read({});
    CHECK(eval(r, Resp{503, "", {{"Retry-After", "7200"}}, false})
              .evaluation.retry_after->beyond_horizon);
    // The largest of several, an unreadable one ignored, none readable or absent: no fact.
    const auto several = eval(
        m, Resp{429,
                "",
                {{"Retry-After", "10"}, {"X", "1"}, {"RETRY-AFTER", "90"}, {"Retry-After", "soon"}},
                false});
    REQUIRE(several.evaluation.retry_after.has_value());
    CHECK(several.evaluation.retry_after->delay == std::chrono::seconds{90});
    CHECK_FALSE(eval(m, Resp{429, "", {{"Retry-After", "soon"}}, false})
                    .evaluation.retry_after.has_value());
    CHECK_FALSE(eval(m, Resp{429, "", {}, false}).evaluation.retry_after.has_value());
    // A delay longer than the request's life is a fact, not an action: the outcome is unchanged.
    const auto beyond = eval(m, Resp{429, "", {{"Retry-After", "7200"}}, false});
    CHECK(beyond.evaluation.outcome == Out::Throttled);
    REQUIRE(beyond.evaluation.retry_after.has_value());
    CHECK(beyond.evaluation.retry_after->beyond_horizon);
}

TEST_CASE("T27 reference extraction failure gives EffectAssumed", "[outbound_outcome]") {
    const auto d = mutation({status_rule(200, 299, RuleOutcome::Delivered)}, {},
                            {json_spec("ref", "/id", true), json_spec("count", "/n")});
    // Both read: Delivered, the reference and the value kept apart.
    const auto ok = eval(d, Resp{200, R"({"id":"abc","n":7})", {}, false});
    CHECK(ok.evaluation.outcome == Out::Delivered);
    CHECK(ok.extracted.reference == std::optional<std::string>{"abc"});
    REQUIRE(ok.extracted.values.size() == 1);
    CHECK(ok.extracted.values[0] == std::pair<std::string, std::string>{"count", "7"});
    CHECK(ok.extracted.faults.empty());
    // The reference is not a scalar: success status, unusable reference, so an assumed effect; the
    // rule still decided (by_rule and rule_index are unchanged).
    const auto bad = eval(d, Resp{200, R"({"id":{"x":1},"n":7})", {}, false});
    CHECK(bad.evaluation.outcome == Out::EffectAssumed);
    CHECK(bad.evaluation.by_rule);
    CHECK(bad.evaluation.rule_index == std::optional<std::size_t>{0});
    CHECK_FALSE(bad.evaluation.undecidable);
    CHECK_FALSE(bad.extracted.reference.has_value());
    REQUIRE(bad.extracted.faults.size() == 1);
    CHECK(bad.extracted.faults[0] ==
          std::pair<std::string, ExtractFault>{"ref", ExtractFault::NotScalar});
    CHECK(bad.extracted.values.size() == 1); // the other value is still kept
    // Absent, null, too long: each fails the reference.
    CHECK(eval(d, Resp{200, R"({"n":7})", {}, false}).evaluation.outcome == Out::EffectAssumed);
    CHECK(eval(d, Resp{200, R"({"id":null})", {}, false}).evaluation.outcome == Out::EffectAssumed);
    CHECK(
        eval(
            d,
            Resp{200, R"({"id":")" + std::string(kMaxExtractedBytes + 1, 'a') + R"("})", {}, false})
            .evaluation.outcome == Out::EffectAssumed);
    CHECK(
        eval(d, Resp{200, R"({"id":")" + std::string(kMaxExtractedBytes, 'a') + R"("})", {}, false})
            .evaluation.outcome == Out::Delivered);
    // The 2xx body is unusable: JSON pointer specs are Absent, so the reference fails.
    const auto none = eval(d, Resp{200, "", {}, false});
    CHECK(none.evaluation.outcome == Out::EffectAssumed);
    CHECK_FALSE(none.evaluation.undecidable); // the rule needed no body; only the extraction did
}

TEST_CASE("T27 a reference of empty text or a boolean gives EffectAssumed", "[outbound_outcome]") {
    const auto d = mutation({status_rule(200, 299, RuleOutcome::Delivered)}, {},
                            {json_spec("ref", "/id", true), json_spec("note", "/note")});
    // The reference names no record: an assumed effect, the rule still decided, the fault is
    // recorded as the reference's name and a code, and the other value is still kept.
    for (const auto& [body, code] : std::vector<std::pair<std::string, ExtractFault>>{
             {R"({"id":"","note":"x"})", ExtractFault::Absent},
             {R"({"id":true,"note":"x"})", ExtractFault::NotScalar},
             {R"({"id":false,"note":"x"})", ExtractFault::NotScalar}}) {
        INFO(body);
        const auto v = eval(d, Resp{200, body, {}, false});
        CHECK(v.evaluation.outcome == Out::EffectAssumed);
        CHECK(v.evaluation.by_rule);
        CHECK(v.evaluation.rule_index == std::optional<std::size_t>{0});
        CHECK_FALSE(v.evaluation.undecidable);
        CHECK_FALSE(v.extracted.reference.has_value());
        REQUIRE(v.extracted.faults.size() == 1);
        CHECK(v.extracted.faults[0] == std::pair<std::string, ExtractFault>{"ref", code});
        CHECK(v.extracted.values.size() == 1);
    }
    // Positive twins: a reference of "0" or the integer 0 is read.
    for (const char* body : {R"({"id":"0"})", R"({"id":0})"}) {
        INFO(body);
        const auto v = eval(d, Resp{200, body, {}, false});
        CHECK(v.evaluation.outcome == Out::Delivered);
        CHECK(v.extracted.reference == std::optional<std::string>{"0"});
    }
    // Any other spec keeps its current handling: an empty or boolean value is a value.
    const auto note = eval(d, Resp{200, R"({"id":"a","note":""})", {}, false});
    CHECK(note.evaluation.outcome == Out::Delivered);
    REQUIRE(note.extracted.values.size() == 1);
    CHECK(note.extracted.values[0] == std::pair<std::string, std::string>{"note", ""});
    const auto flag = eval(d, Resp{200, R"({"id":"a","note":true})", {}, false});
    CHECK(flag.extracted.values[0] == std::pair<std::string, std::string>{"note", "true"});
    // A header reference with an empty value names nothing.
    const auto hdr = mutation({status_rule(201, 201, RuleOutcome::Delivered)}, {},
                              {header_spec("where", "Location", true)});
    const auto h = eval(hdr, Resp{201, "", {{"Location", ""}}, false});
    CHECK(h.evaluation.outcome == Out::EffectAssumed);
    REQUIRE(h.extracted.faults.size() == 1);
    CHECK(h.extracted.faults[0] ==
          std::pair<std::string, ExtractFault>{"where", ExtractFault::Absent});
}

TEST_CASE("T27 header reference with an unusable body (B3): status-only rule 201 to delivered, "
          "empty body, header reference present gives Delivered with reference set; the same "
          "response without the header gives EffectAssumed; a JSON pointer reference on the same "
          "empty body gives EffectAssumed",
          "[outbound_outcome]") {
    const auto hdr = mutation({status_rule(201, 201, RuleOutcome::Delivered)}, {},
                              {header_spec("where", "Location", true)});
    const auto with = eval(hdr, Resp{201, "", {{"location", "/items/9"}}, false});
    CHECK(with.evaluation.outcome == Out::Delivered);
    CHECK(with.evaluation.by_rule);
    CHECK(with.extracted.reference == std::optional<std::string>{"/items/9"});
    CHECK(with.extracted.faults.empty());
    // The same, with a body the parser refuses: the header reference survives it.
    const auto dup = eval(hdr, Resp{201, R"({"a":1,"a":2})", {{"Location", "/items/9"}}, false});
    CHECK(dup.evaluation.outcome == Out::Delivered);
    CHECK(dup.extracted.reference == std::optional<std::string>{"/items/9"});
    const auto enc = eval(hdr, Resp{201, "{}", {{"Location", "/items/9"}}, true});
    CHECK(enc.evaluation.outcome == Out::Delivered);

    const auto without = eval(hdr, Resp{201, "", {}, false});
    CHECK(without.evaluation.outcome == Out::EffectAssumed);
    CHECK(without.evaluation.by_rule);
    REQUIRE(without.extracted.faults.size() == 1);
    CHECK(without.extracted.faults[0] ==
          std::pair<std::string, ExtractFault>{"where", ExtractFault::Absent});

    const auto json_ref = mutation({status_rule(201, 201, RuleOutcome::Delivered)}, {},
                                   {json_spec("ref", "/id", true)});
    const auto jr = eval(json_ref, Resp{201, "", {{"Location", "/items/9"}}, false});
    CHECK(jr.evaluation.outcome == Out::EffectAssumed);
    REQUIRE(jr.extracted.faults.size() == 1);
    CHECK(jr.extracted.faults[0].second == ExtractFault::Absent);
}

TEST_CASE("T27 other extraction failures are faults, outcome unchanged", "[outbound_outcome]") {
    const auto d = mutation({status_rule(200, 299, RuleOutcome::Delivered)}, {},
                            {json_spec("a", "/a"), json_spec("b", "/b"), json_spec("c", "/c"),
                             json_spec("d", "/d"), header_spec("h", "X-Trace")});
    const auto v = eval(d, Resp{200,
                                R"({"a":{},"b":"x\ny","c":")" +
                                    std::string(kMaxExtractedBytes + 1, 'z') + R"(","d":true})",
                                {{"X-Trace", "\xC3\x28"}},
                                false});
    CHECK(v.evaluation.outcome == Out::Delivered);
    CHECK(v.evaluation.by_rule);
    CHECK_FALSE(v.extracted.reference.has_value());
    REQUIRE(v.extracted.values.size() == 1);
    CHECK(v.extracted.values[0] == std::pair<std::string, std::string>{"d", "true"});
    const std::vector<std::pair<std::string, ExtractFault>> faults = {
        {"a", ExtractFault::NotScalar},
        {"b", ExtractFault::ControlByte},
        {"c", ExtractFault::TooLong},
        {"h", ExtractFault::NotUtf8},
    };
    CHECK(v.extracted.faults == faults);
    // No body at all: every JSON pointer spec is Absent, a header spec still reads its header.
    const auto empty = eval(d, Resp{200, "", {{"X-Trace", "abc"}}, false});
    CHECK(empty.evaluation.outcome == Out::Delivered);
    REQUIRE(empty.extracted.values.size() == 1);
    CHECK(empty.extracted.values[0] == std::pair<std::string, std::string>{"h", "abc"});
    CHECK(empty.extracted.faults.size() == 4);
    for (const auto& f : empty.extracted.faults)
        CHECK(f.second == ExtractFault::Absent);
}

TEST_CASE("T28 extraction runs only on a Delivered mutation", "[outbound_outcome]") {
    const std::vector<ExtractionSpec> spec = {json_spec("id", "/id", true), json_spec("n", "/n")};
    const std::string body = R"({"id":"abc","n":7})";
    const auto m = mutation({status_rule(200, 299, RuleOutcome::Delivered),
                             status_rule(400, 400, RuleOutcome::Rejected)},
                            {404}, spec);
    const auto extracted = [&](const RequestDefinition& d, int status) {
        const auto v = eval(d, Resp{status, body, {}, false});
        return std::pair{v.evaluation.outcome, v.extracted.reference.has_value() ||
                                                   !v.extracted.values.empty() ||
                                                   !v.extracted.faults.empty()};
    };
    CHECK(extracted(m, 200) == std::pair{Out::Delivered, true});
    // Rejected by rule, NoEffect by list, the table's Rejected and Ambiguous and Throttled,
    // AuthFailed, a redirect's assumed effect: none extracts.
    CHECK(extracted(m, 400) == std::pair{Out::Rejected, false});
    CHECK(extracted(m, 404) == std::pair{Out::NoEffect, false});
    CHECK(extracted(m, 403) == std::pair{Out::Rejected, false});
    CHECK(extracted(m, 409) == std::pair{Out::Ambiguous, false});
    CHECK(extracted(m, 429) == std::pair{Out::Throttled, false});
    CHECK(extracted(m, 401) == std::pair{Out::AuthFailed, false});
    CHECK(extracted(m, 302) == std::pair{Out::EffectAssumed, false});
    CHECK(extracted(m, 500) == std::pair{Out::Ambiguous, false});
    // An unmatched 2xx is an assumed effect and is not Delivered, so it does not extract either.
    const auto unmatched = mutation({}, {}, spec);
    CHECK(extracted(unmatched, 200) == std::pair{Out::EffectAssumed, false});
    // A read never extracts: not on its Delivered, and a hand-built extraction on a read (the
    // validator refuses one) makes the definition undecidable: ReadFailed, nothing extracted.
    const auto rd = read({status_rule(200, 299, RuleOutcome::Delivered)});
    CHECK(extracted(rd, 200) == std::pair{Out::Delivered, false});
    auto r = rd;
    r.extraction = spec;
    CHECK(extracted(r, 200) == std::pair{Out::ReadFailed, false});
    // An undecidable evaluation does not extract.
    const auto stop = mutation({lit_rule(200, 299, "/ok", true, RuleOutcome::Delivered)}, {}, spec);
    CHECK(eval(stop, Resp{200, "", {}, false}).extracted.faults.empty());
}

TEST_CASE("T-A3 409 + /error/code gives Ambiguous by rule; 400 + /0/errorCode too; a class D "
          "definition never gives NoEffect",
          "[outbound_outcome]") {
    const auto d = mutation({lit_rule(409, 409, "/error/code", "dup"s, RuleOutcome::Ambiguous),
                             ptr_rule(400, 400, "/0/errorCode", RuleOutcome::Ambiguous)},
                            {404});
    const auto a = got(d, 409, R"({"error":{"code":"dup"}})");
    CHECK(a.outcome == Out::Ambiguous);
    CHECK(a.by_rule);
    CHECK(a.rule_index == std::optional<std::size_t>{0});
    const auto b = got(d, 400, R"([{"errorCode":"E1"}])");
    CHECK(b.outcome == Out::Ambiguous);
    CHECK(b.by_rule);
    CHECK(b.rule_index == std::optional<std::size_t>{1});
    // Without the vendor's code the table decides: 409 is Ambiguous anyway (not by rule), 400 is
    // Rejected.
    check_unmatched(got(d, 409, R"({"error":{"code":"other"}})"), Out::Ambiguous);
    check_unmatched(got(d, 400, R"([{"other":1}])"), Out::Rejected);
    // Class D with a not-processed list, and a rule that says Ambiguous for the same status: the
    // rule outranks the list, so never NoEffect.
    const auto c = mutation({status_rule(404, 404, RuleOutcome::Ambiguous)}, {404, 422});
    CHECK(guarantee_class(*c.guarantee) == GuaranteeClass::None);
    CHECK(got(c, 404).outcome == Out::Ambiguous);
    CHECK(got(c, 404).by_rule);
    CHECK(got(c, 422).outcome == Out::NoEffect); // the list, where no rule says otherwise
}

TEST_CASE("T-OUT to_contract: every rule outcome maps; no Conflict", "[outbound_outcome]") {
    STATIC_REQUIRE(to_contract(RuleOutcome::Delivered) == Out::Delivered);
    STATIC_REQUIRE(to_contract(RuleOutcome::Rejected) == Out::Rejected);
    STATIC_REQUIRE(to_contract(RuleOutcome::AuthFailed) == Out::AuthFailed);
    STATIC_REQUIRE(to_contract(RuleOutcome::Throttled) == Out::Throttled);
    STATIC_REQUIRE(to_contract(RuleOutcome::Ambiguous) == Out::Ambiguous);
    STATIC_REQUIRE(to_contract(RuleOutcome::EffectAssumed) == Out::EffectAssumed);
    STATIC_REQUIRE(to_contract(RuleOutcome::JobStarted) == Out::JobStarted);
    STATIC_REQUIRE_FALSE(to_contract(RuleOutcome::kCount).has_value());
    STATIC_REQUIRE_FALSE(to_contract(static_cast<RuleOutcome>(200)).has_value());
    // The contract outcomes: nine, and the two a rule cannot name are NoEffect and ReadFailed.
    // There is no conflict outcome (1.1b has no conflict rule). JobStarted comes last.
    STATIC_REQUIRE(static_cast<std::size_t>(Out::kCount) == 9);
    STATIC_REQUIRE(static_cast<std::size_t>(Out::NoEffect) == 6);
    STATIC_REQUIRE(static_cast<std::size_t>(Out::ReadFailed) == 7);
    STATIC_REQUIRE(static_cast<std::size_t>(Out::JobStarted) == 8);
    for (std::size_t i = 0; i < static_cast<std::size_t>(RuleOutcome::JobStarted); ++i) {
        const auto c = to_contract(static_cast<RuleOutcome>(i));
        REQUIRE(c.has_value());
        CHECK(static_cast<std::size_t>(*c) == i); // the first six enumerators line up by position
    }
}

TEST_CASE("T-SWEEP rule outcome: every outcome maps and evaluates", "[outbound_outcome]") {
    struct Case {
        RuleOutcome rule;
        std::uint16_t status;
        Out want;
    };
    const Case cases[] = {
        {RuleOutcome::Delivered, 200, Out::Delivered},
        {RuleOutcome::Rejected, 400, Out::Rejected},
        {RuleOutcome::AuthFailed, 401, Out::AuthFailed},
        {RuleOutcome::Throttled, 429, Out::Throttled},
        {RuleOutcome::Ambiguous, 409, Out::Ambiguous},
        {RuleOutcome::EffectAssumed, 302, Out::EffectAssumed},
        {RuleOutcome::JobStarted, 202, Out::JobStarted},
    };
    static_assert(std::size(cases) == static_cast<std::size_t>(RuleOutcome::kCount));
    // The sweep runs every enumerator through the real dispatch: evaluate_response with a rule that
    // names it. by_rule and rule_index are required, so the table's answer cannot stand in for the
    // rule's.
    const auto failed =
        yuzu::server::outbound::test::sweep_failures<RuleOutcome>([&](RuleOutcome e) {
            const auto& c = cases[static_cast<std::size_t>(e)];
            if (c.rule != e)
                return false;
            RequestDefinition d;
            d.id = "sweep";
            d.effect = Effect::Mutation;
            d.method = HttpMethod::Post;
            d.guarantee = NoGuaranteeDecl{};
            d.rules = {status_rule(c.status, c.status, e)};
            std::string body;
            if (e == RuleOutcome::JobStarted) {
                // Only a job may say it: the reference is read from the answer.
                d = job_start(job_decl(), d.rules);
                body = std::string{kStarted};
            }
            const auto v = eval(d, Resp{c.status, body, {}, false}).evaluation;
            return v.by_rule && v.outcome == c.want &&
                   v.rule_index == std::optional<std::size_t>{0} && !v.undecidable;
        });
    CHECK(failed.empty());
}

TEST_CASE("T-OUT rule outcome: refusals and fail closed", "[outbound_outcome]") {
    // A rule outcome outside the enum (a definition that was never validated): the validator
    // refuses it, so a mutation is Ambiguous and a read is ReadFailed, both undecidable, no rule
    // named, and neither Delivered nor NoEffect.
    for (const auto bad : {RuleOutcome::kCount, static_cast<RuleOutcome>(99)}) {
        RequestDefinition m;
        m.id = "bad_outcome";
        m.effect = Effect::Mutation;
        m.method = HttpMethod::Post;
        m.guarantee = NoGuaranteeDecl{};
        m.rules = {status_rule(200, 299, bad)};
        const auto a = eval(m, Resp{200, "", {}, false}).evaluation;
        CHECK(a.outcome == Out::Ambiguous);
        CHECK(a.undecidable);
        CHECK_FALSE(a.by_rule);
        CHECK_FALSE(a.rule_index.has_value());

        RequestDefinition r;
        r.id = "bad_outcome_read";
        r.effect = Effect::Read;
        r.method = HttpMethod::Get;
        r.rules = {status_rule(200, 299, bad)};
        const auto b = eval(r, Resp{200, "", {}, false}).evaluation;
        CHECK(b.outcome == Out::ReadFailed);
        CHECK(b.undecidable);
    }
    // job_started where no job stands: on a mutation with no `job` block, and on a read. The
    // validator refuses both, so the answer is not a started job.
    {
        RequestDefinition m;
        m.id = "no_job";
        m.effect = Effect::Mutation;
        m.method = HttpMethod::Post;
        m.guarantee = NoGuaranteeDecl{};
        m.rules = {status_rule(202, 202, RuleOutcome::JobStarted)};
        const auto a = eval(m, Resp{202, std::string{kStarted}, {}, false});
        CHECK(a.evaluation.outcome == Out::Ambiguous);
        CHECK(a.evaluation.undecidable);
        CHECK_FALSE(a.evaluation.by_rule);
        CHECK_FALSE(a.job.has_value());

        RequestDefinition r;
        r.id = "read_job_started";
        r.effect = Effect::Read;
        r.method = HttpMethod::Get;
        r.rules = {status_rule(202, 202, RuleOutcome::JobStarted)};
        const auto b = eval(r, Resp{202, std::string{kStarted}, {}, false});
        CHECK(b.evaluation.outcome == Out::ReadFailed);
        CHECK(b.evaluation.undecidable);
        CHECK_FALSE(b.job.has_value());
    }
    // A read whose rule says Ambiguous or EffectAssumed (a mutation-only word): the validator
    // refuses it, so ReadFailed and undecidable.
    for (const auto word : {RuleOutcome::Ambiguous, RuleOutcome::EffectAssumed}) {
        RequestDefinition r;
        r.id = "read_mutation_word";
        r.effect = Effect::Read;
        r.method = HttpMethod::Get;
        r.rules = {status_rule(404, 404, word)};
        const auto v = eval(r, Resp{404, "", {}, false}).evaluation;
        CHECK(v.outcome == Out::ReadFailed);
        CHECK(v.undecidable);
        CHECK_FALSE(v.by_rule);
    }
    // A read with an extraction (refused by the validator) is undecidable and extracts nothing.
    auto read_ext = read({status_rule(200, 299, RuleOutcome::Delivered)});
    read_ext.extraction = {json_spec("id", "/id", true)};
    const auto v = eval(read_ext, Resp{200, R"({"id":"abc"})", {}, false});
    CHECK(v.evaluation.outcome == Out::ReadFailed);
    CHECK(v.evaluation.undecidable);
    CHECK_FALSE(v.extracted.reference.has_value());
    CHECK(v.extracted.values.empty());
    CHECK(v.extracted.faults.empty());
    // An effect outside the enum is neither read nor mutation: Ambiguous, undecidable.
    RequestDefinition odd;
    odd.id = "odd_effect";
    odd.effect = Effect::kCount;
    odd.rules = {status_rule(200, 299, RuleOutcome::Delivered)};
    const auto o = eval(odd, Resp{200, "", {{"Retry-After", "3"}}, false}).evaluation;
    CHECK(o.outcome == Out::Ambiguous);
    CHECK(o.undecidable);
    CHECK_FALSE(o.by_rule);
    CHECK(o.retry_after.has_value());
}

TEST_CASE("T-OUT unvalidated mutation rule on a maybe-effect status fails closed",
          "[outbound_outcome]") {
    // A definition that skipped validate_definition (or was validated under older rules) holds a
    // rule the validator refuses: a no-effect outcome on a status that can only be read as
    // ambiguous, or on a redirect. The evaluator validates the definition itself, so it does not
    // report "it did not happen" for it: Ambiguous, undecidable, no rule named.
    const auto unvalidated = [](std::uint16_t lo, std::uint16_t hi, RuleOutcome o) {
        // A valid definition (so that only the rule can be at fault), then the rule swapped in.
        auto m = mutation({status_rule(204, 204, RuleOutcome::Delivered)});
        m.rules = {status_rule(lo, hi, o)};
        return m;
    };
    struct Case {
        std::uint16_t lo, hi;
        int status;
        RuleOutcome outcome;
    };
    const Case closed[] = {
        {500, 599, 500, RuleOutcome::Rejected},   {500, 599, 503, RuleOutcome::Delivered},
        {500, 599, 599, RuleOutcome::AuthFailed}, {408, 408, 408, RuleOutcome::Rejected},
        {409, 409, 409, RuleOutcome::Rejected},   {409, 409, 409, RuleOutcome::Delivered},
        {407, 407, 407, RuleOutcome::Throttled},  {499, 499, 499, RuleOutcome::Rejected},
        {100, 199, 100, RuleOutcome::Rejected},   {100, 199, 199, RuleOutcome::Delivered},
        {400, 499, 409, RuleOutcome::Rejected},   {200, 599, 500, RuleOutcome::Rejected},
        {500, 599, 404, RuleOutcome::Rejected},   {300, 399, 302, RuleOutcome::Rejected},
        {300, 399, 300, RuleOutcome::Delivered},  {300, 399, 399, RuleOutcome::Throttled},
        {302, 302, 302, RuleOutcome::AuthFailed},
    };
    for (const auto& c : closed) {
        INFO("rule " << c.lo << "-" << c.hi << " outcome " << static_cast<int>(c.outcome)
                     << " at status " << c.status);
        const auto g = got(unvalidated(c.lo, c.hi, c.outcome), c.status);
        CHECK(g.outcome == Out::Ambiguous);
        CHECK(g.undecidable);
        CHECK_FALSE(g.by_rule);
        CHECK_FALSE(g.rule_index.has_value());
    }
    // The outcomes the validator allows there are untouched: Ambiguous on a maybe-effect status,
    // Ambiguous or EffectAssumed on a redirect, and a no-effect outcome on the allow-listed 4xx.
    // None of these is undecidable.
    const Case open[] = {
        {500, 599, 500, RuleOutcome::Ambiguous},     {408, 408, 408, RuleOutcome::Ambiguous},
        {100, 199, 100, RuleOutcome::Ambiguous},     {300, 399, 302, RuleOutcome::Ambiguous},
        {300, 399, 302, RuleOutcome::EffectAssumed}, {404, 404, 404, RuleOutcome::Rejected},
        {401, 401, 401, RuleOutcome::AuthFailed},    {429, 429, 429, RuleOutcome::Throttled},
        {200, 299, 200, RuleOutcome::Delivered},
    };
    for (const auto& c : open) {
        INFO("rule " << c.lo << "-" << c.hi << " outcome " << static_cast<int>(c.outcome)
                     << " at status " << c.status);
        const auto g = got(unvalidated(c.lo, c.hi, c.outcome), c.status);
        const Out want = [&] {
            switch (c.outcome) {
            case RuleOutcome::Delivered:
                return Out::Delivered;
            case RuleOutcome::Rejected:
                return Out::Rejected;
            case RuleOutcome::AuthFailed:
                return Out::AuthFailed;
            case RuleOutcome::Throttled:
                return Out::Throttled;
            case RuleOutcome::Ambiguous:
                return Out::Ambiguous;
            case RuleOutcome::EffectAssumed:
                return Out::EffectAssumed;
            case RuleOutcome::JobStarted:
                return Out::JobStarted;
            case RuleOutcome::kCount:
                break;
            }
            return Out::Ambiguous;
        }();
        CHECK(g.outcome == want);
        CHECK_FALSE(g.undecidable);
        CHECK(g.by_rule);
    }
    // A read is not held to the mutation rule: a 5xx rule that says Rejected is accepted.
    RequestDefinition r;
    r.id = "unvalidated_read";
    r.effect = Effect::Read;
    r.method = HttpMethod::Get;
    r.rules = {status_rule(500, 599, RuleOutcome::Rejected)};
    const auto rv = eval(r, Resp{500, "", {}, false}).evaluation;
    CHECK(rv.outcome == Out::Rejected);
    CHECK_FALSE(rv.undecidable);
}

TEST_CASE("T-OUT evaluator validates the definition on entry (G8-B1..B3)", "[outbound_outcome]") {
    // A definition that skipped validate_definition may hold something the validator refuses, and
    // some of those would be read as "it did not happen" or as "it happened" when the response
    // does not say so. Each case below starts from a valid definition, then breaks one thing the
    // validator refuses. The verdict must be Ambiguous (a mutation) or ReadFailed (a read), with
    // undecidable set, no rule named, and nothing extracted.
    const auto broken_mutation = [](std::vector<OutcomeRule> rules,
                                    std::vector<std::uint16_t> not_processed = {},
                                    std::vector<ExtractionSpec> extraction = {}) {
        auto m = mutation({status_rule(204, 204, RuleOutcome::Delivered)});
        m.rules = std::move(rules);
        m.not_processed = std::move(not_processed);
        m.extraction = std::move(extraction);
        const auto fault = validate_definition(m);
        INFO("the broken definition must fail validation");
        REQUIRE(fault.has_value());
        return m;
    };
    const auto check_closed = [](const RequestDefinition& d, int status) {
        INFO("status " << status);
        const auto v = eval(d, Resp{status, R"({"id":"abc"})", {{"Location", "/x"}}, false});
        const auto want = d.effect == Effect::Mutation ? Out::Ambiguous : Out::ReadFailed;
        CHECK(v.evaluation.outcome == want);
        CHECK(v.evaluation.undecidable);
        CHECK_FALSE(v.evaluation.by_rule);
        CHECK_FALSE(v.evaluation.rule_index.has_value());
        CHECK_FALSE(v.extracted.reference.has_value());
        CHECK(v.extracted.values.empty());
        CHECK(v.extracted.faults.empty());
    };

    // G8-B1: a not-processed status the validator refuses (not in 400-599, or ambiguous-only), no
    // rule matching, the response at that status: not "NoEffect".
    for (const int s : {500, 408, 409, 302, 200, 150, 600, 0})
        check_closed(broken_mutation({}, {static_cast<std::uint16_t>(s)}), s);

    // The same refusal with a rule that would deliver and extractions that would read: a reference,
    // a header value and a value the response does not hold (a fault). Nothing is extracted, so the
    // reference, the values and the faults are each empty (they would not be if the definition were
    // validated after the extraction instead of before).
    check_closed(broken_mutation({status_rule(200, 299, RuleOutcome::Delivered)}, {500},
                                 {json_spec("id", "/id", true), header_spec("where", "Location"),
                                  json_spec("missing", "/missing")}),
                 200);

    // G8-B2: a 2xx rule that says Rejected, AuthFailed or Throttled with no pointer.
    for (const auto o : {RuleOutcome::Rejected, RuleOutcome::AuthFailed, RuleOutcome::Throttled}) {
        check_closed(broken_mutation({status_rule(200, 299, o)}), 200);
        check_closed(broken_mutation({status_rule(200, 299, o)}), 204);
    }
    // Delivered outside 2xx.
    check_closed(broken_mutation({status_rule(404, 404, RuleOutcome::Delivered)}), 404);
    check_closed(broken_mutation({status_rule(0, 999, RuleOutcome::Delivered)}), 600);
    check_closed(broken_mutation({status_rule(0, 999, RuleOutcome::Delivered)}), 0);
    // A matched rule at a status outside 100-599.
    for (const int s : {0, 99, 600})
        check_closed(broken_mutation({status_rule(0, 999, RuleOutcome::Rejected)}), s);

    // G8-B3: EffectAssumed outside 3xx.
    for (const int s : {404, 401, 429, 200})
        check_closed(broken_mutation(
                         {status_rule(static_cast<std::uint16_t>(s), static_cast<std::uint16_t>(s),
                                      RuleOutcome::EffectAssumed)}),
                     s);

    // A read with a rule the validator refuses (Rejected on 2xx with no pointer), and one with a
    // not-processed list.
    auto bad_read = read({status_rule(200, 299, RuleOutcome::Delivered)});
    bad_read.rules = {status_rule(200, 299, RuleOutcome::Rejected)};
    REQUIRE(validate_definition(bad_read).has_value());
    check_closed(bad_read, 200);
    auto read_np = read({status_rule(200, 299, RuleOutcome::Delivered)});
    read_np.not_processed = {404};
    REQUIRE(validate_definition(read_np).has_value());
    check_closed(read_np, 404);

    // A valid definition is untouched: the rule decides and is named.
    const auto ok = mutation({status_rule(204, 204, RuleOutcome::Delivered)}, {404});
    const auto g = got(ok, 204);
    CHECK(g.outcome == Out::Delivered);
    CHECK(g.by_rule);
    CHECK_FALSE(g.undecidable);
    CHECK(got(ok, 404).outcome == Out::NoEffect);
}

TEST_CASE("T31e neutral definitions through evaluate_response", "[outbound_outcome]") {
    // A create that answers 201 with a Location header, a record id in the body and a vendor error
    // code; and an update with a not-processed list.
    const auto create =
        mutation({lit_rule(200, 299, "/status", "failed"s, RuleOutcome::Rejected),
                  lit_rule(409, 409, "/error/code", "duplicate"s, RuleOutcome::Ambiguous),
                  status_rule(201, 201, RuleOutcome::Delivered),
                  status_rule(200, 200, RuleOutcome::Delivered)},
                 {}, {header_spec("where", "Location", true), json_spec("record", "/record/id")});
    const auto ok =
        eval(create, Resp{201, R"({"record":{"id":42}})", {{"Location", "/items/42"}}, false});
    CHECK(ok.evaluation.outcome == Out::Delivered);
    CHECK(ok.evaluation.rule_index == std::optional<std::size_t>{2});
    CHECK(ok.extracted.reference == std::optional<std::string>{"/items/42"});
    REQUIRE(ok.extracted.values.size() == 1);
    CHECK(ok.extracted.values[0] == std::pair<std::string, std::string>{"record", "42"});
    const auto failed =
        eval(create, Resp{201, R"({"status":"failed"})", {{"Location", "/x"}}, false});
    CHECK(failed.evaluation.outcome == Out::Rejected);
    CHECK(failed.evaluation.rule_index == std::optional<std::size_t>{0});
    CHECK(failed.extracted.reference == std::nullopt);
    const auto dup = eval(create, Resp{409, R"({"error":{"code":"duplicate"}})", {}, false});
    CHECK(dup.evaluation.outcome == Out::Ambiguous);
    CHECK(dup.evaluation.by_rule);
    // 200 with a rule but no Location: the reference fails, an assumed effect.
    CHECK(eval(create, Resp{200, "{}", {}, false}).evaluation.outcome == Out::EffectAssumed);

    const auto update = mutation({status_rule(204, 204, RuleOutcome::Delivered)}, {404, 422});
    CHECK(got(update, 204).outcome == Out::Delivered);
    CHECK(got(update, 404).outcome == Out::NoEffect);
    CHECK(got(update, 500).outcome == Out::Ambiguous);
    CHECK(got(update, 200).outcome == Out::EffectAssumed);

    const auto lookup = read({lit_rule(200, 299, "/found", true, RuleOutcome::Delivered),
                              status_rule(404, 404, RuleOutcome::Rejected)});
    CHECK(got(lookup, 200, R"({"found":true})").outcome == Out::Delivered);
    check_unmatched(got(lookup, 200, R"({"found":false})"), Out::Delivered);
    CHECK(got(lookup, 404).by_rule);
}

// --- evaluate_probe ---------------------------------------------------------------------------

TEST_CASE("T-PROBE an empty array is none, one of our rows is one, two or more are many",
          "[outbound_outcome]") {
    const auto d = probe_read();

    const auto none = probe(d, 200, R"({"result":[]})");
    CHECK(none.evaluation.outcome == Out::Delivered);
    CHECK_FALSE(none.evaluation.undecidable);
    CHECK_FALSE(none.evaluation.by_rule);
    CHECK(none.finding == std::optional<ProbeFinding>{ProbeFinding::None});
    CHECK_FALSE(none.reference.has_value());
    CHECK_FALSE(none.reference_fault.has_value());

    const auto one = probe(d, 200, R"({"result":[{"ref":"abc123","id":"r1"}]})");
    CHECK(one.evaluation.outcome == Out::Delivered);
    CHECK_FALSE(one.evaluation.undecidable);
    CHECK(one.finding == std::optional<ProbeFinding>{ProbeFinding::One});
    CHECK(one.reference == std::optional<std::string>{"r1"});
    CHECK_FALSE(one.reference_fault.has_value());

    const auto two =
        probe(d, 200, R"({"result":[{"ref":"abc123","id":"r1"},{"ref":"abc123","id":"r2"}]})");
    CHECK(two.evaluation.outcome == Out::Delivered);
    CHECK(two.finding == std::optional<ProbeFinding>{ProbeFinding::Many});
    // A duplicate names no single record: no reference is read.
    CHECK_FALSE(two.reference.has_value());
    CHECK_FALSE(two.reference_fault.has_value());

    const auto three =
        probe(d, 200, R"({"result":[{"ref":"abc123"},{"ref":"abc123"},{"ref":"abc123"}]})");
    CHECK(three.finding == std::optional<ProbeFinding>{ProbeFinding::Many});

    // Other fields of a row and of the body are of no concern.
    const auto extra =
        probe(d, 200, R"({"meta":{"n":1},"result":[{"x":[1,2],"ref":"abc123","y":null}]})");
    CHECK(extra.finding == std::optional<ProbeFinding>{ProbeFinding::One});
}

TEST_CASE("T-PROBE the result pointer may be the root", "[outbound_outcome]") {
    const auto d = probe_read({}, std::nullopt, "");
    CHECK(probe(d, 200, "[]").finding == std::optional<ProbeFinding>{ProbeFinding::None});
    CHECK(probe(d, 200, R"([{"ref":"abc123"}])").finding ==
          std::optional<ProbeFinding>{ProbeFinding::One});
    CHECK(probe(d, 200, R"([{"ref":"abc123"},{"ref":"abc123"}])").finding ==
          std::optional<ProbeFinding>{ProbeFinding::Many});
    // The body is an object: the root is not an array.
    check_no_finding(probe(d, 200, R"({"result":[]})"));
    // A nested result pointer reads at depth.
    const auto deep = probe_read({}, std::nullopt, "/a/b");
    CHECK(probe(deep, 200, R"({"a":{"b":[{"ref":"abc123"}]}})").finding ==
          std::optional<ProbeFinding>{ProbeFinding::One});
    check_no_finding(probe(deep, 200, R"({"a":{"c":[]}})"));
}

TEST_CASE("T-PROBE answers that are no finding: unrelated rows", "[outbound_outcome]") {
    const auto d = probe_read();
    // A vendor that ignores a filter it does not know answers rows of other requests. None of
    // these may read as none, one or many.
    for (const char* body : {
             R"({"result":[{"ref":"other"}]})",
             R"({"result":[{"ref":"other1"},{"ref":"other2"}]})",
             R"({"result":[{"ref":"other1"},{"ref":"other2"},{"ref":"other3"}]})",
             R"({"result":[{"ref":"abc123x"}]})",
             R"({"result":[{"id":"r1"}]})",
         }) {
        INFO(body);
        check_no_finding(probe(d, 200, body));
    }
}

TEST_CASE("T-PROBE answers that are no finding: a mix of our key and another",
          "[outbound_outcome]") {
    const auto d = probe_read();
    for (const char* body : {
             R"({"result":[{"ref":"abc123"},{"ref":"other"}]})",
             R"({"result":[{"ref":"other"},{"ref":"abc123"}]})",
             R"({"result":[{"ref":"abc123"},{"ref":"abc123"},{"ref":"other"}]})",
             R"({"result":[{"ref":"abc123"},{"id":"r2"}]})",
         }) {
        INFO(body);
        check_no_finding(probe(d, 200, body));
    }
}

TEST_CASE("T-PROBE answers that are no finding: the key is missing or is not our string",
          "[outbound_outcome]") {
    const auto d = probe_read();
    for (const char* body : {
             R"({"result":[{}]})",                          // missing
             R"({"result":[{"ref":null}]})",                // null
             R"({"result":[{"ref":123}]})",                 // a number
             R"({"result":[{"ref":true}]})",                // a boolean
             R"({"result":[{"ref":["abc123"]}]})",          // an array
             R"({"result":[{"ref":{"v":"abc123"}}]})",      // an object
             R"({"result":[{"ref":""}]})",                  // empty
             R"({"result":[{"ref":"ABC123"}]})",            // a different case
             R"({"result":[{"ref":"abc12"}]})",             // truncated
             R"({"result":[{"ref":"abc1234"}]})",           // longer
             R"({"result":[{"ref":" abc123"}]})",           // padded
             R"({"result":[{"REF":"abc123"}]})",            // the name in another case
             R"({"result":[{"ref":"abc123"},{"ref":12}]})", // the second row
         }) {
        INFO(body);
        check_no_finding(probe(d, 200, body));
    }
}

TEST_CASE("T-PROBE answers that are no finding: elements that are not objects",
          "[outbound_outcome]") {
    const auto d = probe_read();
    for (const char* body : {
             R"({"result":[1]})",
             R"({"result":["abc123"]})",
             R"({"result":[null]})",
             R"({"result":[true]})",
             R"({"result":[[{"ref":"abc123"}]]})",
             R"({"result":[{"ref":"abc123"},"abc123"]})",
             R"({"result":[{"ref":"abc123"},null]})",
         }) {
        INFO(body);
        check_no_finding(probe(d, 200, body));
    }
}

TEST_CASE("T-PROBE answers that are no finding: the result is not an array or is missing",
          "[outbound_outcome]") {
    const auto d = probe_read();
    for (const char* body : {
             R"({"result":{}})",
             R"({"result":{"ref":"abc123"}})",
             R"({"result":"abc123"})",
             R"({"result":null})",
             R"({"result":0})",
             R"({"result":false})",
             R"({"other":[]})", // the pointer is missing
             R"({})",
             R"([])", // an array, but not at the pointer
             R"([{"ref":"abc123"}])",
             R"("abc123")",
             "7",
             "null",
         }) {
        INFO(body);
        check_no_finding(probe(d, 200, body));
    }
}

TEST_CASE("T-PROBE answers that are no finding: the body is unusable", "[outbound_outcome]") {
    const auto d = probe_read();
    // Empty.
    check_no_finding(probe(d, 200, ""));
    // Not identity-encoded: the bytes were dropped, whatever they were.
    check_no_finding(probe(d, Resp{200, R"({"result":[]})", {}, true}));
    // Malformed JSON, trailing text, and a body over the parser's limit.
    for (const char* body :
         {R"({"result":[})", R"({"result":[]} x)", "not json", "{", R"({"result":[],})"}) {
        INFO(body);
        check_no_finding(probe(d, 200, body));
    }
    std::string huge(kMaxResponseBodyBytes + 1, ' ');
    huge += R"({"result":[]})";
    check_no_finding(probe(d, 200, std::move(huge)));
}

TEST_CASE("T-PROBE only a 200 is a finding; 201, 202, 204 and 206 are not a complete list",
          "[outbound_outcome]") {
    const auto d = probe_read();
    const std::string body = R"({"result":[{"ref":"abc123","id":"r1"}]})";
    CHECK(probe(d, 200, body).finding == std::optional<ProbeFinding>{ProbeFinding::One});
    for (const int status : {201, 202, 203, 204, 206, 207, 226, 299}) {
        INFO("status " << status);
        check_no_finding(probe(d, status, body));
        check_no_finding(probe(d, status, R"({"result":[]})"));
        check_no_finding(probe(d, status, ""));
    }
}

TEST_CASE("T-PROBE a response that is not a success is passed through", "[outbound_outcome]") {
    const auto d = probe_read();
    // Even a body that would be a finding does not make one.
    const std::string body = R"({"result":[{"ref":"abc123","id":"r1"}]})";
    check_passed_through(probe(d, 401, body), Out::AuthFailed);
    check_passed_through(probe(d, 401, ""), Out::AuthFailed);
    check_passed_through(probe(d, 429, body), Out::Throttled);
    check_passed_through(probe(d, 404, body), Out::Rejected);
    check_passed_through(probe(d, 400, ""), Out::Rejected);
    check_passed_through(probe(d, 403, body), Out::Rejected);
    check_passed_through(probe(d, 408, body), Out::ReadFailed);
    for (const int status : {500, 502, 503, 504, 301, 302, 100, 0, 600}) {
        INFO("status " << status);
        check_passed_through(probe(d, status, body), Out::ReadFailed);
    }
}

TEST_CASE("T-PROBE a 429 states Retry-After, and it is read for every answer",
          "[outbound_outcome]") {
    const auto d = probe_read();
    const auto throttled = probe(d, Resp{429, "", {{"Retry-After", "30"}}, false});
    check_passed_through(throttled, Out::Throttled);
    REQUIRE(throttled.evaluation.retry_after.has_value());
    CHECK(throttled.evaluation.retry_after->delay == std::chrono::seconds{30});
    CHECK(throttled.evaluation.retry_after->horizon == std::chrono::seconds{3600});
    CHECK_FALSE(throttled.evaluation.retry_after->beyond_horizon);

    // A 5xx, a finding and a refused answer carry it too, and it changes none of them.
    const auto five = probe(d, Resp{503, "", {{"retry-after", "7200"}}, false});
    check_passed_through(five, Out::ReadFailed);
    REQUIRE(five.evaluation.retry_after.has_value());
    CHECK(five.evaluation.retry_after->beyond_horizon);

    const auto found = probe(d, Resp{200, R"({"result":[]})", {{"Retry-After", "5"}}, false});
    CHECK(found.finding == std::optional<ProbeFinding>{ProbeFinding::None});
    REQUIRE(found.evaluation.retry_after.has_value());
    CHECK(found.evaluation.retry_after->delay == std::chrono::seconds{5});

    const auto unreadable = probe(d, Resp{200, "", {{"Retry-After", "5"}}, false});
    check_no_finding(unreadable);
    REQUIRE(unreadable.evaluation.retry_after.has_value());

    CHECK_FALSE(probe(d, Resp{429, "", {{"Retry-After", "soon"}}, false})
                    .evaluation.retry_after.has_value());
    CHECK_FALSE(probe(d, Resp{429, "", {}, false}).evaluation.retry_after.has_value());
}

TEST_CASE("T-PROBE a rule that turns a 200 into rejected is passed through", "[outbound_outcome]") {
    const std::string rows = R"("result":[{"ref":"abc123","id":"r1"}])";
    const auto body = R"({"error":"denied",)" + rows + "}";
    const auto d = probe_read({ptr_rule(200, 299, "/error", RuleOutcome::Rejected)});
    const auto v = probe(d, 200, body);
    CHECK(v.evaluation.outcome == Out::Rejected);
    CHECK(v.evaluation.by_rule);
    CHECK(v.evaluation.rule_index == std::optional<std::size_t>{0});
    CHECK_FALSE(v.evaluation.undecidable);
    CHECK_FALSE(v.finding.has_value());
    CHECK_FALSE(v.reference.has_value());
    // The rule's pointer is absent: no rule matched, the table says Delivered, a finding.
    CHECK(probe(d, 200, "{" + rows + "}").finding ==
          std::optional<ProbeFinding>{ProbeFinding::One});
    // The validator refuses these outcomes on a 2xx of a read, so the definition decides nothing,
    // whether the rule's pointer is there or not.
    for (const auto outcome :
         {RuleOutcome::AuthFailed, RuleOutcome::Throttled, RuleOutcome::Ambiguous}) {
        INFO(name(outcome));
        auto refused = probe_read(); // the fixture itself requires a valid definition
        refused.rules = {ptr_rule(200, 299, "/error", outcome)};
        check_no_finding(probe(refused, 200, body));
        check_no_finding(probe(refused, 200, "{" + rows + "}"));
    }
}

TEST_CASE(
    "T-PROBE a rule that says Delivered is kept, and a rule that cannot be decided is no finding",
    "[outbound_outcome]") {
    const auto d = probe_read({lit_rule(200, 299, "/ok", true, RuleOutcome::Delivered)});
    const auto v = probe(d, 200, R"({"ok":true,"result":[{"ref":"abc123","id":"r9"}]})");
    CHECK(v.evaluation.outcome == Out::Delivered);
    CHECK(v.evaluation.by_rule);
    CHECK(v.evaluation.rule_index == std::optional<std::size_t>{0});
    CHECK(v.finding == std::optional<ProbeFinding>{ProbeFinding::One});
    CHECK(v.reference == std::optional<std::string>{"r9"});
    // A rule that needs the body when there is none: undecidable, no finding.
    check_no_finding(probe(d, 200, ""));
    check_no_finding(probe(d, Resp{200, R"({"ok":true,"result":[]})", {}, true}));
    check_no_finding(probe(d, 200, "{"));
    // The rule's value is not the literal: the table says Delivered, the finding stands.
    CHECK(probe(d, 200, R"({"ok":false,"result":[]})").finding ==
          std::optional<ProbeFinding>{ProbeFinding::None});
}

TEST_CASE("T-PROBE a reference that is read, and one that cannot be", "[outbound_outcome]") {
    const auto d = probe_read();
    const std::string head = R"({"result":[{"ref":"abc123","id":)";
    // Readable: a string, an integer as decimal.
    CHECK(probe(d, 200, head + R"("r1"}]})").reference == std::optional<std::string>{"r1"});
    CHECK(probe(d, 200, head + "42}]}").reference == std::optional<std::string>{"42"});
    // Unreadable: the finding stays One, no reference, the fault is recorded (never a Many).
    struct Case {
        const char* value;
        ExtractFault fault;
    };
    for (const auto& c :
         {Case{"\"\"", ExtractFault::Absent}, Case{"true", ExtractFault::NotScalar},
          Case{"false", ExtractFault::NotScalar}, Case{"null", ExtractFault::NotScalar},
          Case{"1.5", ExtractFault::NotScalar}, Case{"{}", ExtractFault::NotScalar},
          Case{"[]", ExtractFault::NotScalar}, Case{"\"a\\nb\"", ExtractFault::ControlByte}}) {
        INFO(c.value);
        const auto v = probe(d, 200, head + c.value + "}]}");
        CHECK(v.evaluation.outcome == Out::Delivered);
        CHECK_FALSE(v.evaluation.undecidable);
        CHECK(v.finding == std::optional<ProbeFinding>{ProbeFinding::One});
        CHECK_FALSE(v.reference.has_value());
        CHECK(v.reference_fault == std::optional<ExtractFault>{c.fault});
    }
    // A missing reference pointer in the row.
    const auto absent = probe(d, 200, R"({"result":[{"ref":"abc123"}]})");
    CHECK(absent.finding == std::optional<ProbeFinding>{ProbeFinding::One});
    CHECK(absent.reference_fault == std::optional<ExtractFault>{ExtractFault::Absent});
    // Too long.
    const auto long_ref =
        probe(d, 200, head + "\"" + std::string(kMaxExtractedBytes + 1, 'x') + "\"}]}");
    CHECK(long_ref.finding == std::optional<ProbeFinding>{ProbeFinding::One});
    CHECK(long_ref.reference_fault == std::optional<ExtractFault>{ExtractFault::TooLong});
    // No reference declared: nothing is read and no fault is made up.
    const auto none_declared = probe_read({}, std::nullopt);
    const auto v = probe(none_declared, 200, R"({"result":[{"ref":"abc123","id":"r1"}]})");
    CHECK(v.finding == std::optional<ProbeFinding>{ProbeFinding::One});
    CHECK_FALSE(v.reference.has_value());
    CHECK_FALSE(v.reference_fault.has_value());
}

TEST_CASE("T-PROBE a definition that is invalid or has no matches decides nothing",
          "[outbound_outcome]") {
    const std::string body = R"({"result":[{"ref":"abc123","id":"r1"}]})";
    // Invalid: a read with a not-processed list (the validator refuses it).
    auto bad = probe_read();
    bad.not_processed = {404};
    REQUIRE(validate_definition(bad).has_value());
    check_no_finding(probe(bad, 200, body));
    // Retry-After is still a fact of the response.
    const auto bad429 = probe(bad, Resp{429, "", {{"Retry-After", "9"}}, false});
    check_no_finding(bad429);
    REQUIRE(bad429.evaluation.retry_after.has_value());
    CHECK(bad429.evaluation.retry_after->delay == std::chrono::seconds{9});

    // Invalid: matches on a method that is not GET.
    auto post = probe_read();
    post.method = HttpMethod::Post;
    REQUIRE(validate_definition(post).has_value());
    check_no_finding(probe(post, 200, body));

    // Invalid: a pointer whose two halves disagree.
    auto torn = probe_read();
    torn.matches->key_pointer.text = "/other";
    REQUIRE(validate_definition(torn).has_value());
    check_no_finding(probe(torn, 200, body));

    // Valid, but no matches: a plain read, and a mutation.
    check_no_finding(probe(read({}), 200, body));
    check_no_finding(probe(read({}), 200, R"({"result":[]})"));
    check_no_finding(probe(mutation({status_rule(200, 299, RuleOutcome::Delivered)}), 200, body));
}

TEST_CASE("T-PROBE a wire key that is not a wire key decides nothing", "[outbound_outcome]") {
    const auto d = probe_read();
    const std::string key64(64, 'k');
    const std::string key65(65, 'k');
    // The bound is inclusive.
    CHECK(probe(d, 200, R"({"result":[{"ref":")" + key64 + R"("}]})", key64).finding ==
          std::optional<ProbeFinding>{ProbeFinding::One});
    for (const std::string_view bad :
         {std::string_view{""}, std::string_view{"a b"}, std::string_view{"a/b"},
          std::string_view{"a=b"}, std::string_view{"a&b"}, std::string_view{"a\nb"},
          std::string_view{"a\0b", 3}, std::string_view{"caf\xC3\xA9"}, std::string_view{key65}}) {
        INFO("key of " << bad.size() << " bytes");
        // A body that agrees with the bad key must not make a finding of it.
        const std::string row = "{\"result\":[{\"ref\":\"" + std::string(bad) + "\"}]}";
        check_no_finding(probe(d, 200, row, bad));
        check_no_finding(probe(d, 200, R"({"result":[]})", bad));
    }
    // A key with every character of the charset.
    const std::string_view all = "AZaz09-_";
    CHECK(probe(d, 200, R"({"result":[{"ref":"AZaz09-_"}]})", all).finding ==
          std::optional<ProbeFinding>{ProbeFinding::One});
}

TEST_CASE("T-PROBE a 200 with an error member beside an empty list is none unless a rule names "
          "the member",
          "[outbound_outcome]") {
    const std::string body = R"({"error":"x","result":[]})";
    // No rule reads the member: the empty list is the answer, decided by no rule.
    const auto plain = probe(probe_read(), 200, body);
    CHECK(plain.evaluation.outcome == Out::Delivered);
    CHECK_FALSE(plain.evaluation.by_rule);
    CHECK_FALSE(plain.evaluation.rule_index.has_value());
    CHECK_FALSE(plain.evaluation.undecidable);
    CHECK(plain.finding == std::optional<ProbeFinding>{ProbeFinding::None});

    // A rejected rule on 200 to 299 that points at the member: the answer is Rejected, by that
    // rule, and the empty list is no finding.
    const auto d = probe_read({ptr_rule(200, 299, "/error", RuleOutcome::Rejected)});
    const auto v = probe(d, 200, body);
    CHECK(v.evaluation.outcome == Out::Rejected);
    CHECK(v.evaluation.by_rule);
    CHECK(v.evaluation.rule_index == std::optional<std::size_t>{0});
    CHECK_FALSE(v.evaluation.undecidable);
    CHECK_FALSE(v.finding.has_value());
    CHECK_FALSE(v.reference.has_value());
    CHECK_FALSE(v.reference_fault.has_value());

    // The same rule does not fire when the member is absent or null: the empty list is none.
    for (const char* clean : {R"({"result":[]})", R"({"error":null,"result":[]})"}) {
        INFO(clean);
        const auto n = probe(d, 200, clean);
        CHECK(n.evaluation.outcome == Out::Delivered);
        CHECK_FALSE(n.evaluation.by_rule);
        CHECK(n.finding == std::optional<ProbeFinding>{ProbeFinding::None});
    }
}

TEST_CASE("T-PROBE a duplicate member anywhere in the body is no finding", "[outbound_outcome]") {
    // The strict parser refuses a document whose object holds a name twice, so the evaluator
    // never reads one of the two values as the answer, whichever comes first.
    for (const char* body : {
             R"({"result":[{"ref":"abc123","ref":"x"}]})",
             R"({"result":[{"ref":"x","ref":"abc123"}]})",
             R"({"result":[{"ref":"abc123","ref":"abc123"}]})",
             R"({"result":[],"result":[{"ref":"abc123"}]})",
             R"({"result":[{"ref":"abc123"}],"result":[]})",
             R"({"result":[{"ref":"abc123","id":"r1","id":"r2"}]})",
         }) {
        INFO(body);
        check_no_finding(probe(probe_read(), 200, body));
    }
}

TEST_CASE("T-PROBE a number, a boolean or a null is not our key even when its text equals it",
          "[outbound_outcome]") {
    const auto d = probe_read();
    struct Case {
        const char* value; // the row's `ref`, as JSON text
        std::string_view key;
    };
    for (const auto& c : {Case{"123456", "123456"}, Case{"0", "0"}, Case{"true", "true"},
                          Case{"false", "false"}, Case{"null", "null"}}) {
        INFO(c.value);
        const std::string row = std::string{R"({"result":[{"ref":)"} + c.value + "}]}";
        check_no_finding(probe(d, 200, row, c.key));
        // The same text as a JSON string is the key.
        const std::string quoted = std::string{R"({"result":[{"ref":")"} + c.value + R"("}]})";
        const auto v = probe(d, 200, quoted, c.key);
        CHECK(v.evaluation.outcome == Out::Delivered);
        CHECK(v.finding == std::optional<ProbeFinding>{ProbeFinding::One});
    }
    // A number among strings that equal the key spoils the whole list.
    check_no_finding(probe(d, 200, R"({"result":[{"ref":"123456"},{"ref":123456}]})", "123456"));
}

TEST_CASE("T-PROBE a nested key pointer finds our row, and a row without it is no finding",
          "[outbound_outcome]") {
    auto d = probe_read();
    d.matches->key_pointer = ptr("/fields/ref");
    REQUIRE_FALSE(validate_definition(d).has_value());

    const auto one = probe(d, 200, R"({"result":[{"fields":{"ref":"abc123"},"id":"r1"}]})");
    CHECK(one.evaluation.outcome == Out::Delivered);
    CHECK_FALSE(one.evaluation.undecidable);
    CHECK(one.finding == std::optional<ProbeFinding>{ProbeFinding::One});
    CHECK(one.reference == std::optional<std::string>{"r1"});

    const auto many =
        probe(d, 200, R"({"result":[{"fields":{"ref":"abc123"}},{"fields":{"ref":"abc123"}}]})");
    CHECK(many.evaluation.outcome == Out::Delivered);
    CHECK(many.finding == std::optional<ProbeFinding>{ProbeFinding::Many});

    const auto none = probe(d, 200, R"({"result":[]})");
    CHECK(none.finding == std::optional<ProbeFinding>{ProbeFinding::None});

    // A row that lacks the nested member, or holds something else there, is not a row of ours.
    for (const char* body : {
             R"({"result":[{"fields":{}}]})",
             R"({"result":[{"fields":"abc123"}]})",
             R"({"result":[{"fields":null}]})",
             R"({"result":[{"fields":{"ref":123}}]})",
             R"({"result":[{"fields":{"ref":"other"}}]})",
             R"({"result":[{"ref":"abc123"}]})", // the member at the top of the row, not nested
             R"({"result":[{"fields":{"ref":"abc123"}},{"id":"r2"}]})", // one good row, one without
             R"({"result":[{"id":"r1"},{"fields":{"ref":"abc123"}}]})",
         }) {
        INFO(body);
        check_no_finding(probe(d, 200, body));
    }
}

TEST_CASE("T-PROBE a row that is an array is not a row, even when the key pointer is an index",
          "[outbound_outcome]") {
    auto d = probe_read();
    d.matches->key_pointer = ptr("/0");
    REQUIRE_FALSE(validate_definition(d).has_value());

    // The pointer would read "abc123" out of an array row; only an object is a row.
    for (const char* body : {
             R"({"result":[["abc123"]]})",
             R"({"result":[["abc123"],["abc123"]]})",
             R"({"result":[{"0":"abc123"},["abc123"]]})",
         }) {
        INFO(body);
        check_no_finding(probe(d, 200, body));
    }
    // An object whose member is named "0" is a row.
    const auto v = probe(d, 200, R"({"result":[{"0":"abc123","id":"r1"}]})");
    CHECK(v.evaluation.outcome == Out::Delivered);
    CHECK(v.finding == std::optional<ProbeFinding>{ProbeFinding::One});
}

TEST_CASE("T-PROBE a finding is set exactly when the outcome is Delivered", "[outbound_outcome]") {
    const auto d = probe_read();
    const std::string bodies[] = {R"({"result":[]})",
                                  R"({"result":[{"ref":"abc123","id":"r1"}]})",
                                  R"({"result":[{"ref":"abc123"},{"ref":"abc123"}]})",
                                  R"({"result":[{"ref":"other"}]})",
                                  R"({"result":{}})",
                                  "",
                                  "{"};
    for (const int status : {0, 100, 200, 201, 204, 206, 301, 401, 404, 408, 429, 500, 503, 600}) {
        for (const auto& body : bodies) {
            INFO("status " << status << " body " << body);
            const auto v = probe(d, status, body);
            CHECK(v.finding.has_value() == (v.evaluation.outcome == Out::Delivered));
            if (v.finding.has_value()) {
                CHECK(status == 200);
                CHECK_FALSE(v.evaluation.undecidable);
            }
            // A reference exists only beside a One.
            if (v.reference.has_value() || v.reference_fault.has_value())
                CHECK(v.finding == std::optional<ProbeFinding>{ProbeFinding::One});
        }
    }
}

TEST_CASE("T-PROBE evaluate_response never says Delivered for a read with matches",
          "[outbound_outcome]") {
    const auto d = probe_read();
    const std::string rows = R"({"result":[{"ref":"abc123","id":"r1"}]})";
    // Where a plain read says Delivered, this one is a read that failed and could not be decided.
    for (const std::string& body :
         {rows, std::string(R"({"result":[]})"), std::string(""), std::string("{")}) {
        INFO(body);
        const auto v = eval(d, Resp{200, body, {}, false});
        CHECK(v.evaluation.outcome == Out::ReadFailed);
        CHECK(v.evaluation.undecidable);
        CHECK_FALSE(v.evaluation.by_rule);
        CHECK_FALSE(v.evaluation.rule_index.has_value());
        CHECK(v.extracted.values.empty());
        CHECK_FALSE(v.extracted.reference.has_value());
    }
    CHECK(eval(d, Resp{204, "", {}, false}).evaluation.outcome == Out::ReadFailed);
    CHECK(eval(d, Resp{204, "", {}, false}).evaluation.undecidable);
    // Every other outcome is as for any read.
    const auto auth = eval(d, Resp{401, "", {}, false}).evaluation;
    CHECK(auth.outcome == Out::AuthFailed);
    CHECK_FALSE(auth.undecidable);
    const auto throttled = eval(d, Resp{429, "", {{"Retry-After", "4"}}, false}).evaluation;
    CHECK(throttled.outcome == Out::Throttled);
    REQUIRE(throttled.retry_after.has_value());
    CHECK(throttled.retry_after->delay == std::chrono::seconds{4});
    const auto rejected = eval(d, Resp{404, "", {}, false}).evaluation;
    CHECK(rejected.outcome == Out::Rejected);
    CHECK_FALSE(rejected.undecidable);
    const auto five = eval(d, Resp{500, "", {}, false}).evaluation;
    CHECK(five.outcome == Out::ReadFailed);
    CHECK_FALSE(five.undecidable);
    // A rule that says Delivered is overridden; a rule that says Rejected is kept.
    const auto by_rule = probe_read({status_rule(200, 299, RuleOutcome::Delivered)});
    const auto vr = eval(by_rule, Resp{200, rows, {}, false}).evaluation;
    CHECK(vr.outcome == Out::ReadFailed);
    CHECK(vr.undecidable);
    CHECK_FALSE(vr.by_rule);
    // A 2xx rule that says Rejected needs a pointer.
    const auto refusing = probe_read({ptr_rule(200, 200, "/error", RuleOutcome::Rejected)});
    const auto vf = eval(refusing, Resp{200, R"({"error":"x"})", {}, false}).evaluation;
    CHECK(vf.outcome == Out::Rejected);
    CHECK(vf.by_rule);
    CHECK_FALSE(vf.undecidable);
}

TEST_CASE("T-SWEEP probe finding: every finding is reached", "[outbound_outcome]") {
    struct Case {
        ProbeFinding finding;
        const char* body;
        std::string_view spelling;
    };
    const Case cases[] = {
        {ProbeFinding::None, R"({"result":[]})", "none"},
        {ProbeFinding::One, R"({"result":[{"ref":"abc123"}]})", "one"},
        {ProbeFinding::Many, R"({"result":[{"ref":"abc123"},{"ref":"abc123"}]})", "many"},
    };
    static_assert(std::size(cases) == static_cast<std::size_t>(ProbeFinding::kCount));
    const auto d = probe_read();
    const auto failed =
        yuzu::server::outbound::test::sweep_failures<ProbeFinding>([&](ProbeFinding f) {
            const auto& c = cases[static_cast<std::size_t>(f)];
            if (c.finding != f)
                return false;
            const auto v = probe(d, 200, c.body);
            return v.finding == std::optional<ProbeFinding>{f} &&
                   v.evaluation.outcome == Out::Delivered && probe_finding_name(f) == c.spelling &&
                   name(f) == c.spelling;
        });
    CHECK(failed.empty());
    CHECK(probe_finding_name(ProbeFinding::kCount) == "unknown");
    CHECK(probe_finding_name(static_cast<ProbeFinding>(77)) == "unknown");
}

TEST_CASE("T-PROBE probe finding: answers that are no finding", "[outbound_outcome]") {
    // The negative twin of the finding sweep: each way to be no finding, in one place.
    const auto d = probe_read();
    check_no_finding(probe(d, 200, R"({"result":[{"ref":"other"}]})"));
    check_no_finding(probe(d, 206, R"({"result":[]})"));
    check_no_finding(probe(d, 200, R"({"result":{}})"));
    check_no_finding(probe(d, 200, ""));
    check_passed_through(probe(d, 401, ""), Out::AuthFailed);
}

// --- jobs -------------------------------------------------------------------------------------

TEST_CASE("T-JOB a job_started rule decides, and the job's reference is read",
          "[outbound_outcome]") {
    const auto d = job_start();
    const auto v = eval(d, Resp{202, std::string{kStarted}, {}, false});
    CHECK(v.evaluation.outcome == Out::JobStarted);
    CHECK(v.evaluation.by_rule);
    CHECK(v.evaluation.rule_index == std::optional<std::size_t>{0});
    CHECK_FALSE(v.evaluation.undecidable);
    REQUIRE(v.job.has_value());
    CHECK(v.job->reference == std::optional<std::string>{"job-17"});
    // The reference is the job's, not an extraction's: nothing else is read.
    CHECK_FALSE(v.extracted.reference.has_value());
    CHECK(v.extracted.values.empty());
    CHECK(v.extracted.faults.empty());
    // An integer is read as its decimal text.
    const auto n = eval(d, Resp{202, started_with(42), {}, false});
    CHECK(n.evaluation.outcome == Out::JobStarted);
    CHECK(n.job->reference == std::optional<std::string>{"42"});
    // A rule may cover 200 to 202; each of them starts the job.
    const auto wide = job_start(job_decl(), {status_rule(200, 202, RuleOutcome::JobStarted)});
    for (const int status : {200, 201, 202}) {
        INFO(status);
        CHECK(eval(wide, Resp{status, std::string{kStarted}, {}, false}).evaluation.outcome ==
              Out::JobStarted);
    }
    // A status the rule does not cover is not a started job.
    CHECK(eval(d, Resp{201, std::string{kStarted}, {}, false}).evaluation.outcome !=
          Out::JobStarted);
    CHECK_FALSE(eval(d, Resp{201, std::string{kStarted}, {}, false}).job.has_value());
}

TEST_CASE("T-JOB a job_started rule's own pointer and conditions are read first",
          "[outbound_outcome]") {
    const auto d =
        job_start(job_decl(), {lit_rule(202, 202, "/accepted", true, RuleOutcome::JobStarted)});
    const auto yes = eval(d, Resp{202, R"({"accepted":true,"job":{"id":"j1"}})", {}, false});
    CHECK(yes.evaluation.outcome == Out::JobStarted);
    CHECK(yes.job->reference == std::optional<std::string>{"j1"});
    // The rule does not match: no job, and no assumed effect.
    const auto no = eval(d, Resp{202, R"({"accepted":false,"job":{"id":"j1"}})", {}, false});
    CHECK(no.evaluation.outcome == Out::Ambiguous);
    CHECK_FALSE(no.evaluation.by_rule);
    CHECK_FALSE(no.evaluation.undecidable);
    CHECK_FALSE(no.job.has_value());
    // A condition on the answer, in doubt: the evaluation stops and says unclear.
    auto when = job_start(
        job_decl(), {when_rule(202, 202, {cond("/job/id/x", ConditionOp::Equal, std::string{"y"})},
                               RuleOutcome::JobStarted)});
    const auto doubt = eval(when, Resp{202, std::string{kStarted}, {}, false});
    CHECK(doubt.evaluation.outcome == Out::Ambiguous);
    CHECK(doubt.evaluation.undecidable);
    CHECK_FALSE(doubt.job.has_value());
}

TEST_CASE("T-JOB a reference that is not a job reference is an unclear send",
          "[outbound_outcome]") {
    const auto d = job_start();
    const std::string at_bound(kMaxJobReferenceBytes, 'a');
    const std::string over_bound(kMaxJobReferenceBytes + 1, 'a');
    // Each of these is refused, never encoded: the evaluation is unclear, undecidable, and keeps
    // the rule that decided it, with no reference.
    const std::vector<std::string> refused_bodies = {
        "{}",
        R"({"job":{}})",
        started_with(""),
        started_with(true),
        started_with(nullptr),
        started_with(json::object()),
        started_with(json::array()),
        started_with(1.5),
        started_with("a/b"),
        started_with("/a"),
        started_with("a\\b"),
        started_with("a%2Fb"),
        started_with("a%"),
        started_with("a?b"),
        started_with("a#b"),
        started_with("."),
        started_with(".."),
        started_with("..a"),
        started_with("a.."),
        started_with("..."),
        started_with("a..b"),
        started_with("has space"),
        started_with(" a"),
        started_with("a\tb"),
        started_with(std::string{"a\x7f"}),
        started_with(std::string{"j\xc3\xb6"}),
        started_with(over_bound),
        "",
        "{",
        "<html>",
    };
    for (const auto& body : refused_bodies) {
        INFO(body);
        const auto v = eval(d, Resp{202, body, {}, false});
        CHECK(v.evaluation.outcome == Out::Ambiguous);
        CHECK(v.evaluation.undecidable);
        CHECK(v.evaluation.by_rule);
        CHECK(v.evaluation.rule_index == std::optional<std::size_t>{0});
        REQUIRE(v.job.has_value());
        CHECK_FALSE(v.job->reference.has_value());
        CHECK_FALSE(v.extracted.reference.has_value());
    }
    // A body the transport dropped (not identity) cannot be read either.
    const auto dropped = eval(d, Resp{202, std::string{kStarted}, {}, true});
    CHECK(dropped.evaluation.outcome == Out::Ambiguous);
    CHECK(dropped.evaluation.undecidable);
    // The twins: each of these is a job reference.
    for (const std::string& ok :
         {at_bound, std::string{"a.b"}, std::string{"a.b.c"}, std::string{".a"}, std::string{"a."},
          std::string{"JOB_1-2~x"}, std::string{"a"}}) {
        INFO(ok);
        const auto v = eval(d, Resp{202, started_with(ok), {}, false});
        CHECK(v.evaluation.outcome == Out::JobStarted);
        CHECK_FALSE(v.evaluation.undecidable);
        CHECK(v.job->reference == std::optional<std::string>{ok});
    }
}

TEST_CASE("T-JOB a job never assumes an effect, where a plain mutation does",
          "[outbound_outcome]") {
    const std::vector<OutcomeRule> others = {ptr_rule(200, 200, "/ok", RuleOutcome::Delivered),
                                             status_rule(302, 302, RuleOutcome::EffectAssumed)};
    auto rules = others;
    rules.push_back(status_rule(202, 202, RuleOutcome::JobStarted));
    auto job = job_start(job_decl(), rules);
    job.extraction = {json_spec("ref", "/id", true)};
    REQUIRE_FALSE(validate_definition(job).has_value());
    const auto plain = mutation(others, {}, {json_spec("ref", "/id", true)});

    struct Case {
        const char* what;
        int status;
        std::string body;
        bool by_rule;
        bool undecidable;
    };
    const Case cases[] = {
        {"no rule matched a success", 204, "", false, false},
        {"no rule matched a redirect", 301, "", false, false},
        {"a redirect rule that assumes the effect", 302, "", true, false},
        {"a body no rule can be read from", 200, "", false, true},
        {"a delivered rule whose reference cannot be read", 200, R"({"ok":1})", true, false},
    };
    for (const auto& c : cases) {
        INFO(c.what);
        const auto j = eval(job, Resp{c.status, c.body, {}, false});
        CHECK(j.evaluation.outcome == Out::Ambiguous);
        CHECK(j.evaluation.by_rule == c.by_rule);
        CHECK(j.evaluation.undecidable == c.undecidable);
        CHECK_FALSE(j.job.has_value());
        // The same answer to a mutation with no job is an assumed effect.
        CHECK(eval(plain, Resp{c.status, c.body, {}, false}).evaluation.outcome ==
              Out::EffectAssumed);
    }
    // A delivered rule beside job_started still delivers, and its reference is read.
    const auto done = eval(job, Resp{200, R"({"ok":1,"id":"rec-1"})", {}, false});
    CHECK(done.evaluation.outcome == Out::Delivered);
    CHECK(done.extracted.reference == std::optional<std::string>{"rec-1"});
    CHECK_FALSE(done.job.has_value());
    // Extraction does not run for a started job.
    const auto started = eval(job, Resp{202, R"({"id":"rec-1","job":{"id":"j1"}})", {}, false});
    CHECK(started.evaluation.outcome == Out::JobStarted);
    CHECK_FALSE(started.extracted.reference.has_value());
    CHECK(started.extracted.faults.empty());
    // The rest of the table is as for any mutation.
    CHECK(eval(job, Resp{401, "", {}, false}).evaluation.outcome == Out::AuthFailed);
    CHECK(eval(job, Resp{429, "", {}, false}).evaluation.outcome == Out::Throttled);
    CHECK(eval(job, Resp{404, "", {}, false}).evaluation.outcome == Out::Rejected);
    CHECK(eval(job, Resp{500, "", {}, false}).evaluation.outcome == Out::Ambiguous);
}

TEST_CASE("T-JOB a job definition or job_started rule where it may not stand decides nothing",
          "[outbound_outcome]") {
    const auto closed = [](RequestDefinition d, int status) {
        REQUIRE(validate_definition(d).has_value());
        const auto v = eval(d, Resp{status, std::string{kStarted}, {}, false});
        CHECK(v.evaluation.outcome == Out::Ambiguous);
        CHECK(v.evaluation.undecidable);
        CHECK_FALSE(v.evaluation.by_rule);
        CHECK_FALSE(v.evaluation.rule_index.has_value());
        CHECK_FALSE(v.job.has_value());
    };
    // job_started outside 200 to 202, however wide the rule.
    for (const auto& [lo, hi, status] : {std::tuple{200, 299, 202}, std::tuple{203, 203, 203},
                                         std::tuple{300, 399, 302}, std::tuple{400, 400, 400}}) {
        auto d = job_start();
        d.rules = {status_rule(static_cast<std::uint16_t>(lo), static_cast<std::uint16_t>(hi),
                               RuleOutcome::JobStarted)};
        closed(d, status);
    }
    // A job with no job_started rule.
    auto none = job_start();
    none.rules = {status_rule(200, 200, RuleOutcome::Delivered)};
    closed(none, 200);
    // A job on a mutation that says it is repeat-safe.
    auto repeat = job_start();
    repeat.guarantee.reset();
    repeat.repeat_safe = true;
    closed(repeat, 202);
    // A job on a class C mutation: its check would end the request as delivered.
    auto probe_class = job_start();
    probe_class.body_template = json::parse(R"({"ref":{"$wire_key":true}})");
    probe_class.guarantee =
        ProbeReconcileDecl{ptr("/ref"), "find_record", std::chrono::seconds{30}, OnAbsent::Hold};
    closed(probe_class, 202);
    // A job whose reference is the root pointer.
    auto root = job_start();
    root.job->reference = ptr("");
    closed(root, 202);
    // A job on a read.
    auto on_read = job_poll();
    on_read.job = job_decl();
    REQUIRE(validate_definition(on_read).has_value());
    CHECK(eval(on_read, Resp{200, "{}", {}, false}).evaluation.outcome == Out::ReadFailed);
    CHECK(eval(on_read, Resp{200, "{}", {}, false}).evaluation.undecidable);
}

TEST_CASE("T-JOB evaluate_response never says Delivered for a job poll", "[outbound_outcome]") {
    const auto d = job_poll();
    // Where a plain read says Delivered, this one is a read that failed and could not be decided.
    for (const std::string& body : {std::string{R"({"state":"done"})"}, std::string{"{}"},
                                    std::string{""}, std::string{"{"}}) {
        INFO(body);
        const auto v = eval(d, Resp{200, body, {}, false});
        CHECK(v.evaluation.outcome == Out::ReadFailed);
        CHECK(v.evaluation.undecidable);
        CHECK_FALSE(v.evaluation.by_rule);
        CHECK_FALSE(v.evaluation.rule_index.has_value());
        CHECK_FALSE(v.job.has_value());
    }
    CHECK(eval(d, Resp{204, "", {}, false}).evaluation.outcome == Out::ReadFailed);
    // Every other outcome is as it would be for any read.
    const auto auth = eval(d, Resp{401, "", {}, false}).evaluation;
    CHECK(auth.outcome == Out::AuthFailed);
    CHECK_FALSE(auth.undecidable);
    const auto throttled = eval(d, Resp{429, "", {{"Retry-After", "4"}}, false}).evaluation;
    CHECK(throttled.outcome == Out::Throttled);
    REQUIRE(throttled.retry_after.has_value());
    CHECK(throttled.retry_after->delay == std::chrono::seconds{4});
    CHECK(eval(d, Resp{404, "", {}, false}).evaluation.outcome == Out::Rejected);
    const auto five = eval(d, Resp{500, "", {}, false}).evaluation;
    CHECK(five.outcome == Out::ReadFailed);
    CHECK_FALSE(five.undecidable);
    // A rule that says Delivered is overridden; a rule that says Rejected is kept.
    const auto by_rule = job_poll({status_rule(200, 299, RuleOutcome::Delivered)});
    const auto vr = eval(by_rule, Resp{200, R"({"state":"done"})", {}, false}).evaluation;
    CHECK(vr.outcome == Out::ReadFailed);
    CHECK(vr.undecidable);
    CHECK_FALSE(vr.by_rule);
    const auto refusing = job_poll({ptr_rule(200, 200, "/error", RuleOutcome::Rejected)});
    const auto vf = eval(refusing, Resp{200, R"({"error":"x"})", {}, false}).evaluation;
    CHECK(vf.outcome == Out::Rejected);
    CHECK(vf.by_rule);
}

TEST_CASE("T-JOB each set that holds alone gives its finding", "[outbound_outcome]") {
    struct Case {
        const char* state;
        JobFinding want;
    };
    const Case cases[] = {{"done", JobFinding::Succeeded},
                          {"partial", JobFinding::Partial},
                          {"failed", JobFinding::Failed},
                          {"running", JobFinding::Running}};
    for (const int status : {200, 201, 202}) {
        for (const auto& c : cases) {
            INFO(status << " " << c.state);
            const auto v = poll_job(status, std::string{R"({"state":")"} + c.state + R"("})");
            check_job_found(v, c.want);
            CHECK_FALSE(v.evaluation.by_rule);
        }
    }
    // The answer is read from the body whatever else it holds.
    check_job_found(poll_job(200, R"({"state":"done","note":"x","n":[1,2]})"),
                    JobFinding::Succeeded);
    // Retry-After is read from the headers of a readable answer too.
    const auto v = poll_job(job_start(), job_poll(),
                            Resp{200, R"({"state":"done"})", {{"Retry-After", "7"}}, false});
    check_job_found(v, JobFinding::Succeeded);
    REQUIRE(v.evaluation.retry_after.has_value());
    CHECK(v.evaluation.retry_after->delay == std::chrono::seconds{7});
}

TEST_CASE("T-JOB no set, two sets or a set in doubt give unclear", "[outbound_outcome]") {
    // None holds: another state, no state, a null.
    for (const char* body : {R"({"state":"queued"})", "{}", R"({"state":null})", R"({"state":""})",
                             R"({"State":"done"})", R"({"state":"DONE"})"}) {
        INFO(body);
        check_job_found(poll_job(200, body), JobFinding::Unclear);
    }
    // A value of another type is doubt in every set, never a state.
    for (const char* body : {R"({"state":3})", R"({"state":true})", R"({"state":["done"]})"}) {
        INFO(body);
        check_job_found(poll_job(200, body), JobFinding::Unclear);
    }
    // Exactly two sets hold at once, whichever two, and the order the pack states them in does not
    // matter: both are given the state "mid", which no other set names.
    const auto both = [](auto first, auto second) {
        auto j = job_decl();
        (j.*first) = state_is("mid");
        (j.*second) = state_is("mid");
        return job_start(std::move(j), {status_rule(202, 202, RuleOutcome::JobStarted)});
    };
    const auto poll = job_poll();
    const std::string body = R"({"state":"mid"})";
    check_job_found(poll_job(both(&JobDecl::succeeded, &JobDecl::failed), poll, 200, body),
                    JobFinding::Unclear);
    check_job_found(poll_job(both(&JobDecl::failed, &JobDecl::succeeded), poll, 200, body),
                    JobFinding::Unclear);
    check_job_found(poll_job(both(&JobDecl::succeeded, &JobDecl::partial), poll, 200, body),
                    JobFinding::Unclear);
    check_job_found(poll_job(both(&JobDecl::partial, &JobDecl::running), poll, 200, body),
                    JobFinding::Unclear);
    check_job_found(poll_job(both(&JobDecl::failed, &JobDecl::running), poll, 200, body),
                    JobFinding::Unclear);
    check_job_found(poll_job(both(&JobDecl::succeeded, &JobDecl::running), poll, 200, body),
                    JobFinding::Unclear);
}

TEST_CASE("T-JOB a set in doubt makes the answer unclear, wherever it is and whichever holds",
          "[outbound_outcome]") {
    // One set at a time is replaced by a condition on /detail/code. The body's /detail is a string,
    // so that set is in doubt, whatever the state: the others may hold or be false, and the answer
    // is unclear all the same.
    const auto doubtful = [] {
        return std::vector<Condition>{cond("/detail/code", ConditionOp::Equal, std::int64_t{1})};
    };
    for (auto set : {&JobDecl::succeeded, &JobDecl::partial, &JobDecl::failed, &JobDecl::running}) {
        for (const char* state : {"done", "partial", "failed", "running", "queued"}) {
            auto j = job_decl();
            (j.*set) = doubtful();
            const std::string body = std::string{R"({"state":")"} + state + R"(","detail":"x"})";
            INFO(state << " body " << body);
            check_job_found(
                poll_job(job_start(std::move(j), {status_rule(202, 202, RuleOutcome::JobStarted)}),
                         job_poll(), 200, body),
                JobFinding::Unclear);
        }
    }
    // The control: the same sets, with a detail that can be read and that is not 1, give the
    // finding of the state.
    auto j = job_decl();
    j.failed = doubtful();
    const auto start = job_start(std::move(j), {status_rule(202, 202, RuleOutcome::JobStarted)});
    check_job_found(poll_job(start, job_poll(), 200, R"({"state":"done","detail":{"code":2}})"),
                    JobFinding::Succeeded);
    // A detail code of 1 makes that set hold, and it holds alone: a failed job.
    check_job_found(poll_job(start, job_poll(), 200, R"({"state":"queued","detail":{"code":1}})"),
                    JobFinding::Failed);
}

TEST_CASE("T-JOB an absent partial set counts as false, and an empty one is never asked",
          "[outbound_outcome]") {
    auto j = job_decl();
    j.partial.clear();
    const auto start = job_start(std::move(j), {status_rule(202, 202, RuleOutcome::JobStarted)});
    const auto poll = job_poll();
    check_job_found(poll_job(start, poll, 200, R"({"state":"done"})"), JobFinding::Succeeded);
    check_job_found(poll_job(start, poll, 200, R"({"state":"failed"})"), JobFinding::Failed);
    check_job_found(poll_job(start, poll, 200, R"({"state":"running"})"), JobFinding::Running);
    // "partial" is no state this job knows: nothing holds. An empty set would hold for every answer
    // if it were asked, and that would read as a second set holding.
    check_job_found(poll_job(start, poll, 200, R"({"state":"partial"})"), JobFinding::Unclear);
}

TEST_CASE("T-JOB an answer that cannot be read is no finding", "[outbound_outcome]") {
    // Delivered by the poll's table, but not a status a job answer is read from, or no usable body.
    check_job_unreadable(poll_job(204, ""));
    check_job_unreadable(poll_job(203, R"({"state":"done"})"));
    check_job_unreadable(poll_job(206, R"({"state":"done"})"));
    check_job_unreadable(poll_job(299, R"({"state":"done"})"));
    check_job_unreadable(poll_job(200, ""));
    check_job_unreadable(poll_job(200, "{"));
    check_job_unreadable(poll_job(200, R"({"state":"done","state":"failed"})"));
    check_job_unreadable(poll_job(200, "[1"));
    check_job_unreadable(
        poll_job(job_start(), job_poll(), Resp{200, R"({"state":"done"})", {}, true}));
    // The same answers are readable at 200: the twin of each.
    check_job_found(poll_job(200, R"({"state":"done"})"), JobFinding::Succeeded);
    // A rule that decided Delivered does not keep its name when the answer cannot be read.
    const auto by_rule = job_poll({status_rule(206, 206, RuleOutcome::Delivered)});
    check_job_unreadable(poll_job(job_start(), by_rule, 206, R"({"state":"done"})"));
}

TEST_CASE("T-JOB an answer that is not a success is passed through", "[outbound_outcome]") {
    check_job_passed_through(poll_job(401, ""), Out::AuthFailed);
    check_job_passed_through(poll_job(404, R"({"state":"done"})"), Out::Rejected);
    check_job_passed_through(poll_job(500, R"({"state":"done"})"), Out::ReadFailed);
    check_job_passed_through(poll_job(302, ""), Out::ReadFailed);
    check_job_passed_through(poll_job(408, ""), Out::ReadFailed);
    // A 429 states its Retry-After, and a rule that refuses a 200 is kept, with its name.
    const auto throttled =
        poll_job(job_start(), job_poll(), Resp{429, "", {{"Retry-After", "9"}}, false});
    check_job_passed_through(throttled, Out::Throttled);
    REQUIRE(throttled.evaluation.retry_after.has_value());
    CHECK(throttled.evaluation.retry_after->delay == std::chrono::seconds{9});
    const auto refusing = job_poll({ptr_rule(200, 200, "/error", RuleOutcome::Rejected)});
    const auto vr = poll_job(job_start(), refusing, 200, R"({"error":"x","state":"done"})");
    check_job_passed_through(vr, Out::Rejected);
    CHECK(vr.evaluation.by_rule);
    CHECK(vr.evaluation.rule_index == std::optional<std::size_t>{0});
    // A rule of the poll whose condition is in doubt stops the evaluation: no finding.
    const auto doubtful =
        job_poll({when_rule(200, 200, {cond("/state/x", ConditionOp::Equal, std::string{"y"})},
                            RuleOutcome::Delivered)});
    const auto vd = poll_job(job_start(), doubtful, 200, R"({"state":"done"})");
    check_job_unreadable(vd);
    // A rule of the poll that delivers keeps its name, and the job is judged all the same.
    const auto ready = job_poll({ptr_rule(200, 200, "/ready", RuleOutcome::Delivered)});
    const auto vok = poll_job(job_start(), ready, 200, R"({"ready":1,"state":"failed"})");
    check_job_found(vok, JobFinding::Failed);
    CHECK(vok.evaluation.by_rule);
    CHECK(vok.evaluation.rule_index == std::optional<std::size_t>{0});
}

TEST_CASE("T-JOB the poll's rules and the four sets share one visit budget", "[outbound_outcome]") {
    // The answer: a list of the most elements a condition reads, none of them "failed".
    std::string body = R"({"items":[)";
    for (std::size_t i = 0; i < kMaxConditionListElements; ++i)
        body += (i == 0 ? R"({"state":"new"})" : R"(,{"state":"new"})");
    body += "]}";
    // The job is succeeded when some element is "new": one more list of the same size.
    auto decl = job_decl();
    decl.succeeded = {count_cond("new", ConditionOp::Greater, 0)};
    const auto start = job_start(decl, {status_rule(202, 202, RuleOutcome::JobStarted)});
    // A poll of `reads` rules that each read the whole list and do not match, then one that
    // delivers. The rules alone spend `reads` lists of the whole budget.
    const auto poll_with = [](std::size_t reads) {
        std::vector<OutcomeRule> rules;
        for (std::size_t i = 0; i < reads; ++i)
            rules.push_back(when_rule(200, 200, {count_cond("failed", ConditionOp::Equal, 5)},
                                      RuleOutcome::Delivered));
        rules.push_back(status_rule(200, 200, RuleOutcome::Delivered));
        return job_poll(std::move(rules));
    };
    STATIC_REQUIRE(kMaxConditionVisits == 10 * kMaxConditionListElements);
    // Nine lists in the poll and one in the sets are the ten a pair may read: the sets have
    // exactly the visits they need, and the job has succeeded.
    const auto within = poll_job(start, poll_with(9), 200, body);
    check_job_found(within, JobFinding::Succeeded);
    // Ten and one are over the cap, a pair the registry refuses as a whole. Each definition is
    // valid alone, so the evaluator reads it, and the poll's rules have spent the budget: the set
    // is in doubt, and the answer is unclear, never succeeded.
    const auto over = poll_job(start, poll_with(10), 200, body);
    check_job_found(over, JobFinding::Unclear);
    CHECK(over.evaluation.by_rule);
    CHECK(over.evaluation.rule_index == std::optional<std::size_t>{10});
}

TEST_CASE("T-JOB a pair that is not a job and its poll decides nothing", "[outbound_outcome]") {
    const auto start = job_start();
    const auto poll = job_poll();
    const std::string body = R"({"state":"done"})";
    // The twin: the pair as it should be.
    check_job_found(poll_job(start, poll, 200, body), JobFinding::Succeeded);
    // A start that declares no job.
    check_job_unreadable(
        poll_job(mutation({status_rule(202, 202, RuleOutcome::Delivered)}), poll, 200, body));
    // A start that names another read.
    check_job_unreadable(
        poll_job(job_start(job_decl("other_job"), {status_rule(202, 202, RuleOutcome::JobStarted)}),
                 poll, 200, body));
    // A poll that holds no job reference.
    auto plain = read({});
    plain.id = "check_job";
    check_job_unreadable(poll_job(start, plain, 200, body));
    // A start the validator refuses (no job_started rule), and a poll it refuses (a method that a
    // read does not take).
    auto no_rule = start;
    no_rule.rules.clear();
    check_job_unreadable(poll_job(no_rule, poll, 200, body));
    auto post_poll = poll;
    post_poll.method = HttpMethod::Post;
    check_job_unreadable(poll_job(start, post_poll, 200, body));
    // The two the wrong way round.
    check_job_unreadable(poll_job(poll, start, 200, body));
    // Retry-After is a fact of the response and is read all the same.
    const auto v = poll_job(mutation({status_rule(202, 202, RuleOutcome::Delivered)}), poll,
                            Resp{200, body, {{"Retry-After", "5"}}, false});
    check_job_unreadable(v);
    REQUIRE(v.evaluation.retry_after.has_value());
    CHECK(v.evaluation.retry_after->delay == std::chrono::seconds{5});
}

TEST_CASE("T-JOB a finding is set exactly when the outcome is Delivered", "[outbound_outcome]") {
    struct Body {
        std::string text;
        JobFinding want;
    };
    const Body bodies[] = {{R"({"state":"done"})", JobFinding::Succeeded},
                           {R"({"state":"partial"})", JobFinding::Partial},
                           {R"({"state":"failed"})", JobFinding::Failed},
                           {R"({"state":"running"})", JobFinding::Running},
                           {R"({"state":"queued"})", JobFinding::Unclear},
                           {R"({"state":3})", JobFinding::Unclear},
                           {"{}", JobFinding::Unclear},
                           {"", JobFinding::Unclear},
                           {"{", JobFinding::Unclear}};
    for (const int status :
         {0, 100, 200, 201, 202, 203, 204, 206, 301, 401, 404, 408, 429, 500, 600}) {
        for (const auto& b : bodies) {
            INFO("status " << status << " body " << b.text);
            const auto v = poll_job(status, b.text);
            CHECK(v.finding.has_value() == (v.evaluation.outcome == Out::Delivered));
            if (v.finding.has_value()) {
                CHECK((status >= 200 && status <= 202));
                CHECK_FALSE(v.evaluation.undecidable);
                CHECK(*v.finding == b.want);
            }
            // A finding that names a state needs a readable body.
            if (b.text.empty() || b.text == "{")
                CHECK_FALSE(v.finding.has_value());
        }
    }
}

TEST_CASE("T-SWEEP job finding: every finding is reached", "[outbound_outcome]") {
    struct Case {
        JobFinding finding;
        const char* body;
        std::string_view spelling;
    };
    const Case cases[] = {
        {JobFinding::Succeeded, R"({"state":"done"})", "succeeded"},
        {JobFinding::Partial, R"({"state":"partial"})", "partial"},
        {JobFinding::Failed, R"({"state":"failed"})", "failed"},
        {JobFinding::Running, R"({"state":"running"})", "running"},
        {JobFinding::Unclear, R"({"state":"queued"})", "unclear"},
    };
    static_assert(std::size(cases) == static_cast<std::size_t>(JobFinding::kCount));
    const auto failed = yuzu::server::outbound::test::sweep_failures<JobFinding>([&](JobFinding f) {
        const auto& c = cases[static_cast<std::size_t>(f)];
        if (c.finding != f)
            return false;
        const auto v = poll_job(200, c.body);
        return v.finding == std::optional<JobFinding>{f} &&
               v.evaluation.outcome == Out::Delivered && job_finding_name(f) == c.spelling &&
               name(f) == c.spelling;
    });
    CHECK(failed.empty());
    CHECK(job_finding_name(JobFinding::kCount) == "unknown");
    CHECK(job_finding_name(static_cast<JobFinding>(77)) == "unknown");
}

TEST_CASE("T-JOB job finding: answers that are unclear or no finding", "[outbound_outcome]") {
    // The negative twin of the finding sweep: each way to be unclear or no finding, in one place.
    check_job_found(poll_job(200, R"({"state":"queued"})"), JobFinding::Unclear);
    check_job_found(poll_job(200, R"({"state":7})"), JobFinding::Unclear);
    check_job_unreadable(poll_job(206, R"({"state":"done"})"));
    check_job_unreadable(poll_job(200, ""));
    check_job_passed_through(poll_job(401, ""), Out::AuthFailed);
    check_job_passed_through(poll_job(500, ""), Out::ReadFailed);
    const auto both = [] {
        auto j = job_decl();
        j.failed = state_is("done");
        return job_start(std::move(j), {status_rule(202, 202, RuleOutcome::JobStarted)});
    }();
    check_job_found(poll_job(both, job_poll(), 200, R"({"state":"done"})"), JobFinding::Unclear);
}

TEST_CASE("contract rows: outcome tables", "[outbound_outcome]") {
    STATIC_REQUIRE(rows_complete<RuleOutcome>(kRowsRuleOutcome));
    STATIC_REQUIRE(rows_complete<ExtractionSource>(kRowsExtractionSource));
    STATIC_REQUIRE(rows_complete<ProbeFinding>(kRowsProbeFinding));
    STATIC_REQUIRE(rows_complete<JobFinding>(kRowsJobFinding));
    for (const auto& r : kRowsRuleOutcome) {
        CHECK(r.positive_test == "T-SWEEP rule outcome: every outcome maps and evaluates");
        CHECK(r.negative_test == "T-OUT rule outcome: refusals and fail closed");
    }
    for (const auto& r : kRowsExtractionSource) {
        CHECK(r.positive_test == "T-SWEEP extraction source: every source extracts");
        CHECK(r.negative_test == "T-EXT extraction source: faults per source");
    }
    for (const auto& r : kRowsProbeFinding) {
        CHECK(r.positive_test == "T-SWEEP probe finding: every finding is reached");
        CHECK(r.negative_test == "T-PROBE probe finding: answers that are no finding");
    }
    for (const auto& r : kRowsJobFinding) {
        CHECK(r.positive_test == "T-SWEEP job finding: every finding is reached");
        CHECK(r.negative_test == "T-JOB job finding: answers that are unclear or no finding");
    }
}
