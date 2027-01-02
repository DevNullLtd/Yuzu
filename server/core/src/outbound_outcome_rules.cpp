/// @file outbound_outcome_rules.cpp
/// The response evaluator (PR 1.1c-2). See outbound_outcome_rules.hpp for the rules and the order
/// of the steps.

#include "outbound_outcome_rules.hpp"

#include <yuzu/log_token.hpp> // utf8_sequence_length: the one UTF-8 rule

#include <algorithm>
#include <array>
#include <limits>

#include "outbound_encoders.hpp" // is_wire_key: the wire key charset
#include "outbound_strict_json.hpp"
#include "outbound_url_policy.hpp" // url_has_control_bytes: the one C0/DEL rule

namespace yuzu::server::outbound {

namespace {

using Json = nlohmann::json;
using Out = ContractOutcome;

bool in_range(int status, int lo, int hi) noexcept {
    return status >= lo && status <= hi;
}

// --- the response body, parsed at most once, only when something needs it -----------------------

class LazyBody {
public:
    explicit LazyBody(const CompleteResponse& response) : response_(response) {}

    /// The body as a strict JSON document, or nullptr when it is unusable: empty, not identity
    /// encoded, or refused by the parser. Parses at the first call and never again.
    const Json* get() {
        if (!tried_) {
            tried_ = true;
            if (!response_.body_not_identity && !response_.body.empty()) {
                auto parsed = parse_strict(response_.body, kMaxResponseBodyBytes);
                if (parsed.has_value())
                    doc_ = std::move(*parsed);
            }
        }
        return doc_.has_value() ? &*doc_ : nullptr;
    }

private:
    const CompleteResponse& response_;
    bool tried_ = false;
    std::optional<Json> doc_;
};

// --- rules --------------------------------------------------------------------------------------

/// An int64 literal equals a JSON integer of the same value. An unsigned value above INT64_MAX
/// matches no literal, and a float never matches.
bool integer_equals(const Json& v, std::int64_t literal) {
    if (v.is_number_unsigned()) {
        const auto u = v.get<std::uint64_t>();
        return u <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) &&
               static_cast<std::int64_t>(u) == literal;
    }
    if (v.is_number_integer())
        return v.get<std::int64_t>() == literal;
    return false;
}

bool literal_equals(const Json& v, const RuleLiteral& literal) {
    if (std::holds_alternative<std::monostate>(literal))
        return v.is_null();
    if (const auto* s = std::get_if<std::string>(&literal))
        return v.is_string() && v.get_ref<const std::string&>() == *s;
    if (const auto* i = std::get_if<std::int64_t>(&literal))
        return integer_equals(v, *i);
    if (const auto* b = std::get_if<bool>(&literal))
        return v.is_boolean() && v.get<bool>() == *b;
    return false;
}

/// Does `rule`'s pointer condition hold in `doc`? Every read is a const lookup (pointer_get).
bool pointer_matches(const OutcomeRule& rule, const Json& doc) {
    const Json* v = pointer_get(doc, rule.pointer->ptr);
    if (v == nullptr)
        return false;
    if (!rule.literal.has_value())
        return !v->is_null();
    return literal_equals(*v, *rule.literal);
}

/// Does `rule` match `doc`? Its pointer first, then its conditions.
Truth rule_matches(const OutcomeRule& rule, const Json& doc, VisitBudget& budget) {
    if (rule.pointer.has_value() && !pointer_matches(rule, doc))
        return Truth::False;
    return conditions_hold(rule.when, doc, budget);
}

/// A rule needed the body and it was unusable, or one of its conditions was in doubt: a read failed
/// and a mutation is ambiguous. The one exception is a mutation's success status that no rule with
/// conditions covers, which is an assumed effect: conditions are there because the status alone
/// does not say what the vendor did, whichever rule was reached first.
void set_undecidable(Evaluation& e, const RequestDefinition& def, bool mutation, int status) {
    const bool conditional = std::ranges::any_of(def.rules, [&](const OutcomeRule& rule) {
        return !rule.when.empty() && in_range(status, rule.status_lo, rule.status_hi);
    });
    const bool assumed = !conditional && in_range(status, 200, 299);
    e.outcome = !mutation ? Out::ReadFailed : assumed ? Out::EffectAssumed : Out::Ambiguous;
    e.undecidable = true;
}

/// The rule at `index` matched: its outcome. The definition passed validate_definition (the caller
/// checks), so the outcome is one of the seven the enum names; to_contract's empty answer cannot
/// happen and is read as Ambiguous / ReadFailed rather than dereferenced.
void apply_rule(Evaluation& e, const OutcomeRule& rule, std::size_t index, bool mutation) {
    e.by_rule = true;
    e.rule_index = index;
    const auto c = to_contract(rule.outcome);
    if (!c.has_value()) {
        e.outcome = mutation ? Out::Ambiguous : Out::ReadFailed;
        e.undecidable = true;
        return;
    }
    e.outcome = *c;
}

// --- the table for a response no rule matched ---------------------------------------------------

/// A mutation: only a rule yields Delivered. 2xx and 3xx are an assumed effect, 401 and 429 have
/// rows, a status on the no-effect list is Rejected, and every other status (1xx, any other 4xx,
/// 5xx, and a status outside 100-599) is Ambiguous: the same predicate as the validator's.
Out unmatched_mutation(int status) {
    if (in_range(status, 200, 399))
        return Out::EffectAssumed;
    if (status == 401)
        return Out::AuthFailed;
    if (status == 429)
        return Out::Throttled;
    if (in_range(status, 400, 499) && !is_ambiguous_only_status(static_cast<unsigned>(status)))
        return Out::Rejected;
    return Out::Ambiguous;
}

Out unmatched_read(int status) {
    if (in_range(status, 200, 299))
        return Out::Delivered;
    if (status == 401)
        return Out::AuthFailed;
    if (status == 429)
        return Out::Throttled;
    if (in_range(status, 400, 499) && status != 408)
        return Out::Rejected;
    return Out::ReadFailed;
}

/// Steps 1 to 3 of the evaluation.
void decide(const RequestDefinition& def, const CompleteResponse& response, LazyBody& body,
            VisitBudget& budget, bool mutation, Evaluation& e) {
    for (std::size_t i = 0; i < def.rules.size(); ++i) {
        const auto& rule = def.rules[i];
        if (!in_range(response.status, rule.status_lo, rule.status_hi))
            continue;
        if (rule.pointer.has_value() || !rule.when.empty()) {
            const Json* doc = body.get();
            const Truth matches = doc != nullptr ? rule_matches(rule, *doc, budget) : Truth::Doubt;
            if (matches == Truth::Doubt) {
                set_undecidable(e, def, mutation, response.status);
                return;
            }
            if (matches == Truth::False)
                continue;
        }
        apply_rule(e, rule, i, mutation);
        return;
    }
    if (mutation && std::ranges::any_of(def.not_processed, [&](std::uint16_t s) {
            return static_cast<int>(s) == response.status;
        })) {
        e.outcome = Out::NoEffect;
        return;
    }
    e.outcome = mutation ? unmatched_mutation(response.status) : unmatched_read(response.status);
}

// --- extraction ---------------------------------------------------------------------------------

/// The value of a JSON pointer spec as text: a string as it is, an integer as decimal, a bool as
/// true or false.
std::expected<std::string, ExtractFault> read_pointer_value(const ExtractionSpec& spec,
                                                            const Json* scope) {
    if (scope == nullptr || !spec.pointer.has_value())
        return std::unexpected(ExtractFault::Absent);
    const Json* v = pointer_get(*scope, spec.pointer->ptr);
    if (v == nullptr)
        return std::unexpected(ExtractFault::Absent);
    if (v->is_string())
        return v->get<std::string>();
    if (v->is_boolean()) {
        // A boolean names no record: a reference of true or false is unreadable.
        if (spec.is_reference)
            return std::unexpected(ExtractFault::NotScalar);
        return std::string(v->get<bool>() ? "true" : "false");
    }
    if (v->is_number_unsigned())
        return std::to_string(v->get<std::uint64_t>());
    if (v->is_number_integer())
        return std::to_string(v->get<std::int64_t>());
    return std::unexpected(ExtractFault::NotScalar);
}

std::expected<std::string, ExtractFault> read_header_value(const ExtractionSpec& spec,
                                                           HeaderView headers) {
    for (const auto& [name, value] : headers) {
        if (detail::ascii_iequals(name, spec.header))
            return value;
    }
    return std::unexpected(ExtractFault::Absent);
}

/// Text that is stored must be clean: short, no control byte, well-formed UTF-8.
std::optional<ExtractFault> refuse_value(std::string_view s) noexcept {
    if (s.size() > kMaxExtractedBytes)
        return ExtractFault::TooLong;
    if (url_has_control_bytes(s))
        return ExtractFault::ControlByte;
    for (std::size_t i = 0; i < s.size();) {
        if (static_cast<unsigned char>(s[i]) < 0x80) {
            ++i;
            continue;
        }
        const std::size_t len = ::yuzu::utf8_sequence_length(s, i);
        if (len == 0)
            return ExtractFault::NotUtf8;
        i += len;
    }
    return std::nullopt;
}

/// Step 4. Returns true when a reference spec could not be read.
bool extract_all(const RequestDefinition& def, LazyBody& body, VisitBudget& budget,
                 HeaderView headers, Extracted& out) {
    // The body is parsed here only when a spec reads it. An unusable body is a null scope: every
    // such spec is then Absent, a header spec reads its header as usual.
    const bool needs_body = std::ranges::any_of(def.extraction, [](const ExtractionSpec& e) {
        return e.source != ExtractionSource::ResponseHeader;
    });
    const Json* scope = needs_body ? body.get() : nullptr;
    bool reference_failed = false;
    for (const auto& spec : def.extraction) {
        auto value = extract_one(spec, scope, headers, budget);
        if (!value.has_value()) {
            out.faults.emplace_back(spec.name, value.error());
            reference_failed = reference_failed || spec.is_reference;
        } else if (!spec.is_reference) {
            out.values.emplace_back(spec.name, std::move(*value));
        } else if (!out.reference.has_value()) {
            out.reference = std::move(*value);
        }
    }
    return reference_failed;
}

// --- probe --------------------------------------------------------------------------------------

/// A 2xx answer that is not a complete, checked list or a readable job answer, or a refused
/// definition or wire key at any status: a read that failed, undecidable. No rule decided the
/// verdict, so no rule is named.
void probe_unreadable(Evaluation& e) {
    e.outcome = Out::ReadFailed;
    e.by_rule = false;
    e.rule_index.reset();
    e.undecidable = true;
}

/// How many rows `list` holds, when it is an array and every element is an object whose `key`
/// pointer is a string equal to `wire_key`; nullopt otherwise.
std::optional<std::size_t> count_our_rows(const Json& list, const ProbeMatch& m,
                                          std::string_view wire_key) {
    if (!list.is_array())
        return std::nullopt;
    for (const auto& row : list) {
        if (!row.is_object())
            return std::nullopt;
        const Json* key = pointer_get(row, m.key_pointer.ptr);
        if (key == nullptr || !key->is_string() || key->get_ref<const std::string&>() != wire_key)
            return std::nullopt;
    }
    return list.size();
}

/// The reference of the one matching row, by extract_one's rules for a reference.
void read_probe_reference(const PackPointer& pointer, const Json& row, HeaderView headers,
                          ProbeVerdict& out) {
    ExtractionSpec spec;
    spec.name = "reference";
    spec.source = ExtractionSource::JsonPointer;
    spec.pointer = pointer;
    spec.is_reference = true;
    auto value = extract_one(spec, &row, headers);
    if (value.has_value())
        out.reference = std::move(*value);
    else
        out.reference_fault = value.error();
}

// --- jobs ---------------------------------------------------------------------------------------

/// A `job_started` rule decided: read the job's reference from the body, by extract_one's rules for
/// a reference, and keep it only when it is a job reference. Otherwise the job is recorded with no
/// reference and the response is an unclear send, whose cause is undecidable.
void read_job_start(const RequestDefinition& def, LazyBody& body, VisitBudget& budget,
                    HeaderView headers, ResponseVerdict& verdict) {
    verdict.job.emplace();
    if (def.job.has_value()) {
        ExtractionSpec spec;
        spec.name = "job_reference";
        spec.source = ExtractionSource::JsonPointer;
        spec.pointer = def.job->reference;
        spec.is_reference = true;
        auto value = extract_one(spec, body.get(), headers, budget);
        if (value.has_value() && is_job_reference(*value)) {
            verdict.job->reference = std::move(*value);
            return;
        }
    }
    verdict.evaluation.outcome = Out::Ambiguous;
    verdict.evaluation.undecidable = true;
}

/// Does `set` hold in `doc`? An empty or absent set is false: conditions_hold says true for no
/// conditions, and a set that is not declared says nothing about the job.
Truth judge_set(const std::vector<Condition>& set, const Json& doc, VisitBudget& budget) {
    if (set.empty())
        return Truth::False;
    return conditions_hold(set, doc, budget);
}

/// What the four sets (succeeded, partial, failed, running, in that order) say: the one that holds
/// when exactly one does and the others are false; otherwise Unclear, whether none holds, two or
/// more do, or any is in doubt.
JobFinding pick_job_finding(const std::array<Truth, 4>& held) noexcept {
    constexpr std::array<JobFinding, 4> kFindings{JobFinding::Succeeded, JobFinding::Partial,
                                                  JobFinding::Failed, JobFinding::Running};
    std::optional<std::size_t> hit;
    for (std::size_t i = 0; i < held.size(); ++i) {
        if (held[i] == Truth::Doubt)
            return JobFinding::Unclear;
        if (held[i] == Truth::True) {
            if (hit.has_value())
                return JobFinding::Unclear;
            hit = i;
        }
    }
    return hit.has_value() ? kFindings[*hit] : JobFinding::Unclear;
}

} // namespace

std::expected<std::string, ExtractFault> extract_one(const ExtractionSpec& spec,
                                                     const nlohmann::json* scope,
                                                     HeaderView headers, VisitBudget& budget) {
    std::expected<std::string, ExtractFault> raw = std::unexpected(ExtractFault::Absent);
    switch (spec.source) {
    case ExtractionSource::JsonPointer:
        raw = read_pointer_value(spec, scope);
        break;
    case ExtractionSource::ResponseHeader:
        raw = read_header_value(spec, headers);
        break;
    case ExtractionSource::FirstElement:
        if (scope != nullptr && spec.first.has_value())
            raw = read_pointer_value(spec, first_match(*spec.first, *scope, budget).element);
        break;
    case ExtractionSource::kCount:
        break;
    }
    if (!raw.has_value())
        return raw;
    if (const auto fault = refuse_value(*raw))
        return std::unexpected(*fault);
    // Empty text names no record: a reference of "" is unreadable. Any other spec keeps it.
    if (spec.is_reference && raw->empty())
        return std::unexpected(ExtractFault::Absent);
    return raw;
}

ResponseVerdict evaluate_response(const RequestDefinition& def, const CompleteResponse& response,
                                  const EvalContext& ctx) {
    ResponseVerdict verdict;
    Evaluation& e = verdict.evaluation;
    e.retry_after = read_throttle(ThrottleSource::RetryAfter, response.headers, ctx);

    // The verdict is only as good as the definition: one the validator refuses can hold a rule or a
    // not-processed status that reads a maybe-effect response as "it did not happen" (or a refusal
    // as "done"). So the definition is validated here, on every call, and a refused one decides
    // nothing: Ambiguous on a mutation (and on an effect outside the enum), ReadFailed on a read,
    // undecidable, no rule named, nothing extracted. Retry-After above is a fact of the response
    // and is kept.
    if (validate_definition(def).has_value()) {
        e.outcome = def.effect == Effect::Read ? Out::ReadFailed : Out::Ambiguous;
        e.undecidable = true;
        return verdict;
    }

    const bool mutation = def.effect == Effect::Mutation;
    LazyBody body{response};
    VisitBudget budget; // one for the response: its rules and its extractions share it
    decide(def, response, body, budget, mutation, e);

    // A read with `matches` is answered by evaluate_probe and a job poll by evaluate_job_poll; a
    // plain verdict of Delivered for either would read an unchecked answer as a finding.
    if ((def.matches.has_value() || is_job_poll(def)) && e.outcome == Out::Delivered) {
        probe_unreadable(e);
        return verdict;
    }

    if (e.outcome == Out::JobStarted)
        read_job_start(def, body, budget, response.headers, verdict);

    if (mutation && e.outcome == Out::Delivered &&
        extract_all(def, body, budget, response.headers, verdict.extracted)) {
        e.outcome = Out::EffectAssumed;
    }
    // A job never assumes its effect: the answer that would have said so says unclear.
    if (def.job.has_value() && e.outcome == Out::EffectAssumed)
        e.outcome = Out::Ambiguous;
    return verdict;
}

ProbeVerdict evaluate_probe(const RequestDefinition& def, std::string_view wire_key,
                            const CompleteResponse& response, const EvalContext& ctx) {
    ProbeVerdict verdict;
    Evaluation& e = verdict.evaluation;
    e.retry_after = read_throttle(ThrottleSource::RetryAfter, response.headers, ctx);

    // Fail closed, as evaluate_response does: no finding without a valid definition that declares
    // `matches` and a valid wire key.
    if (validate_definition(def).has_value() || !def.matches.has_value() ||
        !is_wire_key(wire_key)) {
        probe_unreadable(e);
        return verdict;
    }

    LazyBody body{response};
    VisitBudget budget;
    decide(def, response, body, budget, /*mutation=*/false, e);
    if (e.outcome != Out::Delivered)
        return verdict; // the rules or the table said something else (or the body was unusable)

    // Only a 200 is a complete list; the body must be usable and hold our answer.
    const Json* doc = response.status == 200 ? body.get() : nullptr;
    const ProbeMatch& m = *def.matches;
    const Json* list = doc != nullptr ? pointer_get(*doc, m.result_pointer.ptr) : nullptr;
    const auto count = list != nullptr ? count_our_rows(*list, m, wire_key) : std::nullopt;
    if (!count.has_value()) {
        probe_unreadable(e);
        return verdict;
    }

    verdict.finding = *count == 0   ? ProbeFinding::None
                      : *count == 1 ? ProbeFinding::One
                                    : ProbeFinding::Many;
    if (*verdict.finding == ProbeFinding::One && m.reference_pointer.has_value())
        read_probe_reference(*m.reference_pointer, list->front(), response.headers, verdict);
    return verdict;
}

JobVerdict evaluate_job_poll(const RequestDefinition& start, const RequestDefinition& poll,
                             const CompleteResponse& response, const EvalContext& ctx) {
    JobVerdict verdict;
    Evaluation& e = verdict.evaluation;
    e.retry_after = read_throttle(ThrottleSource::RetryAfter, response.headers, ctx);

    // Fail closed, as evaluate_probe does: no finding unless both definitions are valid, `start`
    // declares a job and names `poll` as its poll, and `poll` is a job poll.
    if (validate_definition(start).has_value() || validate_definition(poll).has_value() ||
        !start.job.has_value() || start.job->poll != poll.id || !is_job_poll(poll)) {
        probe_unreadable(e);
        return verdict;
    }

    LazyBody body{response};
    VisitBudget budget; // one for the answer: the poll's rules and the four sets share it
    decide(poll, response, body, budget, /*mutation=*/false, e);
    if (e.outcome != Out::Delivered)
        return verdict; // the rules or the table said something else (or the body was unusable)

    // Only a 200, 201 or 202 with a usable body is read.
    const bool status_ok = response.status >= 200 && response.status <= 202;
    const Json* doc = status_ok ? body.get() : nullptr;
    if (doc == nullptr) {
        probe_unreadable(e);
        return verdict;
    }

    // All four sets are judged every time, in this order, so the order a pack states them in
    // cannot decide the answer.
    const JobDecl& job = *start.job;
    const std::array<Truth, 4> held{
        judge_set(job.succeeded, *doc, budget), judge_set(job.partial, *doc, budget),
        judge_set(job.failed, *doc, budget), judge_set(job.running, *doc, budget)};
    verdict.finding = pick_job_finding(held);
    return verdict;
}

} // namespace yuzu::server::outbound
