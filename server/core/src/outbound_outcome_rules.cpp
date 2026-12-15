/// @file outbound_outcome_rules.cpp
/// The response evaluator (PR 1.1c-2). See outbound_outcome_rules.hpp for the rules and the order
/// of the steps.

#include "outbound_outcome_rules.hpp"

#include <yuzu/log_token.hpp> // utf8_sequence_length: the one UTF-8 rule

#include <algorithm>
#include <limits>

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

/// A rule needed the body and it was unusable: a mutation with a success status is an assumed
/// effect, any other mutation status is ambiguous, a read failed.
void set_undecidable(Evaluation& e, bool mutation, int status) {
    e.outcome = !mutation                    ? Out::ReadFailed
                : in_range(status, 200, 299) ? Out::EffectAssumed
                                             : Out::Ambiguous;
    e.undecidable = true;
}

/// The rule at `index` matched at `status`: its outcome, or a closed failure when the outcome is
/// not one this kind of definition can have, or (on a mutation) not one the validator allows at
/// that status.
void apply_rule(Evaluation& e, const OutcomeRule& rule, std::size_t index, bool mutation,
                int status) {
    e.by_rule = true;
    e.rule_index = index;
    const auto c = to_contract(rule.outcome);
    const bool read_with_mutation_word =
        !mutation && c.has_value() && (*c == Out::Ambiguous || *c == Out::EffectAssumed);
    // The validator's two status checks, made again here for a definition that skipped it: on a
    // mutation an ambiguous-only status takes only Ambiguous, and a 3xx takes only Ambiguous or
    // EffectAssumed. A no-effect outcome there would read a maybe-effect response as "it did not
    // happen".
    const bool maybe_effect = c.has_value() && (*c == Out::Ambiguous || *c == Out::EffectAssumed);
    const bool mutation_status_refused =
        mutation && c.has_value() &&
        ((is_ambiguous_only_status(static_cast<unsigned>(status)) && *c != Out::Ambiguous) ||
         (in_range(status, 300, 399) && !maybe_effect));
    if (!c.has_value() || read_with_mutation_word || mutation_status_refused) {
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
            bool mutation, Evaluation& e) {
    for (std::size_t i = 0; i < def.rules.size(); ++i) {
        const auto& rule = def.rules[i];
        if (!in_range(response.status, rule.status_lo, rule.status_hi))
            continue;
        if (rule.pointer.has_value()) {
            const Json* doc = body.get();
            if (doc == nullptr) {
                set_undecidable(e, mutation, response.status);
                return;
            }
            if (!pointer_matches(rule, *doc))
                continue;
        }
        apply_rule(e, rule, i, mutation, response.status);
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
bool extract_all(const RequestDefinition& def, LazyBody& body, HeaderView headers, Extracted& out) {
    // The body is parsed here only when a JSON pointer spec exists. An unusable body is a null
    // scope: every pointer spec is then Absent, a header spec reads its header as usual.
    const bool needs_body = std::ranges::any_of(def.extraction, [](const ExtractionSpec& e) {
        return e.source == ExtractionSource::JsonPointer;
    });
    const Json* scope = needs_body ? body.get() : nullptr;
    bool reference_failed = false;
    for (const auto& spec : def.extraction) {
        auto value = extract_one(spec, scope, headers);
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

} // namespace

std::expected<std::string, ExtractFault>
extract_one(const ExtractionSpec& spec, const nlohmann::json* scope, HeaderView headers) {
    std::expected<std::string, ExtractFault> raw = std::unexpected(ExtractFault::Absent);
    switch (spec.source) {
    case ExtractionSource::JsonPointer:
        raw = read_pointer_value(spec, scope);
        break;
    case ExtractionSource::ResponseHeader:
        raw = read_header_value(spec, headers);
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

    const bool mutation = def.effect == Effect::Mutation;
    if (!mutation && def.effect != Effect::Read) {
        e.outcome = Out::Ambiguous;
        e.undecidable = true;
        return verdict;
    }

    LazyBody body{response};
    decide(def, response, body, mutation, e);

    if (mutation && e.outcome == Out::Delivered &&
        extract_all(def, body, response.headers, verdict.extracted)) {
        e.outcome = Out::EffectAssumed;
    }
    return verdict;
}

} // namespace yuzu::server::outbound
