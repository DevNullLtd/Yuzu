#pragma once

/// @file outbound_outcome_rules.hpp
/// The response evaluator of the outbound REST engine (PR 1.1c-2): what one complete response
/// means for the request that drew it, under the rules of that request's definition. It also
/// reads the values a definition asks to keep (extraction) and, with the Retry-After reader
/// (outbound_retry_after.hpp), states the vendor's request to slow down as a fact.
/// evaluate_probe reads the answer to a probe (a read that declares `matches`) as a finding: none,
/// one or many records carrying a request's wire key. evaluate_job_poll reads the answer to a job
/// poll (the read that a `job` block names) as a finding: succeeded, partial, failed, running or
/// unclear.
///
/// Pure: no I/O, no clock (`now` is passed in), no store, no transport and no secret type. The
/// response is borrowed for one call. The evaluator keeps no state, so it may be called from
/// several threads at once.
///
/// Validation: evaluate_response runs validate_definition (outbound_request_definition.hpp) on the
/// definition on every call, and a definition the validator refuses decides nothing: see "Fail
/// closed" below. A caller validates at load all the same, to learn why a definition is refused;
/// the evaluator's check does not rely on that. extract_one is handed one spec and does not
/// validate.
///
/// What evaluate_response does, in this order (the contract doc has the table):
///   0. Retry-After is read from the headers of every response, whatever its status and outcome,
///      and never changes the outcome.
///   1. The rules, in order; the first rule whose status range holds the status and whose body
///      condition holds decides. A rule with a pointer needs the response body as strict JSON
///      (parse_strict, at most kMaxResponseBodyBytes), parsed at most once; the rules parse it
///      only when such a rule is reached (extraction parses it too, when a spec reads a JSON
///      pointer or a first element). If the body is not usable (empty, not identity-encoded, or
///      refused by the parser), the rule cannot be decided and the evaluation stops: a mutation
///      with a 2xx status is `EffectAssumed` when no rule for that status has `when` and
///      `Ambiguous` when one has, any other status on a mutation is `Ambiguous`, a read is
///      `ReadFailed`, and `undecidable` is set. A rule whose status range does not hold the status
///      is skipped and never stops the evaluation, whatever the body. A rule with `when` needs the
///      body in the same way, and its conditions must hold as well as its pointer. The rule's own
///      `pointer` is read first: when it does not match, `when` is not read. A false condition
///      makes the rule not match even when another is in doubt. Otherwise a condition in doubt (see
///      outbound_conditions.hpp) stops the evaluation exactly as an unusable body does: no later
///      rule, not-processed status or table row is consulted.
///   2. A mutation whose not-processed list holds the status is `NoEffect`.
///   3. Otherwise a fixed table by status. On a mutation only a rule can say `Delivered`: a 2xx or
///      3xx status no rule matched is `EffectAssumed`; 401 is `AuthFailed`; 429 is `Throttled`; any
///      other 4xx status is `Rejected` when it is not ambiguous-only by the validator's own
///      predicate (is_ambiguous_only_status, over kNoEffectStatuses, both in
///      outbound_request_definition.hpp); every other status, including every 1xx and 5xx and a
///      status outside 100-599, is `Ambiguous`. A read is `Delivered` on 2xx, `AuthFailed` on 401,
///      `Throttled` on 429, `Rejected` on any other 4xx except 408, and `ReadFailed` otherwise.
///   4. Extraction runs only when the outcome is `Delivered` and the definition is a mutation. A
///      reference that cannot be read turns `Delivered` into `EffectAssumed`; a reference that is
///      the empty string or a boolean cannot be read, because it names no record (any other spec
///      keeps an empty or boolean value). Every value that cannot be read, the reference
///      included, is a fault in `Extracted::faults`, and a fault of any other value leaves the
///      outcome as it was.
///   5. A rule that says `job_started` (only a mutation with a `job` block has one) decides
///      `JobStarted` when the job's reference can be read: by extract_one's rules for a reference,
///      and it must pass is_job_reference. The reference is kept in `ResponseVerdict::job`. When
///      it cannot be read, `job` is set with no reference and the outcome is `Ambiguous` with
///      `undecidable` set. No extraction of the definition runs for a started job.
///   6. A definition with a `job` block never answers `EffectAssumed`: where steps 1 to 4 would,
///      the outcome is `Ambiguous`. The server does not poll, so a started job is an unclear send.
///
/// A rule that yields `Ambiguous` has `by_rule` set; the table's `Ambiguous` does not. What an
/// `Ambiguous` leads to (a wait for an operator, a probe) is the caller's, not decided here.
///
/// Fail closed on a definition that validate_definition refuses: the verdict is `Ambiguous` on a
/// mutation and `ReadFailed` on a read, with `undecidable` set, `by_rule` false and no
/// `rule_index`; an effect outside the enum gives `Ambiguous`. The rules, the not-processed list
/// and the table are not consulted, nothing is extracted, and Retry-After (step 0) is still read.
/// Every refusal of the validator does this, among them: a not-processed status outside 400-599
/// or ambiguous-only; a 2xx rule that says `AuthFailed` or `Throttled`; a 2xx rule that says
/// `Rejected` with no pointer and no `eq` or `in` condition on a pointer, or `Ambiguous` with no
/// condition; `Delivered` outside 2xx; a rule whose range reaches outside 100-599; a no-effect
/// outcome on an ambiguous-only status or a 3xx; `EffectAssumed` outside 3xx; a rule outcome
/// outside the enum; `Ambiguous` or `EffectAssumed` in a read; a not-processed list or an
/// extraction on a read; a pointer whose parsed and text halves disagree; a `job` block or a
/// `job_started` rule where it may not stand. A definition that passes validation never reaches
/// this paragraph, so for it the steps above are as written.
/// Reads of the body go through `pointer_get` on a const document, which never throws a JSON
/// error; an allocation failure (`std::bad_alloc`) is not caught.
///
/// An exception that leaves evaluate_response after the request was sent says nothing about what
/// the vendor did: a caller that catches it records the mutation as `Ambiguous` and never retries
/// it.
///
/// A read that declares `matches` (a probe of a probe-and-reconcile mutation) is not a plain read:
/// evaluate_response never says `Delivered` for it, because the answer to such a read is a count
/// of matching records and means nothing until evaluate_probe has checked every row. Where
/// the rules or the table would say `Delivered`, evaluate_response says `ReadFailed` with
/// `undecidable` set, `by_rule` false and no `rule_index`; every other outcome (AuthFailed,
/// Throttled, Rejected, ReadFailed) is as it would be for any read. evaluate_probe is the entry
/// point for such a read; see its comment.
///
/// A job poll (is_job_poll, outbound_request_definition.hpp) is the same: evaluate_response never
/// says `Delivered` for it, because its answer means nothing until the sets of the `job` block
/// that names it have judged it. evaluate_job_poll is its entry point.
///
/// The four enum dispatches of this file, `to_contract`, `extract_one`, `probe_finding_name` and
/// `job_finding_name`, are exhaustive switches with no default: a new enumerator is a compiler
/// warning (-Wswitch) and a failed static_assert on its kRows table.

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "outbound_conditions.hpp"
#include "outbound_registry.hpp"
#include "outbound_request_definition.hpp"
#include "outbound_retry_after.hpp"

namespace yuzu::server::outbound {

/// What a response means for the request. There is no conflict outcome: 1.1b has no conflict rule.
///   Delivered: the request took effect and is complete.
///   Rejected: the vendor refused it; no effect.
///   AuthFailed: the credential was refused.
///   Throttled: the vendor asked us to slow down.
///   Ambiguous: the response does not settle whether the request took effect.
///   EffectAssumed: assume the effect happened (a redirect, or a success whose reference could not
///                  be read, or whose body could not when no rule for the status has conditions,
///                  or a transport result that says the same). Never the answer for a definition
///                  with a `job` block.
///   NoEffect: the request did not reach the vendor, or the vendor says it did not process it.
///   ReadFailed: a read that did not return what it asked for.
///   JobStarted: the vendor started a job and its reference was read. The vendor holds a job and
///               whether its work is done is not known, so it is never `NoEffect`. The server
///               does not poll.
enum class ContractOutcome : std::uint8_t {
    Delivered,
    Rejected,
    AuthFailed,
    Throttled,
    Ambiguous,
    EffectAssumed,
    NoEffect,
    ReadFailed,
    JobStarted,
    kCount
};

/// The contract outcome a rule's outcome names. nullopt for kCount and for a value outside the
/// enum.
[[nodiscard]] constexpr std::optional<ContractOutcome> to_contract(RuleOutcome outcome) noexcept {
    switch (outcome) {
    case RuleOutcome::Delivered:
        return ContractOutcome::Delivered;
    case RuleOutcome::Rejected:
        return ContractOutcome::Rejected;
    case RuleOutcome::AuthFailed:
        return ContractOutcome::AuthFailed;
    case RuleOutcome::Throttled:
        return ContractOutcome::Throttled;
    case RuleOutcome::Ambiguous:
        return ContractOutcome::Ambiguous;
    case RuleOutcome::EffectAssumed:
        return ContractOutcome::EffectAssumed;
    case RuleOutcome::JobStarted:
        return ContractOutcome::JobStarted;
    case RuleOutcome::kCount:
        break;
    }
    return std::nullopt;
}

/// One complete response, borrowed for the call: its status, its headers in the order received,
/// its body (the parser refuses a body over kMaxResponseBodyBytes, which makes it unusable) and
/// whether the body was dropped because its encoding was not identity.
struct CompleteResponse {
    int status = 0;
    HeaderView headers;
    std::string_view body;
    bool body_not_identity = false;
};

/// The verdict on one response.
struct Evaluation {
    ContractOutcome outcome = ContractOutcome::Ambiguous;
    bool by_rule = false;                  ///< true only when a rule matched
    std::optional<std::size_t> rule_index; ///< set exactly when by_rule is
    bool undecidable = false; ///< a rule needed the body and it was unusable, one of its
                              ///< conditions was in doubt, a started job's reference could not
                              ///< be read, or fail closed
    /// Set whenever a readable Retry-After header exists, whatever the outcome.
    std::optional<RetryAfter> retry_after;
};

/// Why one extraction gave no value. `kCount` is the number of codes, not a code.
enum class ExtractFault : std::uint8_t {
    Absent,      ///< no value there: a missing pointer, no usable body, a missing header, a
                 ///< reference whose text is empty, a list with no match, or a list whose first
                 ///< match is not certain
    NotScalar,   ///< an object, an array, a float or null, or a boolean reference
    TooLong,     ///< more than kMaxExtractedBytes
    ControlByte, ///< a byte below 0x20 or DEL
    NotUtf8,     ///< not well-formed UTF-8
    kCount,
};

/// What extraction kept. A fault holds the extraction's name and the code, never a value.
struct Extracted {
    /// The values that were read, in definition order, without the reference.
    std::vector<std::pair<std::string, std::string>> values;
    /// The value of the extraction that is the reference to the vendor's record, when it was read.
    std::optional<std::string> reference;
    std::vector<std::pair<std::string, ExtractFault>> faults;
};

/// The job a `job_started` rule found. `reference` is set when it could be read, and then the
/// outcome is `JobStarted`; when it could not, the outcome is `Ambiguous`.
struct JobStart {
    std::optional<std::string> reference;
};

struct ResponseVerdict {
    Evaluation evaluation;
    Extracted extracted;
    /// Set exactly when a `job_started` rule decided the response.
    std::optional<JobStart> job;
};

/// THE entry point: the verdict on `response` under `def`, with `ctx` for Retry-After. It
/// validates `def` first (see "Fail closed" above). See the file comment for the order of the
/// steps. An exception from here after the request was sent
/// means `Ambiguous`, never a retry.
[[nodiscard]] ResponseVerdict evaluate_response(const RequestDefinition& def,
                                                const CompleteResponse& response,
                                                const EvalContext& ctx);

/// One value from a response, as text. A JsonPointer spec reads `scope` (a null `scope` gives
/// Absent): a string as it is, an integer as decimal, a bool as `true` or `false`; an object, an
/// array, a float or null is NotScalar; a missing pointer is Absent. A spec marked as the reference
/// is also refused when it is a bool (NotScalar) or its text is empty (Absent): neither names a
/// record. A ResponseHeader spec reads `headers` only, never `scope`: the first header whose name
/// equals the spec's, ignoring case, as opaque text (never parsed as a URL or a date); none is
/// Absent. A FirstElement spec finds the first matching element of its list in `scope`
/// (first_match, which takes its visits from `budget`) and reads `pointer` in that element by the
/// JsonPointer rules; no match, and a match in doubt, are Absent. A value is then refused as
/// TooLong (over kMaxExtractedBytes), ControlByte (a byte below
/// 0x20 or DEL), or NotUtf8, in that order. A spec whose source is outside the enum gives Absent.
[[nodiscard]] std::expected<std::string, ExtractFault> extract_one(const ExtractionSpec& spec,
                                                                   const nlohmann::json* scope,
                                                                   HeaderView headers,
                                                                   VisitBudget& budget);
/// The same with a visit budget of its own, for a caller that reads one value.
[[nodiscard]] inline std::expected<std::string, ExtractFault>
extract_one(const ExtractionSpec& spec, const nlohmann::json* scope, HeaderView headers) {
    VisitBudget budget;
    return extract_one(spec, scope, headers, budget);
}

/// What a probe found: no row for our key, exactly one, or more than one.
enum class ProbeFinding : std::uint8_t { None, One, Many, kCount };

[[nodiscard]] constexpr std::string_view probe_finding_name(ProbeFinding f) noexcept {
    switch (f) {
    case ProbeFinding::None:
        return "none";
    case ProbeFinding::One:
        return "one";
    case ProbeFinding::Many:
        return "many";
    case ProbeFinding::kCount:
        break;
    }
    return "unknown";
}
/// The spelling rows_complete reads, as for every other enum of the engine.
[[nodiscard]] constexpr std::string_view name(ProbeFinding f) noexcept {
    return probe_finding_name(f);
}

/// The verdict on one probe response.
///   evaluation: the verdict under the read's rules and table, as evaluate_response gives it for
///               any read, except that a 2xx answer that is not a complete, checked list, and
///               a refused definition or wire key at any status, is `ReadFailed` with
///               `undecidable` set (and `by_rule` false, no `rule_index`).
///   finding:    set exactly when `evaluation.outcome` is `Delivered`.
///   reference:  set only for `One` and only when the definition declares a `reference_pointer`
///               whose value could be read.
///   reference_fault: set only for `One`, when a `reference_pointer` is declared and its value
///               could not be read; the finding stays `One`, with no reference.
struct ProbeVerdict {
    Evaluation evaluation;
    std::optional<ProbeFinding> finding;
    std::optional<std::string> reference;
    std::optional<ExtractFault> reference_fault;
};

/// The verdict on the answer to a probe: the read `def` declares with `matches`, sent to find the
/// request that carried `wire_key`. The answer is a finding (`None`, `One` or `Many`) only when
/// ALL of these hold; otherwise there is no finding, and the outcome is `ReadFailed`, undecidable,
/// except where the second item passes another outcome through:
///   - `def` passes validate_definition, declares `matches`, and `wire_key` is a wire key
///     (is_wire_key);
///   - the read's own rules and table say `Delivered` (any other outcome, `AuthFailed`,
///     `Throttled`, `Rejected` or the table's `ReadFailed`, is passed through unchanged, and a rule
///     that cannot be decided because the body is unusable is `ReadFailed`, undecidable);
///   - the status is exactly 200 (another 2xx, 206 included, is not a complete list);
///   - the body is usable (identity-encoded, non-empty, strict JSON) and `result_pointer` holds an
///     array;
///   - EVERY element of that array is an object whose `key_pointer` is a string equal to
///     `wire_key`, byte for byte. A vendor that ignores a filter it does not know answers rows of
///     other requests, and those must never read as "none", "one" or "many".
/// An empty array is `None`, one element `One`, more than one `Many`. For `One` the
/// `reference_pointer`, when declared, is read from that element by extract_one's rules for a
/// reference. Retry-After is read from the headers whatever the outcome. Reads the response only;
/// no I/O. Needs `ctx` for Retry-After as evaluate_response does.
[[nodiscard]] ProbeVerdict evaluate_probe(const RequestDefinition& def, std::string_view wire_key,
                                          const CompleteResponse& response, const EvalContext& ctx);

/// What the answer to a job poll says about the job.
enum class JobFinding : std::uint8_t { Succeeded, Partial, Failed, Running, Unclear, kCount };

[[nodiscard]] constexpr std::string_view job_finding_name(JobFinding f) noexcept {
    switch (f) {
    case JobFinding::Succeeded:
        return "succeeded";
    case JobFinding::Partial:
        return "partial";
    case JobFinding::Failed:
        return "failed";
    case JobFinding::Running:
        return "running";
    case JobFinding::Unclear:
        return "unclear";
    case JobFinding::kCount:
        break;
    }
    return "unknown";
}
/// The spelling rows_complete reads, as for every other enum of the engine.
[[nodiscard]] constexpr std::string_view name(JobFinding f) noexcept {
    return job_finding_name(f);
}

/// The verdict on one job poll answer.
///   evaluation: the verdict under the poll's own rules and table, as evaluate_response gives it
///               for any read, except that a refused definition, a `Delivered` answer whose status
///               is not 200, 201 or 202, and an unusable body are `ReadFailed` with `undecidable`
///               set (and `by_rule` false, no `rule_index`).
///   finding:    set exactly when `evaluation.outcome` is `Delivered`.
struct JobVerdict {
    Evaluation evaluation;
    std::optional<JobFinding> finding;
};

/// The verdict on the answer to the poll `poll` of the job that `start` started. The answer is a
/// finding only when ALL of these hold; otherwise there is no finding and the outcome is
/// `ReadFailed`, undecidable, except where the second item passes another outcome through:
///   - `start` and `poll` pass validate_definition, `start` declares a `job`, that job's `poll` is
///     `poll.id`, and `poll` is a job poll (is_job_poll);
///   - the poll's own rules and table say `Delivered` (any other outcome is passed through
///     unchanged);
///   - the status is 200, 201 or 202 and the body is usable (identity-encoded, non-empty, strict
///     JSON).
/// Then all four sets of the job (succeeded, partial, failed, running) are judged, every time,
/// under one visit budget shared with the poll's rules, by conditions_hold and nothing else. A set
/// that is empty or absent (only `partial` can be) counts as false. When exactly one set is true
/// and every other set is false, the finding is that set's. In every other case (none true, two or
/// more true, or any set in doubt) it is `Unclear`, which is neither done nor failed. Retry-After
/// is read from the headers whatever the outcome. Reads the response only; no I/O.
[[nodiscard]] JobVerdict evaluate_job_poll(const RequestDefinition& start,
                                           const RequestDefinition& poll,
                                           const CompleteResponse& response,
                                           const EvalContext& ctx);

// --- contract rows ---------------------------------------------------------------------------
// One table per enum that this file dispatches on. rows_complete proves each enumerator has a row
// at compile time; the two tests named in each row exercise every enumerator through
// evaluate_response and extract_one; the seam lexical gate checks each title is a real test case.

inline constexpr ContractRow kRowsRuleOutcome[] = {
    {static_cast<std::uint8_t>(RuleOutcome::Delivered),
     "T-SWEEP rule outcome: every outcome maps and evaluates",
     "T-OUT rule outcome: refusals and fail closed"},
    {static_cast<std::uint8_t>(RuleOutcome::Rejected),
     "T-SWEEP rule outcome: every outcome maps and evaluates",
     "T-OUT rule outcome: refusals and fail closed"},
    {static_cast<std::uint8_t>(RuleOutcome::AuthFailed),
     "T-SWEEP rule outcome: every outcome maps and evaluates",
     "T-OUT rule outcome: refusals and fail closed"},
    {static_cast<std::uint8_t>(RuleOutcome::Throttled),
     "T-SWEEP rule outcome: every outcome maps and evaluates",
     "T-OUT rule outcome: refusals and fail closed"},
    {static_cast<std::uint8_t>(RuleOutcome::Ambiguous),
     "T-SWEEP rule outcome: every outcome maps and evaluates",
     "T-OUT rule outcome: refusals and fail closed"},
    {static_cast<std::uint8_t>(RuleOutcome::EffectAssumed),
     "T-SWEEP rule outcome: every outcome maps and evaluates",
     "T-OUT rule outcome: refusals and fail closed"},
    {static_cast<std::uint8_t>(RuleOutcome::JobStarted),
     "T-SWEEP rule outcome: every outcome maps and evaluates",
     "T-OUT rule outcome: refusals and fail closed"},
};
static_assert(rows_complete<RuleOutcome>(kRowsRuleOutcome));

inline constexpr ContractRow kRowsExtractionSource[] = {
    {static_cast<std::uint8_t>(ExtractionSource::JsonPointer),
     "T-SWEEP extraction source: every source extracts",
     "T-EXT extraction source: faults per source"},
    {static_cast<std::uint8_t>(ExtractionSource::ResponseHeader),
     "T-SWEEP extraction source: every source extracts",
     "T-EXT extraction source: faults per source"},
    {static_cast<std::uint8_t>(ExtractionSource::FirstElement),
     "T-SWEEP extraction source: every source extracts",
     "T-EXT extraction source: faults per source"},
};
static_assert(rows_complete<ExtractionSource>(kRowsExtractionSource));

inline constexpr ContractRow kRowsProbeFinding[] = {
    {static_cast<std::uint8_t>(ProbeFinding::None),
     "T-SWEEP probe finding: every finding is reached",
     "T-PROBE probe finding: answers that are no finding"},
    {static_cast<std::uint8_t>(ProbeFinding::One),
     "T-SWEEP probe finding: every finding is reached",
     "T-PROBE probe finding: answers that are no finding"},
    {static_cast<std::uint8_t>(ProbeFinding::Many),
     "T-SWEEP probe finding: every finding is reached",
     "T-PROBE probe finding: answers that are no finding"},
};
static_assert(rows_complete<ProbeFinding>(kRowsProbeFinding));

inline constexpr ContractRow kRowsJobFinding[] = {
    {static_cast<std::uint8_t>(JobFinding::Succeeded),
     "T-SWEEP job finding: every finding is reached",
     "T-JOB job finding: answers that are unclear or no finding"},
    {static_cast<std::uint8_t>(JobFinding::Partial),
     "T-SWEEP job finding: every finding is reached",
     "T-JOB job finding: answers that are unclear or no finding"},
    {static_cast<std::uint8_t>(JobFinding::Failed), "T-SWEEP job finding: every finding is reached",
     "T-JOB job finding: answers that are unclear or no finding"},
    {static_cast<std::uint8_t>(JobFinding::Running),
     "T-SWEEP job finding: every finding is reached",
     "T-JOB job finding: answers that are unclear or no finding"},
    {static_cast<std::uint8_t>(JobFinding::Unclear),
     "T-SWEEP job finding: every finding is reached",
     "T-JOB job finding: answers that are unclear or no finding"},
};
static_assert(rows_complete<JobFinding>(kRowsJobFinding));

} // namespace yuzu::server::outbound
