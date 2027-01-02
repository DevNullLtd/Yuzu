#pragma once

/// @file outbound_request_definition.hpp
/// The request definition model of the outbound REST engine (PR 1.1b) and the load-time check
/// that keeps a bad one out. A definition is pack data: the method, the path, query, headers and
/// body of one vendor call as templates, the variables that fill them, and how a response is to
/// be read. Nothing here sends anything, renders anything or reads a response.
///
/// What validation guarantees, and the renderer (outbound_render.hpp) relies on:
///   - a variable can land only where a position encoder handles it: a whole path segment, a
///     query value, part of a header value, or a whole JSON leaf of the body. It cannot reach the
///     method, a header name, a query name, a JSON key or any structure; those are constants.
///   - a variable whose data class is personal cannot be a path segment or a query value; it may
///     only be part of a header value or a body leaf.
///     The data class is the pack author's own declaration; validation cannot check it.
///   - every constant is at most 256 bytes of text without control bytes (UTF-8 in a query value
///     or the body, ASCII in a header), and a path constant is plain unreserved bytes without
///     "..", so it needs no encoding and cannot spell a dot segment.
///   - none of the reserved headers can be set, and no header name repeats (ignoring ASCII case).
///     A request header name, including the wire key carrier header, holds only letters, digits
///     and `-`: a receiver may read another byte as `-`. A response header name that an
///     extraction reads may hold any token byte.
///     A header value has at most kMaxHeaderValueParts parts.
///     Every declared variable is used, and no extraction shares a variable's name.
///     No query name repeats either: two query names are a repeat when they are equal after ASCII
///     case-folding and after reading `.`, `-` and space as `_`.
///   - on a mutation, the only statuses in 100-199 and 400-599 that an outcome rule may read as
///     anything but ambiguous are 400, 401, 403, 404, 405, 406, 410, 411, 412, 413, 414, 415,
///     422, 428, 429 and 431; the not-processed list may hold the same ones except 401 and 429,
///     each once. Every other status there (409 included) can only be ambiguous, and a redirect
///     only ambiguous or an assumed effect. A rule whose range holds a status outside that list and
///     whose outcome is not ambiguous is refused. A "rejected" verdict on a success status needs a
///     pointer into the body to justify it: not the empty root pointer, unless the rule also
///     compares a literal. An `eq` or `in` condition on a pointer justifies it too; a `ne`, an
///     ordered comparison or a count does not.
///   - a response condition (OutcomeRule::when) compares a pointer or a count with literals its
///     operator takes, and one definition reads at most kMaxConditionListsPerDefinition lists, so
///     its lists at their longest stay within the visit budget of one response. A job's four
///     condition sets are read from one poll answer together with the poll's own rules, so those
///     lists count together too (validate_definitions).
///   - a job (RequestDefinition::job) says that a mutation only starts a job at the vendor: where
///     the job's reference sits in the answer, which read of the same set asks about the job
///     (`poll`), how often and for how long, and what its answer must hold to read as succeeded,
///     partly done, failed or still running. Only a mutation of class None or ReceiverDedup may
///     carry one, with at least one `job_started` rule. A `job_started` rule is allowed on no other
///     definition and only on 200 to 202. In such a definition a `delivered` rule whose statuses
///     meet those of a `job_started` rule, and a `rejected` rule whose statuses meet 200 to 299,
///     each pin a value the vendor sent (a literal that is not null, or an `eq` or `in` condition
///     on a pointer with a value that is not null), so a status or a member that is merely present
///     never reads a started job as done or as refused. Two limits: the check cannot tell whether a
///     start answer also holds the value a rule names, and a `delivered` rule on a success status
///     that no `job_started` rule names is not checked. The pack author answers for both. The poll
///     is a GET read with no variables and no `matches` that holds the job reference placeholder
///     (JobRef) once, as a whole path segment or a whole query value, and nowhere else: never a
///     header, never the body.
///     validate_definitions checks that `poll` names such a read. The server does not poll.
///   - the wire key (the key a receiver-dedup mutation sends so the vendor can recognise a
///     repeat, and a probe-and-reconcile one so a check can find the record) appears only in a
///     mutation of one of those two classes whose key is carried in the body: as a whole path
///     segment (at most one) and once in the body at the declared pointer. A header-carrier
///     mutation may not put it in the path (refused until a pack needs it).
///   - a probe-and-reconcile mutation (class ProbeReconcile) carries its wire key once in the body
///     at the declared pointer, and may also carry it as one path segment, as a body-carried dedup
///     key may. Its `probe` names a read of the same set that declares `matches`, checked by
///     validate_definitions. That read has method GET, no variables, no body and exactly one key
///     filter, which is the whole value of one query parameter; a key filter anywhere else is
///     refused. The filter field is a plain column name (is_key_filter_field). `matches` says where
///     the answer's array, each element's key and the vendor's record reference sit.
///   - the request id placeholder {"$request_id":true} is a body leaf only: never a path segment, a
///     query value or a header part, and it is allowed in a definition of any guarantee class. It
///     stands for a value the server supplies for the vendor to store, and it is not a variable,
///     so it has no data class and adds no wire key. Any other value of the key is refused
///     (BadPlaceholder).
///   - an extraction cannot read the response header Set-Cookie, Set-Cookie2, Cookie,
///     Authorization, Proxy-Authorization, WWW-Authenticate or Proxy-Authenticate (any letter
///     case), or the whole body (an empty pointer).
///   - not checked: rules are matched in order and the first match wins, and a rule that an
///     earlier rule shadows is not detected.
///   - not checked: the connection's auth header name is not visible to validation; the renderer
///     (outbound_render.hpp) refuses a definition header that equals it, ignoring case.
///   - a fault names the place that failed ("headers[2].name"), and that place never holds a
///     value from the pack. The fault also carries the definition's id, but only when it is a
///     valid identifier, and for a duplicate id that id.
///   - validate_definitions refuses more than kMaxDefinitionsPerPack definitions.
///
/// Model here, validation in outbound_request_definition.cpp. Pure: no I/O, no store, no
/// transport, no secret type. A definition has no field for a credential (the connection supplies
/// it) and Authorization and Cookie are reserved. A constant is pack text and is not scanned for
/// a secret.

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "outbound_registry.hpp"
#include "outbound_strict_json.hpp" // kMaxJsonDepth, kMaxJsonValues: the one owner of both

namespace yuzu::server::outbound {

/// Why a definition (or one pointer) was refused. `kCount` is the number of codes, not a code.
enum class DefinitionFaultCode : std::uint8_t {
    BadId,                  ///< the id is not a lower-case identifier
    BadMethodForEffect,     ///< method or effect out of range, or a method the effect forbids
    BodyNotAllowed,         ///< a body on a read or on a method that takes none
    BadVariable,            ///< a variable is invalid, or personal data is in a path or query
    DuplicateVariable,      ///< two variables share a name
    TooManyVariables,       ///< more than kMaxVariablesPerDefinition
    BadConstant,            ///< a constant is too long, not clean text or breaks its position
    BadPathConstant,        ///< a path constant is empty, holds a byte that is not
                            ///< unreserved, is `.` or holds `..`
    BadQueryName,           ///< a query name is empty, too long or not unreserved bytes
    DuplicateQueryName,     ///< two query names repeat (case, `.`, `-` and space as `_`)
    BadHeaderName,          ///< a definition header name is not a request header name (see
                            ///< is_request_header_name), or a carrier header is a token but not one
    ReservedHeader,         ///< a header the engine or transport owns
    DuplicateHeader,        ///< two headers share a name, ignoring case
    BadPointer,             ///< parse_pack_pointer refused the text, or a rule's pointer is
                            ///< too long, not clean text or its two halves disagree
    BadPlaceholder,         ///< a template names no declared variable or is not a placeholder
    BodyTemplateFault,      ///< the body template is too large, too deep or not clean
    RuleRange,              ///< a status range outside 100-599 or with lo above hi
    RuleOutcomeNotAllowed,  ///< this outcome is not allowed on this status range, effect or
                            ///< definition (`job_started` needs a job)
    TooManyRules,           ///< more than kMaxRulesPerDefinition
    NotProcessedNotAllowed, ///< a not-processed status that is not allowed, or on a read
    TooManyNotProcessed,    ///< more than kMaxNotProcessed
    ExtractionFault,        ///< an extraction spec is invalid, repeats a name or shares one with a
                     ///< variable, or is on a read; too many specs or more than one reference
    ClassAndRepeatSafe,    ///< a mutation names a class and also says repeat_safe
    MutationWithoutClass,  ///< a mutation names neither a class nor repeat_safe
    ReadWithClass,         ///< a read names a guarantee class
    CarrierFault,          ///< the wire key carrier is not declared consistently
    KeyPointerFault,       ///< the wire key is not in the body exactly once at its pointer, or a
                           ///< second path segment is a wire key
    DuplicateId,           ///< two definitions in a set share an id
    BoundOutOfRange,       ///< a numeric bound is outside what the registry allows
    WireKeyWithoutClass,   ///< a wire key where no keyed mutation carries it
    RepeatSafeOnRead,      ///< repeat_safe on a read
    LiteralWithoutPointer, ///< a rule compares a literal but names no pointer
    RejectedOn2xxNeedsPointer, ///< "rejected" on a success status with no pointer (or the root one
                               ///< and no literal) and no `eq` or `in` condition on a pointer
    RuleOnAmbiguousOnlyStatus, ///< a mutation rule whose range holds a 1xx, 4xx or 5xx status not
                               ///< on the no-effect allow-list, and whose outcome is not ambiguous
    RuleOnRedirect,            ///< a mutation rule on 3xx that is neither ambiguous nor assumed
    EffectAssumedRange,        ///< "effect assumed" outside 300-399 or off a mutation
    TooManyEntries,            ///< more than kMaxTemplateEntries path segments, params or headers,
                               ///< kMaxHeaderValueParts parts in a header value, or
                               ///< kMaxDefinitionsPerPack definitions in one call
    UnusedVariable,            ///< a declared variable no path, query, header or body uses
    ProbeMatchFault,           ///< `matches` off a GET read with no variables, or a bad pointer
    KeyFilterFault,            ///< a key filter not in its one place, not once, or a bad field
    ProbeReferenceFault,       ///< a class ProbeReconcile `probe` that is no id or no probe read
    ConditionFault,            ///< a response condition is not one the registry allows, a rule or a
                               ///< job set has too many or too few, or too many lists are read
    JobFault,                  ///< the `job` block is wrong or stands where it may not
    JobRefFault,               ///< a job reference not in its one place
    Unimplemented,             ///< an enumerator with no validation case (the sweep catches this)
    kCount,
};

/// Stable snake_case name of a fault code, for logs. "unknown" for kCount and beyond.
[[nodiscard]] constexpr std::string_view definition_fault_name(DefinitionFaultCode code) noexcept {
    using C = DefinitionFaultCode;
    switch (code) {
    case C::BadId:
        return "bad_id";
    case C::BadMethodForEffect:
        return "bad_method_for_effect";
    case C::BodyNotAllowed:
        return "body_not_allowed";
    case C::BadVariable:
        return "bad_variable";
    case C::DuplicateVariable:
        return "duplicate_variable";
    case C::TooManyVariables:
        return "too_many_variables";
    case C::BadConstant:
        return "bad_constant";
    case C::BadPathConstant:
        return "bad_path_constant";
    case C::BadQueryName:
        return "bad_query_name";
    case C::DuplicateQueryName:
        return "duplicate_query_name";
    case C::BadHeaderName:
        return "bad_header_name";
    case C::ReservedHeader:
        return "reserved_header";
    case C::DuplicateHeader:
        return "duplicate_header";
    case C::BadPointer:
        return "bad_pointer";
    case C::BadPlaceholder:
        return "bad_placeholder";
    case C::BodyTemplateFault:
        return "body_template_fault";
    case C::RuleRange:
        return "rule_range";
    case C::RuleOutcomeNotAllowed:
        return "rule_outcome_not_allowed";
    case C::TooManyRules:
        return "too_many_rules";
    case C::NotProcessedNotAllowed:
        return "not_processed_not_allowed";
    case C::TooManyNotProcessed:
        return "too_many_not_processed";
    case C::ExtractionFault:
        return "extraction_fault";
    case C::ClassAndRepeatSafe:
        return "class_and_repeat_safe";
    case C::MutationWithoutClass:
        return "mutation_without_class";
    case C::ReadWithClass:
        return "read_with_class";
    case C::CarrierFault:
        return "carrier_fault";
    case C::KeyPointerFault:
        return "key_pointer_fault";
    case C::DuplicateId:
        return "duplicate_id";
    case C::BoundOutOfRange:
        return "bound_out_of_range";
    case C::WireKeyWithoutClass:
        return "wire_key_without_class";
    case C::RepeatSafeOnRead:
        return "repeat_safe_on_read";
    case C::LiteralWithoutPointer:
        return "literal_without_pointer";
    case C::RejectedOn2xxNeedsPointer:
        return "rejected_on_2xx_needs_pointer";
    case C::RuleOnAmbiguousOnlyStatus:
        return "rule_on_ambiguous_only_status";
    case C::RuleOnRedirect:
        return "rule_on_redirect";
    case C::EffectAssumedRange:
        return "effect_assumed_range";
    case C::TooManyEntries:
        return "too_many_entries";
    case C::UnusedVariable:
        return "unused_variable";
    case C::ProbeMatchFault:
        return "probe_match_fault";
    case C::KeyFilterFault:
        return "key_filter_fault";
    case C::ProbeReferenceFault:
        return "probe_reference_fault";
    case C::ConditionFault:
        return "condition_fault";
    case C::JobFault:
        return "job_fault";
    case C::JobRefFault:
        return "job_ref_fault";
    case C::Unimplemented:
        return "unimplemented";
    case C::kCount:
        break;
    }
    return "unknown";
}

/// `[a-z][a-z0-9_]{0,63}`: the shape of a definition id, a variable name, an extraction name and
/// a pack name.
[[nodiscard]] bool is_identifier(std::string_view s) noexcept;

/// A JSON pointer as the pack wrote it and as parsed. `ptr` is built from `text` by
/// parse_pack_pointer; a hand-built pair whose two halves disagree is refused by validation.
struct PackPointer {
    std::string text;
    nlohmann::json::json_pointer ptr;
};

/// Parse a pack's pointer text (RFC 6901): "" is the root. Malformed text, text over
/// kMaxConstantBytes bytes and text holding a control byte (NUL included) or malformed UTF-8 give
/// `BadPointer`. Never throws a JSON error.
[[nodiscard]] std::expected<PackPointer, DefinitionFaultCode>
parse_pack_pointer(std::string_view text);

// --- template parts --------------------------------------------------------------------------

/// Fixed text from the pack.
struct Constant {
    std::string text;
};
/// A declared variable's value, by name.
struct VariableRef {
    std::string name;
};
/// The wire key of the request (see the file comment for where it may appear).
struct WireKeyRef {};
/// The filter of a probe read: the whole value of one query parameter, rendered as `field=<wire
/// key>` and then encoded as a query value. `field` is the vendor's column name for the key.
struct KeyFilter {
    std::string field;
};
/// The job reference of a started job, read from the start answer and put in the one path segment
/// or query value of the poll read that holds it, through that position's encoder. Only a poll read
/// holds one (see the file comment).
struct JobRef {};
using TemplatePart = std::variant<Constant, VariableRef, WireKeyRef, KeyFilter, JobRef>;

/// One variable a definition declares. The model has no optional variables. `max_len` bounds a
/// String's bytes; `min` and `max` bound an Integer; a Boolean has no bound. Each ignores the
/// fields of the other types.
struct VariableSpec {
    std::string name;
    VariableType type = VariableType::String;
    DataClass data_class = DataClass::Operational;
    std::size_t max_len = kMaxStringVariableBytes;
    std::int64_t min = std::numeric_limits<std::int64_t>::min();
    std::int64_t max = std::numeric_limits<std::int64_t>::max();
};

struct QueryParam {
    std::string name; ///< a constant: unreserved bytes only
    TemplatePart value;
};

struct HeaderTemplate {
    std::string name;                ///< a constant: letters, digits and `-`, not reserved
    std::vector<TemplatePart> value; ///< concatenated; no wire key here
};

// --- outcome rules, extraction, guarantee ----------------------------------------------------

/// What a rule's pointer value is compared with: JSON null, a string, an integer or a bool.
using RuleLiteral = std::variant<std::monostate, std::string, std::int64_t, bool>;

/// The elements of the list at `list` whose value at `field` (read from the element) equals
/// `equals`.
struct ElementMatch {
    PackPointer list;
    PackPointer field;
    RuleLiteral equals;
};

/// One response condition: the value at a pointer, or the number of matching elements of a list,
/// compared with a literal. Exactly one of `pointer` and `count` is set. `values` holds one
/// literal, or for InSet 1 to kMaxConditionSetLiterals of one type. What each comparison means, and
/// when one cannot be answered, is in outbound_conditions.hpp.
struct Condition {
    std::optional<PackPointer> pointer;
    std::optional<ElementMatch> count;
    ConditionOp op = ConditionOp::Equal;
    std::vector<RuleLiteral> values;
};

/// One ordered rule: a status range (inclusive), optionally a pointer into the JSON body (and a
/// literal the value there must equal), the outcome when it matches, and optionally conditions that
/// must all hold as well.
struct OutcomeRule {
    std::uint16_t status_lo;
    std::uint16_t status_hi;
    std::optional<PackPointer> pointer;
    std::optional<RuleLiteral> literal;
    RuleOutcome outcome;
    std::vector<Condition> when{};
};

/// One value to read from a response: a JSON pointer, a response header kept as opaque text, or a
/// JSON pointer into the first element of a list that matches.
/// At most one spec per definition is the reference to the vendor's record.
struct ExtractionSpec {
    std::string name;
    ExtractionSource source = ExtractionSource::JsonPointer;
    std::optional<PackPointer> pointer; ///< JsonPointer: in the body; FirstElement: in the element
    std::string header;                 ///< ResponseHeader source only
    bool is_reference = false;
    std::optional<ElementMatch> first; ///< FirstElement source only
};

/// Class ReceiverDedup: the vendor deduplicates on a key we send. The carrier says where.
struct ReceiverDedupDecl {
    KeyCarrier carrier = KeyCarrier::Header;
    std::string header; ///< Header carrier: the header the renderer adds
    std::optional<PackPointer>
        body_pointer; ///< BodyPointer carrier: where the key sits in the body
    DedupScope scope = DedupScope::Credential;
    SameKeyDifferentPayload same_key_diff = SameKeyDifferentPayload::Undocumented;
    std::chrono::seconds window{kMinDedupWindow};
};
/// Class None: nothing protects a repeat; an uncertain send waits for an operator.
struct NoGuaranteeDecl {};
/// Class ProbeReconcile: the vendor keeps no dedup key, so after an uncertain send a read named by
/// `probe` finds the record by the wire key, which the mutation carries in its body at
/// `body_pointer`. `settle_delay` is the wait before that check; `on_absent` is what to do when the
/// check finds nothing.
struct ProbeReconcileDecl {
    PackPointer body_pointer;
    std::string probe; ///< the id of a read with `matches` in the same set
    std::chrono::seconds settle_delay{kMinProbeSettleDelay};
    OnAbsent on_absent = OnAbsent::Hold;
};
using GuaranteeDecl = std::variant<ReceiverDedupDecl, NoGuaranteeDecl, ProbeReconcileDecl>;

static_assert(std::variant_size_v<GuaranteeDecl> ==
                  static_cast<std::size_t>(GuaranteeClass::kCount),
              "every guarantee class has exactly one declaration type");

/// The class a declaration belongs to.
[[nodiscard]] inline GuaranteeClass guarantee_class(const GuaranteeDecl& decl) noexcept {
    if (std::holds_alternative<ReceiverDedupDecl>(decl))
        return GuaranteeClass::ReceiverDedup;
    if (std::holds_alternative<ProbeReconcileDecl>(decl))
        return GuaranteeClass::ProbeReconcile;
    return GuaranteeClass::None;
}

/// How a probe read's answer is matched to the key. The answer holds an array at `result_pointer`
/// (the root pointer is allowed); every element is an object whose string at `key_pointer` is the
/// key; `reference_pointer`, when set, reads the vendor's record reference out of the one matching
/// element. Neither of the last two may be the root pointer.
struct ProbeMatch {
    PackPointer result_pointer;
    PackPointer key_pointer;
    std::optional<PackPointer> reference_pointer;
};

/// What a mutation says about a job it only starts. `reference` is where the job's reference sits
/// in the start answer (not the root). `poll` is the id of a read of the same set that asks about
/// the job. `interval` is the wait between two asks and `max_wait` the longest total wait. A poll
/// answer is read with the four condition sets: `succeeded`, `failed` and `running` hold 1 to
/// kMaxConditionsPerRule conditions, `partial` 0 to that many. `failed_has_no_effect` is the pack
/// author's statement that a failed job changed nothing at the vendor. Which set holds, and what
/// follows, is in outbound_outcome_rules.hpp.
struct JobDecl {
    PackPointer reference;
    std::string poll;
    std::chrono::seconds interval{};
    std::chrono::seconds max_wait{};
    bool failed_has_no_effect = false;
    std::vector<Condition> succeeded;
    std::vector<Condition> failed;
    std::vector<Condition> running;
    std::vector<Condition> partial;
};

// --- the definition ---------------------------------------------------------------------------

struct RequestDefinition {
    std::string id; ///< lower-case identifier, 1 to 64 bytes, unique within a set
    Effect effect = Effect::Read;
    /// A mutation that is safe to send again (the vendor makes it idempotent). A mutation has
    /// exactly one of `guarantee` and `repeat_safe`; a read has neither.
    bool repeat_safe = false;
    HttpMethod method = HttpMethod::Get;
    /// One part per path segment, below the connection's path prefix. A Constant, a VariableRef
    /// or a WireKeyRef, never a mix inside one segment. A job poll also allows a JobRef.
    std::vector<TemplatePart> path_segments;
    std::vector<QueryParam> query;
    std::vector<HeaderTemplate> headers;
    /// JSON with whole-leaf placeholders: {"$var":"<name>"} and {"$wire_key":true}.
    std::optional<nlohmann::json> body_template;
    std::vector<VariableSpec> variables;
    std::vector<OutcomeRule> rules;
    std::vector<std::uint16_t>
        not_processed;                      ///< statuses that mean "the vendor did not process it"
    std::vector<ExtractionSpec> extraction; ///< mutations only
    std::optional<GuaranteeDecl> guarantee; ///< mutations only
    /// A probe read only: a GET with no variables, named by a class ProbeReconcile mutation.
    std::optional<ProbeMatch> matches;
    /// A mutation of class None or ReceiverDedup that only starts a job.
    std::optional<JobDecl> job;
};

/// Where and why a definition was refused. `definition_id` is the id when it is a valid
/// identifier and empty otherwise; `where` names a place ("rules[3]"), never a value.
struct DefinitionFault {
    std::string definition_id;
    DefinitionFaultCode code;
    std::string where;
    /// The member at fault; set by validate_definitions for a fault of one member.
    std::optional<std::size_t> index = std::nullopt;
};

/// A request header name that a definition may declare, and that the renderer sends: 1 to 256
/// bytes of ASCII letters, digits and `-`. Some receivers fold other bytes to `-` (CGI-style
/// gateways read X_Api_Key as X-Api-Key), so another byte could reach a header the reserved list
/// refuses. Response header names that an extraction reads are not held to this.
[[nodiscard]] bool is_request_header_name(std::string_view name) noexcept;

/// The name a connection may use for its API-key header (ApiKeyHeader): a request header name that
/// is not reserved, or `X-Api-Key` in any letter case. A definition's headers and a key carrier
/// header may not use any reserved name, `X-Api-Key` included.
[[nodiscard]] bool connection_header_allowed(std::string_view name) noexcept;

/// Is `def` a job poll: does a path segment or a query value of it hold a JobRef? Says nothing
/// about whether it is valid.
[[nodiscard]] bool is_job_poll(const RequestDefinition& def) noexcept;

/// The first fault in `def`, or nullopt when it is valid. Never throws a JSON error.
[[nodiscard]] std::optional<DefinitionFault> validate_definition(const RequestDefinition& def);

/// More than kMaxDefinitionsPerPack members is `TooManyEntries` before any member is looked at.
/// Otherwise each member in order: valid (validate_definition), then its id not already seen
/// (`DuplicateId`, reported on the first member whose id repeats an earlier one). A fault of one
/// member carries its index. Then, for each member with a `job`: its `poll` must name a member that
/// is_job_poll (`JobFault` at "job.poll"), and the lists that poll's rules read, with the lists of
/// the job's four condition sets, must not exceed kMaxConditionListsPerDefinition (`ConditionFault`
/// at "job"). For a class ProbeReconcile member, its `probe` must name a read with `matches`
/// (`ProbeReferenceFault`).
[[nodiscard]] std::optional<DefinitionFault>
validate_definitions(std::span<const RequestDefinition> defs);

// --- the no-effect status list, shared with the response evaluator
// -------------------------------- One list and one predicate, used by the validator (a rule's
// range, the not-processed list) and by the evaluator's table for a response no rule matched
// (outbound_outcome_rules.cpp), so the two cannot disagree on which statuses may be read as "the
// vendor did not act".

/// The only statuses in 100-199 and 400-599 that, on a mutation, may be read as "the vendor did
/// not act": a rule may map one to an outcome other than `Ambiguous`, and `not_processed` may list
/// one except 401 and 429 (the validator refuses those two there). A change to this list raises
/// kOutboundRegistryVersion and, because it judges differently what an accepted version allows,
/// kMinOutboundRegistryVersion. Every other status in those two ranges (409, 408, 425, 499 and all
/// 1xx and 5xx among them) can only be read as ambiguous. 2xx and 3xx have their own rules.
inline constexpr std::array<unsigned, 16> kNoEffectStatuses = {
    400, 401, 403, 404, 405, 406, 410, 411, 412, 413, 414, 415, 422, 428, 429, 431};

/// Is `s` a status that, on a mutation, can only be read as ambiguous: any in 100-199 or 400-599
/// that is not in `kNoEffectStatuses`?
[[nodiscard]] constexpr bool is_ambiguous_only_status(unsigned s) noexcept {
    if ((s < 100 || s > 199) && (s < 400 || s > 599))
        return false;
    return std::ranges::find(kNoEffectStatuses, s) == kNoEffectStatuses.end();
}

/// Does the status range `lo` to `hi` (inclusive) hold an ambiguous-only status? A mutation rule
/// that meets one must be `Ambiguous`, and the not-processed list may not hold one. The one
/// predicate both validator checks use (the rule check calls it on the range, the list check on
/// one status).
[[nodiscard]] constexpr bool meets_ambiguous_only(unsigned lo, unsigned hi) noexcept {
    for (unsigned s = lo; s <= hi; ++s) {
        if (is_ambiguous_only_status(s))
            return true;
    }
    return false;
}

// --- contract rows ---------------------------------------------------------------------------
// One table per enum that validation dispatches on. rows_complete proves each enumerator has a
// row at compile time; the unit test named in each row loops every enumerator through
// validate_definition; the seam lexical gate checks each title is a real test case.

inline constexpr ContractRow kRowsGuaranteeClass[] = {
    {static_cast<std::uint8_t>(GuaranteeClass::ReceiverDedup),
     "T-SWEEP guarantee class: every class validates", "T-CLS guarantee class: refusals per class"},
    {static_cast<std::uint8_t>(GuaranteeClass::None),
     "T-SWEEP guarantee class: every class validates", "T-CLS guarantee class: refusals per class"},
    {static_cast<std::uint8_t>(GuaranteeClass::ProbeReconcile),
     "T-SWEEP guarantee class: every class validates", "T-CLS guarantee class: refusals per class"},
};
static_assert(rows_complete<GuaranteeClass>(kRowsGuaranteeClass));

inline constexpr ContractRow kRowsOnAbsent[] = {
    {static_cast<std::uint8_t>(OnAbsent::Hold), "T-SWEEP on absent: every value validates",
     "T-ABS on absent: refusals per value"},
};
static_assert(rows_complete<OnAbsent>(kRowsOnAbsent));

inline constexpr ContractRow kRowsVariableType[] = {
    {static_cast<std::uint8_t>(VariableType::String), "T-SWEEP variable type: every type validates",
     "T-VAR variable type: refusals per type"},
    {static_cast<std::uint8_t>(VariableType::Integer),
     "T-SWEEP variable type: every type validates", "T-VAR variable type: refusals per type"},
    {static_cast<std::uint8_t>(VariableType::Boolean),
     "T-SWEEP variable type: every type validates", "T-VAR variable type: refusals per type"},
};
static_assert(rows_complete<VariableType>(kRowsVariableType));

inline constexpr ContractRow kRowsKeyCarrier[] = {
    {static_cast<std::uint8_t>(KeyCarrier::Header), "T-SWEEP key carrier: every carrier validates",
     "T-CAR key carrier: refusals per carrier"},
    {static_cast<std::uint8_t>(KeyCarrier::BodyPointer),
     "T-SWEEP key carrier: every carrier validates", "T-CAR key carrier: refusals per carrier"},
};
static_assert(rows_complete<KeyCarrier>(kRowsKeyCarrier));

} // namespace yuzu::server::outbound
