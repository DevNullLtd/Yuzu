#pragma once

/// @file outbound_registry.hpp
/// The closed, versioned vocabulary of the outbound REST engine (PR 1.1b): the enums a request
/// definition or a pack may use, their stable names, the numeric bounds the validator, the
/// renderer, the Retry-After reader, the response evaluator and the pack parser read from here, and
/// the reserved header list. Pure
/// and header-only: no I/O, no store, no transport, no secret type.
///
/// Closed means closed. Each enum below has a fixed number of enumerators, ending in `kCount`
/// (the count, not a value), and `name()` is the spelling a pack uses for each. The rule for
/// change: adding an enumerator raises `kOutboundRegistryVersion`, and the same change gives it
/// an implementation (and a contract row where the enum has a kRows table) and makes the pack
/// parser refuse it in a pack that states a lower version (outbound_pack.cpp). Other files include
/// this one; none defines another spelling of an enumerator or another copy of a bound listed
/// below.
///
/// What this registry leaves out on purpose: a general lookup read role, a general equality filter
/// dialect and the guarantee class that needs a lookup to resolve an uncertain send (a unique-key
/// class). None has a caller yet; each would arrive with its caller, as new enumerators, under a
/// new registry version. The probe-and-reconcile class is here: its check is a read that declares
/// how to match its answer to the key (`ProbeMatch`, outbound_request_definition.hpp) and holds one
/// key filter, and nothing else in this registry is a lookup.
///
/// Used by the pack parser (outbound_pack.hpp), the definition model
/// (outbound_request_definition.hpp), the renderer
/// (outbound_render.hpp), the Retry-After reader (outbound_retry_after.hpp), the response
/// evaluator (outbound_outcome_rules.hpp) and the credential injector
/// (outbound_credential_injection.hpp). The renderer acts on `EncoderPosition` and
/// `BodyEncoding`, and checks the auth header name for `AuthScheme`; the injector acts on
/// `AuthScheme`; the Retry-After reader acts on `ThrottleSource` and `ResetForm`; the evaluator
/// acts on `RuleOutcome` and `ExtractionSource`, and the condition evaluator
/// (outbound_conditions.hpp) on `ConditionOp`.

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string_view>
#include <type_traits>

namespace yuzu::server::outbound {

/// Version of this vocabulary. A change to any enum below or to a bound raises it, except an
/// `AuthScheme` enumerator: no pack can name one, so adding one does not raise it. Version 2 (PR
/// 1.1c-1) added the three bounds that follow kMaxTemplateEntries and widened what
/// kMaxRequestBodyBytes bounds. Version 3 (PR 1.1c-2) added kMaxResponseBodyBytes and
/// kMaxExtractedBytes. Version 4 (PR 1.2) added the pack bounds, EvidenceSource and more reserved
/// headers, and tightened what a definition may hold (see outbound_request_definition.hpp).
/// Version 5 includes the throttle declaration: ResetForm, ThrottleScope and the two bounds that
/// follow kMaxEvidenceNoteBytes. Version 6 includes the probe-and-reconcile guarantee class, its
/// `OnAbsent` enum and the two settle-delay bounds that follow kMaxDedupWindow. Version 7 includes
/// response conditions: `ConditionOp`, the extraction source `FirstElement` and the condition
/// bounds that follow kMaxExtractionsPerDefinition. Version 8 includes jobs: the rule outcome
/// `job_started` and the job bounds that follow kMaxProbeSettleDelay.
inline constexpr std::uint32_t kOutboundRegistryVersion = 8;
/// The lowest registry version a pack may state. A pack that states a version from this one up to
/// kOutboundRegistryVersion is read, and may use only what its own version has. This holds while a
/// new version only adds: a change that refuses, renders or judges differently something an
/// accepted version allows must raise this constant to the version that makes the change.
inline constexpr std::uint32_t kMinOutboundRegistryVersion = 6;
static_assert(kMinOutboundRegistryVersion <= kOutboundRegistryVersion);
/// The registry version that has response conditions. A pack that states a lower one may use none.
inline constexpr std::uint32_t kConditionsRegistryVersion = 7;
/// The registry version that has jobs: the `job` block, the job reference placeholder and the rule
/// outcome `job_started`. A pack that states a lower one may use none.
inline constexpr std::uint32_t kJobsRegistryVersion = 8;

/// Whether a request may change the vendor's state.
enum class Effect : std::uint8_t { Read, Mutation, kCount };

enum class HttpMethod : std::uint8_t { Get, Post, Put, Patch, Delete, Head, kCount };

/// How the connection's credential is attached. `None` is no auth. A definition never names a
/// credential: the connection supplies it. `OAuth2ClientCredentials` sends a short-lived bearer
/// token that the engine fetches from a token endpoint named on the connection, with the
/// connection's client id and client secret. No pack names a scheme.
enum class AuthScheme : std::uint8_t {
    None,
    Basic,
    BearerStatic,
    ApiKeyHeader,
    OAuth2ClientCredentials,
    kCount
};

/// The body encoding. Only JSON, content type application/json.
enum class BodyEncoding : std::uint8_t { Json, kCount };

/// What protects a mutation from being applied twice after an uncertain send.
///   ReceiverDedup: the vendor deduplicates on a key we send (the wire key).
///   None: nothing; an uncertain send waits for an operator.
///   ProbeReconcile: the vendor has no dedup key, but the mutation carries the wire key in its
///   body and the pack names a read (the check) that finds the record by it. After an uncertain
///   send the sender sends that check, and the check's finding decides what follows.
enum class GuaranteeClass : std::uint8_t { ReceiverDedup, None, ProbeReconcile, kCount };

/// What a probe-and-reconcile request does when its check finds no record.
///   Hold: wait for an operator; the request is never sent again by itself.
enum class OnAbsent : std::uint8_t { Hold, kCount };

/// Where a receiver-dedup mutation carries its wire key.
enum class KeyCarrier : std::uint8_t { Header, BodyPointer, kCount };

/// The scope in which the vendor treats a key as the same key.
enum class DedupScope : std::uint8_t { Credential, Account, Endpoint, kCount };

/// What the vendor does when the same key arrives with a different payload.
enum class SameKeyDifferentPayload : std::uint8_t {
    Refused,
    ReturnsOriginal,
    Undocumented,
    kCount
};

/// What a rule says a matching response means.
///   Delivered: the request took effect and is complete.
///   Rejected: the vendor refused it; no effect.
///   AuthFailed: the credential was refused.
///   Throttled: the vendor asked us to slow down.
///   Ambiguous: the response does not settle whether the request took effect.
///   EffectAssumed: a redirect-class response on a mutation: assume the effect happened.
///   JobStarted: the mutation started a job at the vendor and the job is not done. The reply holds
///   the job's reference. The server does not poll: the request waits for an operator.
enum class RuleOutcome : std::uint8_t {
    Delivered,
    Rejected,
    AuthFailed,
    Throttled,
    Ambiguous,
    EffectAssumed,
    JobStarted,
    kCount
};

/// Where a value is read from in a response. FirstElement reads it from the first element of a
/// list whose field equals a literal.
enum class ExtractionSource : std::uint8_t { JsonPointer, ResponseHeader, FirstElement, kCount };

/// How a response condition compares. The four ordered ones take an integer; InSet takes a set.
enum class ConditionOp : std::uint8_t {
    Equal,
    NotEqual,
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
    InSet,
    kCount
};

/// Where a vendor's request to slow down is read from.
enum class ThrottleSource : std::uint8_t { RetryAfter, kCount };

/// How a pack's declared reset header states the end of a budget window:
///   EpochSeconds: a Unix time in whole seconds.
///   DeltaSeconds: whole seconds from now.
///   HttpDate: one of the three HTTP date forms a Retry-After value may take.
enum class ResetForm : std::uint8_t { EpochSeconds, DeltaSeconds, HttpDate, kCount };

/// What a declared budget is kept for: the whole quota group, or each request definition within
/// the group.
enum class ThrottleScope : std::uint8_t { Group, Definition, kCount };

/// The place in a request a variable lands; each position has its own encoder.
enum class EncoderPosition : std::uint8_t {
    PathSegment,
    QueryValue,
    HeaderValue,
    JsonValue,
    kCount
};

enum class VariableType : std::uint8_t { String, Integer, Boolean, kCount };

/// How a variable's value is treated downstream.
enum class DataClass : std::uint8_t { Operational, Personal, kCount };

/// Where a pack's evidence for a guarantee class comes from.
enum class EvidenceSource : std::uint8_t { VendorDocumentation, RecordedTest, kCount };

/// The names of one enum's enumerators, in enumerator order.
template <class E, std::size_t N> struct NameTable {
    std::array<std::string_view, N> names;
    static_assert(N == static_cast<std::size_t>(E::kCount),
                  "one name per enumerator, no more and no fewer");
    [[nodiscard]] constexpr std::string_view operator()(E v) const noexcept {
        const auto i = static_cast<std::size_t>(v);
        return i < N ? names[i] : std::string_view{"unknown"};
    }
};

/// Stable snake_case name of an enumerator: the spelling a pack uses. "unknown" for kCount and
/// for any value outside the enum.
[[nodiscard]] constexpr std::string_view name(Effect v) noexcept {
    return NameTable<Effect, 2>{{"read", "mutation"}}(v);
}
[[nodiscard]] constexpr std::string_view name(HttpMethod v) noexcept {
    return NameTable<HttpMethod, 6>{{"get", "post", "put", "patch", "delete", "head"}}(v);
}
[[nodiscard]] constexpr std::string_view name(AuthScheme v) noexcept {
    return NameTable<AuthScheme, 5>{
        {"none", "basic", "bearer_static", "api_key_header", "oauth2_client_credentials"}}(v);
}
[[nodiscard]] constexpr std::string_view name(BodyEncoding v) noexcept {
    return NameTable<BodyEncoding, 1>{{"json"}}(v);
}
[[nodiscard]] constexpr std::string_view name(GuaranteeClass v) noexcept {
    return NameTable<GuaranteeClass, 3>{{"receiver_dedup", "none", "probe_reconcile"}}(v);
}
[[nodiscard]] constexpr std::string_view name(OnAbsent v) noexcept {
    return NameTable<OnAbsent, 1>{{"hold"}}(v);
}
[[nodiscard]] constexpr std::string_view name(KeyCarrier v) noexcept {
    return NameTable<KeyCarrier, 2>{{"header", "body_pointer"}}(v);
}
[[nodiscard]] constexpr std::string_view name(DedupScope v) noexcept {
    return NameTable<DedupScope, 3>{{"credential", "account", "endpoint"}}(v);
}
[[nodiscard]] constexpr std::string_view name(SameKeyDifferentPayload v) noexcept {
    return NameTable<SameKeyDifferentPayload, 3>{{"refused", "returns_original", "undocumented"}}(
        v);
}
[[nodiscard]] constexpr std::string_view name(RuleOutcome v) noexcept {
    return NameTable<RuleOutcome, 7>{{"delivered", "rejected", "auth_failed", "throttled",
                                      "ambiguous", "effect_assumed", "job_started"}}(v);
}
[[nodiscard]] constexpr std::string_view name(ExtractionSource v) noexcept {
    return NameTable<ExtractionSource, 3>{{"json_pointer", "response_header", "first_element"}}(v);
}
[[nodiscard]] constexpr std::string_view name(ConditionOp v) noexcept {
    return NameTable<ConditionOp, 7>{{"eq", "ne", "lt", "le", "gt", "ge", "in"}}(v);
}
[[nodiscard]] constexpr std::string_view name(ThrottleSource v) noexcept {
    return NameTable<ThrottleSource, 1>{{"retry_after"}}(v);
}
[[nodiscard]] constexpr std::string_view name(ResetForm v) noexcept {
    return NameTable<ResetForm, 3>{{"epoch_seconds", "delta_seconds", "http_date"}}(v);
}
[[nodiscard]] constexpr std::string_view name(ThrottleScope v) noexcept {
    return NameTable<ThrottleScope, 2>{{"group", "definition"}}(v);
}
[[nodiscard]] constexpr std::string_view name(EncoderPosition v) noexcept {
    return NameTable<EncoderPosition, 4>{
        {"path_segment", "query_value", "header_value", "json_value"}}(v);
}
[[nodiscard]] constexpr std::string_view name(VariableType v) noexcept {
    return NameTable<VariableType, 3>{{"string", "integer", "boolean"}}(v);
}
[[nodiscard]] constexpr std::string_view name(DataClass v) noexcept {
    return NameTable<DataClass, 2>{{"operational", "personal"}}(v);
}
[[nodiscard]] constexpr std::string_view name(EvidenceSource v) noexcept {
    return NameTable<EvidenceSource, 2>{{"vendor_documentation", "recorded_test"}}(v);
}

/// One contract row: an enumerator and the titles of the unit tests that exercise it, one that
/// shows it working and one that shows it refused. A swept enum has a table of these next to the
/// code that implements it; the seam lexical gate checks each title is a real test case.
struct ContractRow {
    std::uint8_t enumerator;
    std::string_view positive_test;
    std::string_view negative_test;
};

/// True when `rows` holds exactly one row for every enumerator of E (0 up to kCount, no gaps, no
/// repeats, nothing past kCount), every row names both tests, and every enumerator has a name.
template <class E>
    requires std::is_enum_v<E>
[[nodiscard]] constexpr bool rows_complete(std::span<const ContractRow> rows) noexcept {
    constexpr std::size_t kN = static_cast<std::size_t>(E::kCount);
    if (rows.size() != kN)
        return false;
    std::array<bool, kN> seen{};
    for (const auto& r : rows) {
        if (r.enumerator >= kN || seen[r.enumerator] || r.positive_test.empty() ||
            r.negative_test.empty() || name(static_cast<E>(r.enumerator)) == "unknown")
            return false;
        seen[r.enumerator] = true;
    }
    return true;
}

// --- bounds ------------------------------------------------------------------------------------
// The numeric bounds the validator, the renderer, the Retry-After reader and the response evaluator
// read from here. The contract doc lists these and the rest.
// Not here, as literals in outbound_request_definition.cpp: the 64-byte name length, the 20 and 5
// byte worst cases of an Integer and a Boolean in a header value, and the 100 to 599 status range.

/// Largest request body, in bytes: the serialised body template and the rendered body.
inline constexpr std::size_t kMaxRequestBodyBytes = 256 * 1024;
/// Longest value a String variable may declare as its own bound.
inline constexpr std::size_t kMaxStringVariableBytes = 4096;
/// Longest constant, in bytes: one pack-authored text in a path, query, header or body template.
/// Also the longest query name, JSON pointer text and rule string literal.
inline constexpr std::size_t kMaxConstantBytes = 256;
/// Longest header value a definition may build, at worst case.
inline constexpr std::size_t kMaxHeaderValueBytes = 4096;
inline constexpr std::size_t kMaxRulesPerDefinition = 32;
inline constexpr std::size_t kMaxVariablesPerDefinition = 32;
/// Most status codes in a definition's list of "the vendor did not process this" statuses.
inline constexpr std::size_t kMaxNotProcessed = 16;
inline constexpr std::size_t kMaxExtractionsPerDefinition = 16;
/// Most conditions in one rule's `when` and in each of a job's four condition sets, and most
/// literals in one `in` set.
inline constexpr std::size_t kMaxConditionsPerRule = 4;
inline constexpr std::size_t kMaxConditionSetLiterals = 32;
/// Longest response list a condition or a first-element extraction reads, in elements.
inline constexpr std::size_t kMaxConditionListElements = 1000;
/// Most list elements visited for one response, by all its conditions and extractions together.
inline constexpr std::size_t kMaxConditionVisits = 10'000;
/// Most lists one definition may read: with more, its longest lists could pass the visit budget.
/// For a job, its four condition sets and the rules of its poll are counted together.
inline constexpr std::size_t kMaxConditionListsPerDefinition =
    kMaxConditionVisits / kMaxConditionListElements;
/// Most path segments, query parameters or headers in one definition.
inline constexpr std::size_t kMaxTemplateEntries = 32;
/// Longest rendered request target (path, then "?" and the query when there is one), in bytes.
inline constexpr std::size_t kMaxPathAndQueryBytes = 8192;
/// A Retry-After delay longer than this is held as this (366 days).
inline constexpr std::chrono::seconds kMaxRetryAfterSaturation{366LL * 24 * 3600};
/// Longest request life a Retry-After comparison counts (72 hours): the horizon is capped here.
inline constexpr std::chrono::seconds kRetryAfterHorizonCap{72 * 3600};
/// Largest response body the evaluator parses, in bytes. The unit tests pin it equal to the
/// transport's cap (`OutboundBodyCap::StatusOnly`); this header cannot include that one.
inline constexpr std::size_t kMaxResponseBodyBytes = 1024 * 1024;
/// Longest value one extraction may keep, in bytes.
inline constexpr std::size_t kMaxExtractedBytes = 1024;
/// Shortest and longest window in which a vendor treats a repeated key as a repeat.
inline constexpr std::chrono::seconds kMinDedupWindow{1};
inline constexpr std::chrono::seconds kMaxDedupWindow{30 * 24 * 3600};
/// Shortest and longest wait between an uncertain send and the check that looks for its record.
inline constexpr std::chrono::seconds kMinProbeSettleDelay{1};
inline constexpr std::chrono::seconds kMaxProbeSettleDelay{3600};
/// Shortest and longest wait between two asks about a job, and shortest and longest total wait for
/// a job to end. The server checks and keeps these and does not act on them. A change that makes it
/// act on a job's interval, its time limit or `failed_has_no_effect` changes what a version 8 pack
/// does, so the minimum version rule (kMinOutboundRegistryVersion) judges it.
inline constexpr std::chrono::seconds kMinJobInterval{10};
inline constexpr std::chrono::seconds kMaxJobInterval{3600};
inline constexpr std::chrono::seconds kMinJobMaxWait{60};
inline constexpr std::chrono::seconds kMaxJobMaxWait{7LL * 24 * 3600};
/// Longest job reference, in bytes. The unit tests pin it equal to the store's cap on an external
/// reference (kMaxExternalRefBytes); this header cannot include that one.
inline constexpr std::size_t kMaxJobReferenceBytes = 256;

// Pack bounds (outbound_pack.hpp).
/// Largest pack document, in bytes.
inline constexpr std::size_t kMaxPackBytes = 1024 * 1024;
/// Most definitions in one pack, and in one set given to validate_definitions.
inline constexpr std::size_t kMaxDefinitionsPerPack = 64;
/// Most parts in one header value.
inline constexpr std::size_t kMaxHeaderValueParts = 16;
/// Longest evidence reference, in bytes.
inline constexpr std::size_t kMaxEvidenceReferenceBytes = 256;
/// Longest evidence note, in bytes.
inline constexpr std::size_t kMaxEvidenceNoteBytes = 1024;

// Throttle declaration bounds (outbound_pack.hpp, outbound_retry_after.hpp).
/// Longest response header name a pack's throttle declaration may name, in bytes.
inline constexpr std::size_t kMaxThrottleHeaderNameBytes = 64;
/// A declared limit or remaining count above this is held at it.
inline constexpr std::int64_t kMaxBudgetCount = 1'000'000'000;

// --- reserved headers --------------------------------------------------------------------------

/// Header names a definition may never set, compared without regard to case: framing, connection
/// management, the credential, cookies, the body's content type and encoding, method and URL
/// overrides, the proxy hop headers (Via, Forwarded, X-Original-Host, X-Real-IP), Proxy (CGI turns
/// it into HTTP_PROXY) and the API key. Any name starting "Proxy-" or "X-Forwarded-" is reserved as
/// well (see header_reserved). One exception, for a connection only: its API-key header may be
/// X-Api-Key (connection_header_allowed, outbound_request_definition.hpp).
inline constexpr std::array<std::string_view, 25> kReservedHeaders{"Host",
                                                                   "Content-Length",
                                                                   "Transfer-Encoding",
                                                                   "Connection",
                                                                   "Expect",
                                                                   "Accept-Encoding",
                                                                   "Authorization",
                                                                   "Cookie",
                                                                   "Content-Type",
                                                                   "TE",
                                                                   "Upgrade",
                                                                   "Keep-Alive",
                                                                   "Trailer",
                                                                   "X-HTTP-Method-Override",
                                                                   "Content-Encoding",
                                                                   "Via",
                                                                   "Forwarded",
                                                                   "X-Api-Key",
                                                                   "X-HTTP-Method",
                                                                   "X-Method-Override",
                                                                   "X-Original-URL",
                                                                   "X-Rewrite-URL",
                                                                   "X-Original-Host",
                                                                   "X-Real-IP",
                                                                   "Proxy"};

namespace detail {

[[nodiscard]] constexpr char ascii_lower(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

[[nodiscard]] constexpr bool ascii_iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size())
        return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (ascii_lower(a[i]) != ascii_lower(b[i]))
            return false;
    }
    return true;
}

} // namespace detail

/// A non-empty secret whose every byte is 0x21 to 0x7E (visible ASCII, no space): what a bearer
/// token or an API key may hold. The connection's credential rule (outbound_connection.hpp) and the
/// credential injector both use it.
[[nodiscard]] constexpr bool visible_ascii_secret(std::span<const std::uint8_t> secret) noexcept {
    if (secret.empty())
        return false;
    for (const auto b : secret) {
        if (b < 0x21 || b > 0x7E)
            return false;
    }
    return true;
}

/// A job reference a vendor may name and the engine may put in one path segment or one query value:
/// 1 to kMaxJobReferenceBytes bytes, each visible ASCII (0x21 to 0x7E), none of `/`, `\`, `%`, `?`
/// and `#`, not `.`, and no `..` anywhere in it, so that every reference accepted here encodes in a
/// path segment and in a query value. A reference with one of those bytes is refused, never
/// encoded.
[[nodiscard]] constexpr bool is_job_reference(std::string_view ref) noexcept {
    if (ref.empty() || ref.size() > kMaxJobReferenceBytes || ref == "." ||
        ref.find("..") != std::string_view::npos)
        return false;
    for (const char c : ref) {
        const auto b = static_cast<unsigned char>(c);
        if (b < 0x21 || b > 0x7E || c == '/' || c == '\\' || c == '%' || c == '?' || c == '#')
            return false;
    }
    return true;
}

/// True when `header` is on kReservedHeaders or starts with "Proxy-" or "X-Forwarded-", in any
/// letter case.
[[nodiscard]] constexpr bool header_reserved(std::string_view header) noexcept {
    for (const std::string_view prefix :
         {std::string_view{"Proxy-"}, std::string_view{"X-Forwarded-"}}) {
        if (header.size() >= prefix.size() &&
            detail::ascii_iequals(header.substr(0, prefix.size()), prefix))
            return true;
    }
    for (const auto reserved : kReservedHeaders) {
        if (detail::ascii_iequals(header, reserved))
            return true;
    }
    return false;
}

} // namespace yuzu::server::outbound
