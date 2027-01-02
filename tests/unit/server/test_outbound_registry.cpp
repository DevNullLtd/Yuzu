/**
 * test_outbound_registry.cpp -- PR 1.1b (outbound REST engine): the closed, versioned vocabulary
 * of outbound_registry.hpp. Every enum is closed (a fixed enumerator count), every enumerator has
 * one stable snake_case name (the spelling a pack will use), the contract-row completeness check
 * refuses an incomplete table, and the reserved-header predicate covers every reserved name in
 * any letter case plus the whole Proxy- family. Pure: no I/O, no network.
 *
 * Names are written out by hand so a rename, an added or a dropped enumerator fails here before
 * it silently changes what a pack may say.
 */
#include "outbound_registry.hpp"

#include "outbound_header_names.hpp"
#include "outbound_request.hpp" // kMaxExternalRefBytes

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <set>
#include <string>
#include <string_view>
#include <vector>

using namespace yuzu::server::outbound;

namespace {

template <class E> constexpr std::size_t count_of() {
    return static_cast<std::size_t>(E::kCount);
}

/// Checks every enumerator name against `expected` (in enumerator order): exact text, snake_case
/// alphabet, unique, and "unknown" for kCount and beyond.
template <class E> void check_names(const std::vector<std::string_view>& expected) {
    REQUIRE(expected.size() == count_of<E>());
    std::set<std::string_view> seen;
    for (std::size_t v = 0; v < count_of<E>(); ++v) {
        const auto n = name(static_cast<E>(v));
        INFO("enumerator " << v);
        CHECK(n == expected[v]);
        CHECK(!n.empty());
        CHECK(n != "unknown");
        for (const char c : n)
            CHECK(((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'));
        CHECK(seen.insert(n).second);
    }
    CHECK(name(E::kCount) == "unknown");
    CHECK(name(static_cast<E>(static_cast<std::uint8_t>(count_of<E>()) + 1)) == "unknown");
}

constexpr ContractRow kTwoRows[] = {
    {static_cast<std::uint8_t>(Effect::Read), "a positive", "a negative"},
    {static_cast<std::uint8_t>(Effect::Mutation), "a positive", "a negative"},
};

} // namespace

TEST_CASE("registry: the version is 8 and every enum is closed at its pinned size",
          "[outbound_registry]") {
    STATIC_REQUIRE(kOutboundRegistryVersion == 8);
    STATIC_REQUIRE(kMinOutboundRegistryVersion == 6);
    STATIC_REQUIRE(kConditionsRegistryVersion == 7);
    STATIC_REQUIRE(kJobsRegistryVersion == 8);
    STATIC_REQUIRE(count_of<Effect>() == 2);
    STATIC_REQUIRE(count_of<HttpMethod>() == 6);
    STATIC_REQUIRE(count_of<AuthScheme>() == 5);
    STATIC_REQUIRE(count_of<BodyEncoding>() == 1);
    STATIC_REQUIRE(count_of<GuaranteeClass>() == 3);
    STATIC_REQUIRE(count_of<OnAbsent>() == 1);
    STATIC_REQUIRE(count_of<KeyCarrier>() == 2);
    STATIC_REQUIRE(count_of<DedupScope>() == 3);
    STATIC_REQUIRE(count_of<SameKeyDifferentPayload>() == 3);
    STATIC_REQUIRE(count_of<RuleOutcome>() == 7);
    STATIC_REQUIRE(count_of<ExtractionSource>() == 3);
    STATIC_REQUIRE(count_of<ConditionOp>() == 7);
    STATIC_REQUIRE(count_of<ThrottleSource>() == 1);
    STATIC_REQUIRE(count_of<ResetForm>() == 3);
    STATIC_REQUIRE(count_of<ThrottleScope>() == 2);
    STATIC_REQUIRE(count_of<EncoderPosition>() == 4);
    STATIC_REQUIRE(count_of<VariableType>() == 3);
    STATIC_REQUIRE(count_of<DataClass>() == 2);
    STATIC_REQUIRE(count_of<EvidenceSource>() == 2);
}

TEST_CASE("registry: every enumerator has one stable snake_case name", "[outbound_registry]") {
    check_names<Effect>({"read", "mutation"});
    check_names<HttpMethod>({"get", "post", "put", "patch", "delete", "head"});
    check_names<AuthScheme>(
        {"none", "basic", "bearer_static", "api_key_header", "oauth2_client_credentials"});
    check_names<BodyEncoding>({"json"});
    check_names<GuaranteeClass>({"receiver_dedup", "none", "probe_reconcile"});
    check_names<OnAbsent>({"hold"});
    check_names<KeyCarrier>({"header", "body_pointer"});
    check_names<DedupScope>({"credential", "account", "endpoint"});
    check_names<SameKeyDifferentPayload>({"refused", "returns_original", "undocumented"});
    check_names<RuleOutcome>({"delivered", "rejected", "auth_failed", "throttled", "ambiguous",
                              "effect_assumed", "job_started"});
    check_names<ExtractionSource>({"json_pointer", "response_header", "first_element"});
    check_names<ConditionOp>({"eq", "ne", "lt", "le", "gt", "ge", "in"});
    check_names<ThrottleSource>({"retry_after"});
    check_names<ResetForm>({"epoch_seconds", "delta_seconds", "http_date"});
    check_names<ThrottleScope>({"group", "definition"});
    check_names<EncoderPosition>({"path_segment", "query_value", "header_value", "json_value"});
    check_names<VariableType>({"string", "integer", "boolean"});
    check_names<DataClass>({"operational", "personal"});
    check_names<EvidenceSource>({"vendor_documentation", "recorded_test"});
}

TEST_CASE("registry: rows_complete accepts a complete table and refuses every defect",
          "[outbound_registry]") {
    STATIC_REQUIRE(rows_complete<Effect>(kTwoRows));
    CHECK(rows_complete<Effect>(kTwoRows));

    const auto rd = static_cast<std::uint8_t>(Effect::Read);
    const auto mu = static_cast<std::uint8_t>(Effect::Mutation);
    const std::vector<std::vector<ContractRow>> bad = {
        {},                                                           // empty
        {{rd, "p", "n"}},                                             // an enumerator missing
        {{rd, "p", "n"}, {rd, "p", "n"}},                             // a duplicate, one missing
        {{rd, "p", "n"}, {mu, "p", "n"}, {mu, "p", "n"}},             // one row too many
        {{rd, "", "n"}, {mu, "p", "n"}},                              // empty positive test name
        {{rd, "p", "n"}, {mu, "p", ""}},                              // empty negative test name
        {{rd, "p", "n"}, {static_cast<std::uint8_t>(2), "p", "n"}},   // kCount is not an enumerator
        {{rd, "p", "n"}, {static_cast<std::uint8_t>(200), "p", "n"}}, // far out of range
    };
    for (std::size_t i = 0; i < bad.size(); ++i) {
        INFO("defect " << i);
        CHECK_FALSE(rows_complete<Effect>(bad[i]));
    }
    // The same table is not complete for an enum with more values.
    CHECK_FALSE(rows_complete<HttpMethod>(kTwoRows));
}

TEST_CASE("registry: header_reserved covers every reserved name, any case, and Proxy-*",
          "[outbound_registry]") {
    STATIC_REQUIRE(kReservedHeaders.size() == 25);
    std::set<std::string> lowered;
    for (const auto h : kReservedHeaders) {
        std::string lower(h);
        for (auto& c : lower)
            c = static_cast<char>((c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c);
        CHECK(lowered.insert(lower).second); // no duplicate entry
        std::string upper(h);
        for (auto& c : upper)
            c = static_cast<char>((c >= 'a' && c <= 'z') ? c - ('a' - 'A') : c);
        INFO(h);
        CHECK(header_reserved(h));
        CHECK(header_reserved(lower));
        CHECK(header_reserved(upper));
    }
    // The six names the transport refuses, by their own spelling, are all reserved here.
    for (const std::string_view h :
         {"Host", "Content-Length", "Transfer-Encoding", "Connection", "Expect", "Accept-Encoding"})
        CHECK(header_reserved(h));
    // The two set by the engine itself, and the rest of the list.
    for (const std::string_view h :
         {"Authorization", "Cookie", "Content-Type", "TE", "Upgrade", "Keep-Alive", "Trailer"})
        CHECK(header_reserved(h));
    // The five added by the owner ruling of 2026-12-14, by their own spelling and in mixed case.
    for (const std::string_view h :
         {"X-HTTP-Method-Override", "Content-Encoding", "Via", "Forwarded", "X-Api-Key",
          "x-http-method-override", "X-Http-Method-Override", "cOnTeNt-EnCoDiNg", "vIa",
          "FORWARDED", "forwarded", "x-API-key", "X-API-KEY"})
        CHECK(header_reserved(h));
    // The whole Proxy- family, in any case, including a bare prefix.
    for (const std::string_view h :
         {"Proxy-Authorization", "proxy-authenticate", "PROXY-X", "Proxy-", "Proxy-Foo"})
        CHECK(header_reserved(h));
    // Near misses and ordinary names are not reserved.
    for (const std::string_view h : {"",
                                     "X-Request-Id",
                                     "Accept",
                                     "Hostess",
                                     "Host2",
                                     "Content-Typ",
                                     "Content-Types",
                                     "X-Forward",
                                     "Proxies",
                                     "XProxy-Foo",
                                     "Tea",
                                     "T",
                                     "Vial",
                                     "Forward",
                                     "Forwarded-For",
                                     "X-Api-Keys",
                                     "X-Api-Key2",
                                     "Content-Encodings",
                                     "X-Original",
                                     "X-HTTP-Method-Overrides",
                                     "X-Forwardedfor",
                                     "X-Real-IPs",
                                     "X_Forwarded_Host"})
        CHECK_FALSE(header_reserved(h));
}

TEST_CASE("registry: header_reserved covers every override and hop name", "[outbound_registry]") {
    for (const auto h : yuzu::test::kOverrideAndHopHeaders) {
        INFO(h);
        CHECK(header_reserved(h));
        CHECK(header_reserved(yuzu::test::header_in_case(h, false)));
        CHECK(header_reserved(yuzu::test::header_in_case(h, true)));
    }
    // The X-Forwarded- prefix covers a member nobody listed, and a bare prefix.
    for (const std::string_view h : {"X-Forwarded-", "x-forwarded-anything"})
        CHECK(header_reserved(h));
}

TEST_CASE("registry: bounds are the pinned numbers", "[outbound_registry]") {
    // Added in PR 1.2 (registry version 4): the pack bounds.
    STATIC_REQUIRE(kMaxPackBytes == 1024 * 1024);
    STATIC_REQUIRE(kMaxDefinitionsPerPack == 64);
    STATIC_REQUIRE(kMaxHeaderValueParts == 16);
    STATIC_REQUIRE(kMaxEvidenceReferenceBytes == 256);
    STATIC_REQUIRE(kMaxEvidenceNoteBytes == 1024);
    STATIC_REQUIRE(kMaxRequestBodyBytes == 256 * 1024);
    STATIC_REQUIRE(kMaxStringVariableBytes == 4096);
    STATIC_REQUIRE(kMaxConstantBytes == 256);
    STATIC_REQUIRE(kMaxHeaderValueBytes == 4096);
    STATIC_REQUIRE(kMaxRulesPerDefinition == 32);
    STATIC_REQUIRE(kMaxVariablesPerDefinition == 32);
    STATIC_REQUIRE(kMaxNotProcessed == 16);
    STATIC_REQUIRE(kMaxExtractionsPerDefinition == 16);
    STATIC_REQUIRE(kMaxTemplateEntries == 32);
    // Added in PR 1.1c-1 (registry version 2): rendered path and query, and the Retry-After bounds.
    STATIC_REQUIRE(kMaxPathAndQueryBytes == 8192);
    STATIC_REQUIRE(kMaxRetryAfterSaturation == std::chrono::seconds{366LL * 24 * 3600});
    STATIC_REQUIRE(kRetryAfterHorizonCap == std::chrono::seconds{72 * 3600});
    // Added in PR 1.1c-2 (registry version 3): the response body the evaluator parses, and one
    // extracted value.
    STATIC_REQUIRE(kMaxResponseBodyBytes == 1024 * 1024);
    STATIC_REQUIRE(kMaxExtractedBytes == 1024);
    STATIC_REQUIRE(kMinDedupWindow == std::chrono::seconds{1});
    STATIC_REQUIRE(kMaxDedupWindow == std::chrono::seconds{30 * 24 * 3600});
    // Registry version 5 includes the throttle declaration bounds.
    STATIC_REQUIRE(kMaxThrottleHeaderNameBytes == 64);
    STATIC_REQUIRE(kMaxBudgetCount == 1'000'000'000);
    // Registry version 6 includes the probe settle delay bounds.
    STATIC_REQUIRE(kMinProbeSettleDelay == std::chrono::seconds{1});
    STATIC_REQUIRE(kMaxProbeSettleDelay == std::chrono::seconds{3600});
    STATIC_REQUIRE(kMinProbeSettleDelay < kMaxProbeSettleDelay);
    // Registry version 7 includes the condition bounds.
    STATIC_REQUIRE(kMaxConditionsPerRule == 4);
    STATIC_REQUIRE(kMaxConditionSetLiterals == 32);
    STATIC_REQUIRE(kMaxConditionListElements == 1'000);
    STATIC_REQUIRE(kMaxConditionVisits == 10'000);
    STATIC_REQUIRE(kMaxConditionListsPerDefinition == 10);
    STATIC_REQUIRE(kMaxConditionListsPerDefinition * kMaxConditionListElements ==
                   kMaxConditionVisits);
}

TEST_CASE("registry: the job bounds are the pinned numbers", "[outbound_registry]") {
    // Registry version 8 includes the job bounds.
    STATIC_REQUIRE(kMinJobInterval == std::chrono::seconds{10});
    STATIC_REQUIRE(kMaxJobInterval == std::chrono::seconds{3600});
    STATIC_REQUIRE(kMinJobMaxWait == std::chrono::seconds{60});
    STATIC_REQUIRE(kMaxJobMaxWait == std::chrono::seconds{7LL * 24 * 3600});
    STATIC_REQUIRE(kMinJobInterval < kMaxJobInterval);
    STATIC_REQUIRE(kMinJobMaxWait < kMaxJobMaxWait);
    // The longest interval is longer than the shortest total wait: the validator relates the two.
    STATIC_REQUIRE(kMaxJobInterval > kMinJobMaxWait);
    STATIC_REQUIRE(kMaxJobReferenceBytes == 256);
    // The server keeps no job reference; the cap equals the one on an external reference, so a
    // reference a pack reads is never longer than one an operator may record.
    STATIC_REQUIRE(kMaxJobReferenceBytes == kMaxExternalRefBytes);
}

TEST_CASE("registry: is_job_reference accepts a plain reference and refuses every other byte",
          "[outbound_registry]") {
    for (const std::string_view ok :
         {"a", "J-1", "job_0001", "3f2a9c10-77aa-4b1e-9c00-5e5e5e5e5e5e", "A.b", ".a", "a.",
          "a.b.c", ".a.", "~", "!", "x:y", "a+b=c"}) {
        INFO(ok);
        CHECK(is_job_reference(ok));
    }
    // Empty, the two names that are a dot segment on their own, and any value with two dots in a
    // row, wherever they stand: every reference accepted encodes in a path segment and a query
    // value.
    for (const std::string_view bad :
         {"", ".", "..", "..a", "a..", "a..b", "...", "....", "a...b", "..a..", "a/..", "../a"}) {
        INFO(bad);
        CHECK_FALSE(is_job_reference(bad));
    }
    // Every byte that is not visible ASCII, and each of the five that are refused by name. A single
    // such byte anywhere (first, middle, last) refuses the reference.
    for (int b = 0; b < 256; ++b) {
        const char c = static_cast<char>(b);
        const bool allowed =
            b >= 0x21 && b <= 0x7E && c != '/' && c != '\\' && c != '%' && c != '?' && c != '#';
        INFO("byte " << b);
        const std::string alone(1, c);
        CHECK(is_job_reference(alone) == (allowed && c != '.')); // "." alone is a dot segment
        CHECK(is_job_reference("a" + alone + "b") == allowed);
        CHECK(is_job_reference(alone + "b") == allowed);
        CHECK(is_job_reference("a" + alone) == allowed);
    }
    for (const std::string_view bad : {"a b", " a", "a ", "a/b", "a\\b", "a%2Fb", "a?b=1", "a#f",
                                       "a\tb", "a\nb", "a\x7f", "caf\xc3\xa9"}) {
        INFO(bad);
        CHECK_FALSE(is_job_reference(bad));
    }
}

TEST_CASE("registry: is_job_reference holds the length bound on both sides",
          "[outbound_registry]") {
    CHECK(is_job_reference(std::string(kMaxJobReferenceBytes - 1, 'a')));
    CHECK(is_job_reference(std::string(kMaxJobReferenceBytes, 'a')));
    CHECK_FALSE(is_job_reference(std::string(kMaxJobReferenceBytes + 1, 'a')));
    CHECK_FALSE(is_job_reference(std::string(kMaxJobReferenceBytes, 'a') + "/"));
    STATIC_REQUIRE(is_job_reference("job-1"));
    STATIC_REQUIRE_FALSE(is_job_reference("job/1"));
    STATIC_REQUIRE_FALSE(is_job_reference("job..1"));
}
