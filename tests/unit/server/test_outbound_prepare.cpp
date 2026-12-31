/**
 * test_outbound_prepare.cpp -- PR 1.1c-2 (outbound REST engine): the adapter between the engine
 * and the outbound transport, outbound_prepare.hpp. to_prepared_request() makes the transport's
 * request from a rendered one; classify_send_result() makes the engine's verdict from the
 * transport's result. Each case below is a request that must not be built, or a transport result
 * that must not be read as more than it says (a send that may have reached the vendor read as "no
 * effect", a result that disagrees with itself read as a success). Two end-to-end cases send a
 * rendered request to the fake vendor fixture over loopback; the second also reads the answer back
 * through the evaluator.
 *
 * Loopback only (127.0.0.1, a fixed lookup); no PostgreSQL. Linux, like the server (ADR-0035).
 * Expected values are written out by hand, never derived from the code under test.
 */
#include "outbound_prepare.hpp"

#include "outbound_credential_injection.hpp"
#include "outbound_http_client.hpp" // OutboundBodyCap, for the cap tie
#include "outbound_test_support.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::server::outbound;
using namespace std::chrono_literals;
namespace tst = yuzu::test::outbound;
namespace fv = yuzu::test::fake_vendor;
using nlohmann::json;
using namespace std::string_literals;
using Out = ContractOutcome;
using Reason = OutcomeReason;

namespace {

PackPointer ptr(std::string_view text) {
    auto p = parse_pack_pointer(text);
    REQUIRE(p.has_value());
    return *p;
}

VariableSpec string_var(std::string name) {
    VariableSpec v;
    v.name = std::move(name);
    v.type = VariableType::String;
    v.max_len = 64;
    return v;
}

/// POST /items/{item}?mode=strict, a header, a JSON body; 2xx is delivered; the vendor's id is the
/// reference and its Location header is kept.
RequestDefinition create_item() {
    RequestDefinition d;
    d.id = "create_item";
    d.effect = Effect::Mutation;
    d.method = HttpMethod::Post;
    d.path_segments = {Constant{"items"}, VariableRef{"item"}};
    d.query = {QueryParam{"mode", Constant{"strict"}}};
    d.headers = {HeaderTemplate{"X-Request-Id", {Constant{"req-"}, VariableRef{"item"}}}};
    d.body_template = json::parse(R"({"name":{"$var":"item"},"kind":"fixed","n":3})");
    d.variables = {string_var("item")};
    d.rules = {OutcomeRule{200, 299, std::nullopt, std::nullopt, RuleOutcome::Delivered},
               OutcomeRule{429, 429, std::nullopt, std::nullopt, RuleOutcome::Throttled}};
    ExtractionSpec id;
    id.name = "id";
    id.source = ExtractionSource::JsonPointer;
    id.pointer = ptr("/id");
    id.is_reference = true;
    ExtractionSpec where;
    where.name = "where";
    where.source = ExtractionSource::ResponseHeader;
    where.header = "Location";
    d.extraction = {id, where};
    d.guarantee = NoGuaranteeDecl{};
    const auto fault = validate_definition(d);
    INFO("fixture fault at " << (fault ? fault->where : ""));
    REQUIRE_FALSE(fault.has_value());
    return d;
}

RequestDefinition get_item() {
    RequestDefinition d;
    d.id = "get_item";
    d.effect = Effect::Read;
    d.method = HttpMethod::Get;
    d.path_segments = {Constant{"items"}};
    REQUIRE_FALSE(validate_definition(d).has_value());
    return d;
}

EvalContext ctx() {
    const std::chrono::system_clock::time_point now{std::chrono::seconds{1'000'000'000}};
    return EvalContext{now, now + std::chrono::hours{1}};
}

RenderedRequest rendered(HttpMethod m = HttpMethod::Post) {
    RenderedRequest r;
    r.method = m;
    r.path_and_query = "/api/v1/items/a%20b?mode=strict";
    r.headers = {{"X-Request-Id", "req-a b"}, {"X-Other", "1"}};
    r.body = R"({"kind":"fixed","n":3,"name":"a b"})";
    r.content_type = "application/json";
    r.auth = AuthInjection{AuthScheme::ApiKeyHeader, "X-Service-Key"};
    return r;
}

std::string lower(std::string s) {
    std::ranges::transform(s, s.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

/// The value of the first header line named `name` (compared ignoring case) in a request head,
/// exactly as it was sent; nullopt when there is none.
std::optional<std::string> header_value(const std::string& head, std::string_view name) {
    std::size_t end = head.find("\r\n");
    while (end != std::string::npos) {
        const std::size_t start = end + 2;
        end = head.find("\r\n", start);
        if (end == std::string::npos || end == start)
            break;
        const std::string_view line{head.data() + start, end - start};
        const auto colon = line.find(':');
        if (colon == std::string_view::npos ||
            lower(std::string{line.substr(0, colon)}) != lower(std::string{name}))
            continue;
        auto value = line.substr(colon + 1);
        if (!value.empty() && value.front() == ' ')
            value.remove_prefix(1);
        return std::string{value};
    }
    return std::nullopt;
}

} // namespace

TEST_CASE("T-0.2c the response cap constant equals OutboundBodyCap::StatusOnly",
          "[outbound_prepare]") {
    STATIC_REQUIRE(kMaxResponseBodyBytes ==
                   static_cast<std::size_t>(yuzu::server::OutboundBodyCap::StatusOnly));
    STATIC_REQUIRE(kMaxResponseBodyBytes == std::size_t{1024} * 1024);
}

TEST_CASE("T-0.2b to_prepared_request: url, upper-case method, headers, body, content_type, "
          "policy, auth carried",
          "[outbound_prepare]") {
    const std::pair<HttpMethod, const char*> methods[] = {
        {HttpMethod::Get, "GET"},     {HttpMethod::Post, "POST"},     {HttpMethod::Put, "PUT"},
        {HttpMethod::Patch, "PATCH"}, {HttpMethod::Delete, "DELETE"}, {HttpMethod::Head, "HEAD"},
    };
    static_assert(std::size(methods) == static_cast<std::size_t>(HttpMethod::kCount));
    for (const auto& [m, name] : methods) {
        auto r = to_prepared_request(rendered(m), "https", "host.example:8443",
                                     yuzu::server::DestinationPolicy::legacy_delivery());
        INFO(name);
        REQUIRE(r.has_value());
        CHECK(r->request.method == name);
    }
    auto r = to_prepared_request(rendered(), "https", "host.example:8443",
                                 yuzu::server::DestinationPolicy::legacy_delivery());
    REQUIRE(r.has_value());
    // The url is scheme, "://", host and port, then the rendered target exactly as it is.
    CHECK(r->request.url == "https://host.example:8443/api/v1/items/a%20b?mode=strict");
    CHECK(r->request.method == "POST");
    const std::vector<std::pair<std::string, std::string>> headers = {{"X-Request-Id", "req-a b"},
                                                                      {"X-Other", "1"}};
    CHECK(r->request.headers == headers);
    CHECK(r->request.body == R"({"kind":"fixed","n":3,"name":"a b"})");
    CHECK(r->request.content_type == "application/json");
    CHECK(r->request.policy.tier() == yuzu::server::DestinationPolicy::AddressTier::LegacyDelivery);
    // The auth record rides beside the request; the request holds no credential.
    CHECK(r->auth.scheme == AuthScheme::ApiKeyHeader);
    CHECK(r->auth.header_name == "X-Service-Key");
    for (const auto& h : r->request.headers)
        CHECK(lower(h.first) != "x-service-key");
    // http, an IPv4 address with a port, an IPv6 literal, a bare name.
    for (const char* hp : {"127.0.0.1:8080", "[::1]:8080", "host.example", "h"}) {
        auto ok = to_prepared_request(rendered(), "http", hp,
                                      yuzu::server::DestinationPolicy::legacy_delivery());
        INFO(hp);
        REQUIRE(ok.has_value());
        CHECK(ok->request.url == "http://"s + hp + "/api/v1/items/a%20b?mode=strict");
    }
}

TEST_CASE("T-0.2b to_prepared_request faults: scheme, host_port, method", "[outbound_prepare]") {
    const auto policy = yuzu::server::DestinationPolicy::legacy_delivery();
    const auto refuse = [&](RenderedRequest r, std::string_view scheme, std::string_view hp,
                            PrepareFault want) {
        const auto before = r;
        const auto res = to_prepared_request(std::move(r), scheme, hp, policy);
        INFO(scheme << " " << hp);
        REQUIRE_FALSE(res.has_value());
        CHECK(res.error() == want);
        // Nothing was moved out of the input: reading `r` after the call is the point of the check.
        // NOLINTBEGIN(bugprone-use-after-move)
        CHECK(r.path_and_query == before.path_and_query);
        CHECK(r.headers == before.headers);
        CHECK(r.body == before.body);
        CHECK(r.content_type == before.content_type);
        CHECK(r.auth.header_name == before.auth.header_name);
        // NOLINTEND(bugprone-use-after-move)
    };
    for (const auto bad : {HttpMethod::kCount, static_cast<HttpMethod>(99)})
        refuse(rendered(bad), "https", "host.example", PrepareFault::BadMethod);
    for (const char* scheme :
         {"", "HTTP", "Https", "ftp", "http ", " http", "https:", "httpss", "ws", "http://"})
        refuse(rendered(), scheme, "host.example", PrepareFault::BadScheme);
    for (const char* hp : {"", "a b", "a/b", "/a", "a?b", "a#b", "u@h", "u:p@h", "a\\b", "a\tb",
                           "a\r\nb", "a\x7F", "a\x01", "h\xC3\xA9", "\xFF", " h", "h ", "h/"})
        refuse(rendered(), "https", hp, PrepareFault::BadHostPort);
    // The order: method, then scheme, then host and port.
    refuse(rendered(HttpMethod::kCount), "ftp", "a b", PrepareFault::BadMethod);
    refuse(rendered(), "ftp", "a b", PrepareFault::BadScheme);
}

namespace {

struct ReasonRow {
    Reason reason;
    SendOutcome outcome;
    Out mutation; ///< what a mutation reads it as (Definite rows: see the response)
};

/// Every OutcomeReason with the outcome it implies and what a mutation makes of it, by hand.
const ReasonRow kReasons[] = {
    {Reason::InvalidRequest, SendOutcome::NotSent, Out::NoEffect},
    {Reason::DestinationRefused, SendOutcome::NotSent, Out::NoEffect},
    {Reason::DestinationUnresolved, SendOutcome::NotSent, Out::NoEffect},
    {Reason::DestinationResolverBusy, SendOutcome::NotSent, Out::NoEffect},
    {Reason::DeadlineBeforeConnect, SendOutcome::NotSent, Out::NoEffect},
    {Reason::LocalResourceUnavailable, SendOutcome::NotSent, Out::NoEffect},
    {Reason::PreWriteError, SendOutcome::NotSent, Out::NoEffect},
    {Reason::DeadlineDuringConnect, SendOutcome::NotSent, Out::NoEffect},
    {Reason::FinalBeforeBody, SendOutcome::Ambiguous, Out::Ambiguous},
    {Reason::FinalMidBody, SendOutcome::Ambiguous, Out::Ambiguous},
    {Reason::FinalAckUnsampled, SendOutcome::Ambiguous, Out::Ambiguous},
    {Reason::ReconnectRefused, SendOutcome::Ambiguous, Out::Ambiguous},
    {Reason::DeadlineExceeded, SendOutcome::Ambiguous, Out::Ambiguous},
    {Reason::ErrorAfterHeaderWriter, SendOutcome::Ambiguous, Out::Ambiguous},
    {Reason::ErrorNotAllowListed, SendOutcome::Ambiguous, Out::Ambiguous},
    {Reason::ExceptionDuringSend, SendOutcome::Ambiguous, Out::Ambiguous},
    {Reason::SuccessOverCap, SendOutcome::EffectAssumed, Out::EffectAssumed},
    {Reason::SuccessTruncated, SendOutcome::EffectAssumed, Out::EffectAssumed},
    {Reason::SuccessBodyReadFailed, SendOutcome::EffectAssumed, Out::EffectAssumed},
    {Reason::SuccessDeadline, SendOutcome::EffectAssumed, Out::EffectAssumed},
    {Reason::SuccessBodyEncoded, SendOutcome::EffectAssumed, Out::EffectAssumed},
    {Reason::Complete, SendOutcome::Definite, Out::Delivered}, // a 200 and the rule says so
};

SendResult result_of(const ReasonRow& row) {
    SendResult r;
    r.core.reason = row.reason;
    r.core.outcome = row.outcome;
    r.core.status = 200;
    r.core.response_headers = {{"Retry-After", "30"}, {"Location", "/items/x"}};
    r.core.response_body = R"({"id":"abc"})";
    return r;
}

} // namespace

TEST_CASE("T-0.2a classify_send_result: mapping table, mutation and read, over every "
          "OutcomeReason",
          "[outbound_prepare]") {
    static_assert(std::size(kReasons) == kOutcomeReasonCount);
    const auto m = create_item();
    const auto rd = get_item();
    for (const auto& row : kReasons) {
        const auto result = result_of(row);
        INFO(reason_name(row.reason));
        // A mutation.
        const auto v = classify_send_result(m, result, ctx());
        CHECK(v.transport_reason == row.reason);
        CHECK(v.verdict.evaluation.outcome == row.mutation);
        CHECK_FALSE(v.verdict.evaluation.undecidable);
        if (row.outcome == SendOutcome::Definite) {
            // The evaluator ran: a 200, the rule decided, the reference and the header were read,
            // and the Retry-After fact is there.
            CHECK(v.verdict.evaluation.by_rule);
            CHECK(v.verdict.extracted.reference == std::optional<std::string>{"abc"});
            REQUIRE(v.verdict.extracted.values.size() == 1);
            CHECK(v.verdict.extracted.values[0] ==
                  std::pair<std::string, std::string>{"where", "/items/x"});
            REQUIRE(v.verdict.evaluation.retry_after.has_value());
            CHECK(v.verdict.evaluation.retry_after->delay == 30s);
        } else {
            // Not a complete response: no rule, no Retry-After fact, no extracted value, even
            // though the result holds headers and a body.
            CHECK_FALSE(v.verdict.evaluation.by_rule);
            CHECK_FALSE(v.verdict.evaluation.rule_index.has_value());
            CHECK_FALSE(v.verdict.evaluation.retry_after.has_value());
            CHECK_FALSE(v.verdict.extracted.reference.has_value());
            CHECK(v.verdict.extracted.values.empty());
            CHECK(v.verdict.extracted.faults.empty());
        }
        // A read: the evaluator for a complete response, ReadFailed for everything else.
        const auto r = classify_send_result(rd, result, ctx());
        CHECK(r.transport_reason == row.reason);
        CHECK(r.verdict.evaluation.outcome ==
              (row.outcome == SendOutcome::Definite ? Out::Delivered : Out::ReadFailed));
        CHECK_FALSE(r.verdict.evaluation.undecidable);
        CHECK(r.verdict.extracted.reference == std::nullopt);
    }
    // A complete response reads as the response says: a mutation's 429 is Throttled by rule, a 500
    // is Ambiguous, a 404 is Rejected.
    const auto with_status = [&](int status) {
        auto r = result_of(kReasons[std::size(kReasons) - 1]);
        r.core.status = status;
        return classify_send_result(m, r, ctx()).verdict.evaluation;
    };
    CHECK(with_status(429).outcome == Out::Throttled);
    CHECK(with_status(500).outcome == Out::Ambiguous);
    CHECK(with_status(404).outcome == Out::Rejected);
    // The body the transport dropped (not identity) is unusable, not parsed.
    auto dropped = result_of(kReasons[std::size(kReasons) - 1]);
    dropped.core.body_not_identity = true;
    dropped.core.response_body.clear();
    const auto d = classify_send_result(m, dropped, ctx());
    // The status-only rule needs no body and decides; the reference needs it, so it is a fault
    // and the success becomes an assumed effect (the Location header alone is not the reference).
    CHECK(d.verdict.evaluation.by_rule);
    CHECK(d.verdict.evaluation.outcome == Out::EffectAssumed);
    REQUIRE(d.verdict.extracted.faults.size() == 1);
    CHECK(d.verdict.extracted.faults[0] ==
          std::pair<std::string, ExtractFault>{"id", ExtractFault::Absent});
    CHECK_FALSE(d.verdict.extracted.reference.has_value());
}

TEST_CASE("T-0.2a an inconsistent outcome and reason fails closed", "[outbound_prepare]") {
    // Each pair disagrees with outcome_of(reason): written out, not derived.
    const std::pair<SendOutcome, Reason> pairs[] = {
        {SendOutcome::Definite, Reason::InvalidRequest},
        {SendOutcome::Definite, Reason::FinalMidBody},
        {SendOutcome::Definite, Reason::SuccessTruncated},
        {SendOutcome::NotSent, Reason::Complete},
        {SendOutcome::NotSent, Reason::FinalBeforeBody},
        {SendOutcome::Ambiguous, Reason::Complete},
        {SendOutcome::Ambiguous, Reason::InvalidRequest},
        {SendOutcome::EffectAssumed, Reason::Complete},
        {SendOutcome::EffectAssumed, Reason::DeadlineExceeded},
        {static_cast<SendOutcome>(9), Reason::Complete},
        {static_cast<SendOutcome>(9), Reason::InvalidRequest},
    };
    const auto m = create_item();
    const auto rd = get_item();
    for (const auto& [outcome, reason] : pairs) {
        SendResult r;
        r.core.outcome = outcome;
        r.core.reason = reason;
        r.core.status = 200; // a 200 the rule would deliver, were the result believed
        r.core.response_headers = {{"Location", "/items/x"}};
        r.core.response_body = R"({"id":"abc"})";
        INFO(reason_name(reason));
        const auto v = classify_send_result(m, r, ctx());
        CHECK(v.verdict.evaluation.outcome == Out::Ambiguous);
        CHECK(v.verdict.evaluation.undecidable);
        CHECK_FALSE(v.verdict.evaluation.by_rule);
        CHECK_FALSE(v.verdict.extracted.reference.has_value());
        CHECK(v.transport_reason == reason);
        const auto rv = classify_send_result(rd, r, ctx());
        CHECK(rv.verdict.evaluation.outcome == Out::ReadFailed);
        CHECK(rv.verdict.evaluation.undecidable);
    }
    // A definition whose effect is outside the enum: Ambiguous and undecidable, whatever the result
    // says.
    auto odd = create_item();
    odd.effect = Effect::kCount;
    for (const auto& row : kReasons) {
        const auto v = classify_send_result(odd, result_of(row), ctx());
        CHECK(v.verdict.evaluation.outcome == Out::Ambiguous);
        CHECK(v.verdict.evaluation.undecidable);
    }
}

TEST_CASE("T-0.2a classify_send_result reads a definition the validator refuses as undecidable",
          "[outbound_prepare]") {
    // classify_send_result sends a Definite result through evaluate_response, which validates the
    // definition itself (G8-B1..B3). A not-processed status of 500 would read a 500 as "it did not
    // happen", and an assumed effect at 404 would read a refusal as "done": neither may stand.
    auto np = create_item();
    np.rules = {};
    np.not_processed = {500};
    REQUIRE(validate_definition(np).has_value());
    auto assumed = create_item();
    assumed.rules = {OutcomeRule{404, 404, std::nullopt, std::nullopt, RuleOutcome::EffectAssumed}};
    REQUIRE(validate_definition(assumed).has_value());
    // The same {500} list on create_item(), which delivers a 200 and extracts a reference and a
    // header: the response is a 200 the rule would deliver, and nothing is extracted.
    auto extracting = create_item();
    extracting.not_processed = {500};
    REQUIRE(validate_definition(extracting).has_value());
    for (const auto* def : {&np, &assumed, &extracting}) {
        SendResult r;
        r.core.outcome = SendOutcome::Definite;
        r.core.reason = Reason::Complete;
        r.core.status = def == &np ? 500 : def == &assumed ? 404 : 200;
        r.core.response_headers = {{"Location", "/items/x"}};
        r.core.response_body = R"({"id":"abc"})";
        const auto v = classify_send_result(*def, r, ctx());
        CHECK(v.verdict.evaluation.outcome == Out::Ambiguous);
        CHECK(v.verdict.evaluation.undecidable);
        CHECK_FALSE(v.verdict.evaluation.by_rule);
        CHECK_FALSE(v.verdict.extracted.reference.has_value());
        CHECK(v.verdict.extracted.values.empty());
        CHECK(v.verdict.extracted.faults.empty());
    }
}

namespace {

/// create_item() that only starts a job: a 202 starts one whose reference sits at /job/id, a 200 or
/// 201 is delivered at once. The job's poll is the read `check_job`.
RequestDefinition start_job() {
    auto d = create_item();
    d.id = "start_job";
    d.rules = {OutcomeRule{200, 201, std::nullopt, std::nullopt, RuleOutcome::Delivered},
               OutcomeRule{202, 202, std::nullopt, std::nullopt, RuleOutcome::JobStarted}};
    const auto state_is = [](std::string value) {
        Condition c;
        c.pointer = ptr("/state");
        c.op = ConditionOp::Equal;
        c.values = {std::move(value)};
        return std::vector<Condition>{std::move(c)};
    };
    JobDecl job;
    job.reference = ptr("/job/id");
    job.poll = "check_job";
    job.interval = 30s;
    job.max_wait = 1h;
    job.succeeded = state_is("done");
    job.failed = state_is("failed");
    job.running = state_is("running");
    d.job = std::move(job);
    const auto fault = validate_definition(d);
    INFO("fixture fault at " << (fault ? fault->where : ""));
    REQUIRE_FALSE(fault.has_value());
    return d;
}

SendResult job_answer(int status, const std::string& body) {
    SendResult r;
    r.core.outcome = SendOutcome::Definite;
    r.core.reason = Reason::Complete;
    r.core.status = status;
    r.core.response_headers = {{"Retry-After", "30"}};
    r.core.response_body = body;
    return r;
}

} // namespace

TEST_CASE("T-JOB classify_send_result: a definition with a job never assumes an effect",
          "[outbound_prepare]") {
    const auto job = start_job();
    const auto plain = create_item();
    for (const auto& row : kReasons) {
        const auto result = result_of(row);
        INFO(reason_name(row.reason));
        const auto v = classify_send_result(job, result, ctx());
        // By hand: nothing reached the vendor, or an unclear send, or a 2xx that did not finish
        // (which a plain mutation reads as an assumed effect), or a complete 200 that delivers.
        Out want = Out::Delivered;
        switch (row.outcome) {
        case SendOutcome::NotSent:
            want = Out::NoEffect;
            break;
        case SendOutcome::Ambiguous:
        case SendOutcome::EffectAssumed:
            want = Out::Ambiguous;
            break;
        case SendOutcome::Definite:
            want = Out::Delivered;
            break;
        }
        CHECK(v.verdict.evaluation.outcome == want);
        CHECK_FALSE(v.verdict.job.has_value());
        // The plain definition reads the same transport result as before: assumed.
        if (row.outcome == SendOutcome::EffectAssumed)
            CHECK(classify_send_result(plain, result, ctx()).verdict.evaluation.outcome ==
                  Out::EffectAssumed);
    }
}

TEST_CASE("T-JOB classify_send_result: a 202 starts a job, and a success no rule read is unclear",
          "[outbound_prepare]") {
    const auto job = start_job();
    // A 202 with a readable reference: a started job, its reference kept, the Retry-After fact
    // read.
    const auto started =
        classify_send_result(job, job_answer(202, R"({"job":{"id":"job-17"}})"), ctx());
    CHECK(started.verdict.evaluation.outcome == Out::JobStarted);
    CHECK(started.verdict.evaluation.by_rule);
    CHECK_FALSE(started.verdict.evaluation.undecidable);
    REQUIRE(started.verdict.job.has_value());
    CHECK(started.verdict.job->reference == std::optional<std::string>{"job-17"});
    REQUIRE(started.verdict.evaluation.retry_after.has_value());
    CHECK(started.verdict.evaluation.retry_after->delay == 30s);
    // A 202 whose reference cannot be read, or is not a job reference, is unclear and has no
    // reference.
    for (const char* body : {"{}", R"({"job":{"id":""}})", R"({"job":{"id":"a/b"}})", ""}) {
        INFO(body);
        const auto v = classify_send_result(job, job_answer(202, body), ctx());
        CHECK(v.verdict.evaluation.outcome == Out::Ambiguous);
        CHECK(v.verdict.evaluation.undecidable);
        REQUIRE(v.verdict.job.has_value());
        CHECK_FALSE(v.verdict.job->reference.has_value());
    }
    // A 200 whose own reference cannot be read, and a success no rule covers, are unclear where a
    // plain mutation assumes the effect.
    const auto no_ref = classify_send_result(job, job_answer(200, "{}"), ctx());
    CHECK(no_ref.verdict.evaluation.outcome == Out::Ambiguous);
    const auto unmatched = classify_send_result(job, job_answer(204, ""), ctx());
    CHECK(unmatched.verdict.evaluation.outcome == Out::Ambiguous);
    CHECK_FALSE(unmatched.verdict.job.has_value());
    CHECK(classify_send_result(create_item(), job_answer(204, ""), ctx())
              .verdict.evaluation.outcome == Out::EffectAssumed);
}

namespace {

constexpr const char* kProbeKey = "0123456789abcdef0123456789abcdef";

/// GET /items?filter=<field>=<key>: the check of a class C mutation, with the reference read from
/// the one row.
RequestDefinition find_item() {
    RequestDefinition d;
    d.id = "find_item";
    d.effect = Effect::Read;
    d.method = HttpMethod::Get;
    d.path_segments = {Constant{"items"}};
    d.query = {QueryParam{"filter", KeyFilter{"ref"}}};
    d.matches = ProbeMatch{ptr("/result"), ptr("/ref"), ptr("/id")};
    const auto fault = validate_definition(d);
    INFO("fixture fault at " << (fault ? fault->where : ""));
    REQUIRE_FALSE(fault.has_value());
    return d;
}

SendResult probe_answer(const std::string& body, int status = 200) {
    SendResult r;
    r.core.outcome = SendOutcome::Definite;
    r.core.reason = Reason::Complete;
    r.core.status = status;
    r.core.response_headers = {{"Retry-After", "30"}};
    r.core.response_body = body;
    return r;
}

std::string probe_rows(const std::string& elements) {
    return R"({"result":[)" + elements + "]}";
}

std::string probe_element(const std::string& id = "rec-1") {
    return R"({"ref":")" + std::string{kProbeKey} + R"(","id":")" + id + R"("})";
}

} // namespace

TEST_CASE("T-PROBE classify_probe_result: a complete 200 is read by evaluate_probe, one row, none "
          "and many",
          "[outbound_prepare][outbound_probe]") {
    const auto def = find_item();
    const auto one =
        classify_probe_result(def, kProbeKey, probe_answer(probe_rows(probe_element())), ctx());
    CHECK(one.evaluation.outcome == Out::Delivered);
    CHECK_FALSE(one.evaluation.undecidable);
    REQUIRE(one.finding.has_value());
    CHECK(*one.finding == ProbeFinding::One);
    CHECK(one.reference == std::optional<std::string>{"rec-1"});
    CHECK_FALSE(one.reference_fault.has_value());
    // The Retry-After fact is read whatever the outcome.
    REQUIRE(one.evaluation.retry_after.has_value());
    CHECK(one.evaluation.retry_after->delay == 30s);

    const auto none = classify_probe_result(def, kProbeKey, probe_answer(probe_rows("")), ctx());
    CHECK(none.evaluation.outcome == Out::Delivered);
    REQUIRE(none.finding.has_value());
    CHECK(*none.finding == ProbeFinding::None);

    const auto many = classify_probe_result(
        def, kProbeKey, probe_answer(probe_rows(probe_element("a") + "," + probe_element("b"))),
        ctx());
    CHECK(many.evaluation.outcome == Out::Delivered);
    REQUIRE(many.finding.has_value());
    CHECK(*many.finding == ProbeFinding::Many);
    CHECK_FALSE(many.reference.has_value());

    // A reference that cannot be read leaves the finding at one, with the fault.
    const auto no_ref = classify_probe_result(
        def, kProbeKey, probe_answer(probe_rows(R"({"ref":")" + std::string{kProbeKey} + R"("})")),
        ctx());
    REQUIRE(no_ref.finding.has_value());
    CHECK(*no_ref.finding == ProbeFinding::One);
    CHECK_FALSE(no_ref.reference.has_value());
    CHECK(no_ref.reference_fault.has_value());
}

TEST_CASE("T-PROBE classify_probe_result: only a consistent Definite result reaches evaluate_probe",
          "[outbound_prepare][outbound_probe]") {
    static_assert(std::size(kReasons) == kOutcomeReasonCount);
    const auto def = find_item();
    for (const auto& row : kReasons) {
        INFO(reason_name(row.reason));
        SendResult r = probe_answer(probe_rows(probe_element()));
        r.core.reason = row.reason;
        r.core.outcome = row.outcome;
        const auto v = classify_probe_result(def, kProbeKey, r, ctx());
        if (row.outcome == SendOutcome::Definite) {
            REQUIRE(v.finding.has_value());
            CHECK(*v.finding == ProbeFinding::One);
        } else {
            // Not a complete response: a read that failed, with no finding, no reference and no
            // Retry-After fact, though the result holds a body that would be one row.
            CHECK(v.evaluation.outcome == Out::ReadFailed);
            CHECK_FALSE(v.evaluation.undecidable);
            CHECK_FALSE(v.finding.has_value());
            CHECK_FALSE(v.reference.has_value());
            CHECK_FALSE(v.reference_fault.has_value());
            CHECK_FALSE(v.evaluation.retry_after.has_value());
            CHECK_FALSE(v.evaluation.by_rule);
        }
    }
    // A result that disagrees with itself is read as no answer, whatever its body says.
    const std::pair<SendOutcome, Reason> pairs[] = {
        {SendOutcome::Definite, Reason::InvalidRequest},
        {SendOutcome::Definite, Reason::SuccessTruncated},
        {SendOutcome::NotSent, Reason::Complete},
        {SendOutcome::Ambiguous, Reason::Complete},
        {SendOutcome::EffectAssumed, Reason::Complete},
        {static_cast<SendOutcome>(9), Reason::Complete},
    };
    for (const auto& [outcome, reason] : pairs) {
        INFO(reason_name(reason));
        SendResult r = probe_answer(probe_rows(probe_element()));
        r.core.outcome = outcome;
        r.core.reason = reason;
        const auto v = classify_probe_result(def, kProbeKey, r, ctx());
        CHECK(v.evaluation.outcome == Out::ReadFailed);
        CHECK(v.evaluation.undecidable);
        CHECK_FALSE(v.finding.has_value());
    }
}

TEST_CASE("T-PROBE classify_probe_result: answers that are no finding",
          "[outbound_prepare][outbound_probe]") {
    const auto def = find_item();
    const auto no_finding = [&](const SendResult& r, Out outcome) {
        const auto v = classify_probe_result(def, kProbeKey, r, ctx());
        CHECK(v.evaluation.outcome == outcome);
        CHECK_FALSE(v.finding.has_value());
        CHECK_FALSE(v.reference.has_value());
    };
    // Another request's row, or ours among others.
    no_finding(probe_answer(probe_rows(R"({"ref":"someone-else","id":"x"})")), Out::ReadFailed);
    no_finding(probe_answer(probe_rows(probe_element() + R"(,{"ref":"someone-else"})")),
               Out::ReadFailed);
    // A key in other letter case.
    std::string upper = kProbeKey;
    for (auto& c : upper)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    no_finding(probe_answer(probe_rows(R"({"ref":")" + upper + R"("})")), Out::ReadFailed);
    // A bare object, a body that is not JSON, no body, and the wrong status for a list.
    no_finding(probe_answer(R"({"ref":")" + std::string{kProbeKey} + R"("})"), Out::ReadFailed);
    no_finding(probe_answer("not json"), Out::ReadFailed);
    no_finding(probe_answer(""), Out::ReadFailed);
    no_finding(probe_answer(probe_rows(probe_element()), 206), Out::ReadFailed);
    no_finding(probe_answer("", 204), Out::ReadFailed);
    // The statuses of a read: 401, 429, 404 and 503 keep what the read's table says.
    no_finding(probe_answer("{}", 401), Out::AuthFailed);
    no_finding(probe_answer("{}", 429), Out::Throttled);
    no_finding(probe_answer("{}", 404), Out::Rejected);
    no_finding(probe_answer("{}", 503), Out::ReadFailed);
    // A key that is not a wire key, and a definition that is not a probe read or is not a read.
    {
        const auto v = classify_probe_result(def, "not a key", probe_answer(probe_rows("")), ctx());
        CHECK(v.evaluation.outcome == Out::ReadFailed);
        CHECK(v.evaluation.undecidable);
        CHECK_FALSE(v.finding.has_value());
    }
    {
        const auto plain = get_item();
        const auto v = classify_probe_result(plain, kProbeKey, probe_answer(probe_rows("")), ctx());
        CHECK(v.evaluation.outcome == Out::ReadFailed);
        CHECK(v.evaluation.undecidable);
        CHECK_FALSE(v.finding.has_value());
    }
    {
        // A mutation is never read as a probe, whatever the result.
        const auto m = create_item();
        const auto v = classify_probe_result(m, kProbeKey, probe_answer(probe_rows("")), ctx());
        CHECK(v.evaluation.outcome == Out::ReadFailed);
        CHECK(v.evaluation.undecidable);
        CHECK_FALSE(v.finding.has_value());
    }
}

TEST_CASE("T-0.2d the transport refuses each of its six names and the registry reserves each",
          "[outbound_prepare]") {
    // A send with one of these headers is NotSent InvalidRequest before the destination is looked
    // up, so no listener is needed and the lookup is never called.
    auto lookups = std::make_shared<std::atomic<int>>(0);
    const tst::net::LookupFn counting = [lookups](const std::string&) {
        lookups->fetch_add(1);
        return tst::net::ResolveResult{tst::net::ResolveStatus::kNotFound, {}};
    };
    HttplibOutboundTransport t(tst::test_config(), counting,
                               std::make_shared<tst::net::ResolverPool>());
    const auto send_with = [&](std::string name) {
        auto req = tst::request("http://vendor.test:9/x", "POST", "{}", "application/json");
        req.headers.emplace_back(std::move(name), "x");
        return t.send(req, tst::deadline_in(2s));
    };
    for (const char* name : {"Expect", "Accept-Encoding", "Host", "Content-Length",
                             "Transfer-Encoding", "Connection"}) {
        for (const std::string& spelling : {std::string(name), lower(name)}) {
            INFO(spelling);
            const auto res = send_with(spelling);
            CHECK(res.core.outcome == SendOutcome::NotSent);
            CHECK(res.core.reason == Reason::InvalidRequest);
            CHECK(header_reserved(spelling)); // a definition cannot set it either
        }
    }
    CHECK(lookups->load() == 0);
    // The positive twin: an ordinary header gets past validation and reaches the lookup, which
    // answers "not found".
    const auto ok = send_with("X-Request-Id");
    CHECK(ok.core.reason == Reason::DestinationUnresolved);
    CHECK(lookups->load() == 1);
    CHECK_FALSE(header_reserved("X-Request-Id"));
}

TEST_CASE("T-E2E a rendered request reaches the fake vendor: request line byte for byte, each "
          "header with its exact value, the body's length",
          "[outbound_prepare]") {
    fv::Listener l;
    REQUIRE(l.ok());
    const auto def = create_item();
    VariableValues vars{{"item", "a b"}};
    auto r =
        render(def, RenderInput{"/api/v1", AuthInjection{AuthScheme::BearerStatic, ""}, vars, ""});
    REQUIRE(r.has_value());
    const std::string expected_body = R"({"kind":"fixed","n":3,"name":"a b"})";
    REQUIRE(r->body == expected_body);

    auto prepared =
        to_prepared_request(std::move(*r), "http", "127.0.0.1:" + std::to_string(l.port()),
                            yuzu::server::DestinationPolicy::legacy_delivery());
    REQUIRE(prepared.has_value());
    const std::string token = "tok-0123456789";
    const std::vector<std::uint8_t> secret(token.begin(), token.end());
    REQUIRE(inject_credential(prepared->request, prepared->auth,
                              CredentialView{{}, std::span<const std::uint8_t>{secret}})
                .has_value());

    HttplibOutboundTransport t(tst::test_config(), tst::fixed_lookup({"127.0.0.1"}),
                               std::make_shared<tst::net::ResolverPool>());
    const auto res = t.send(prepared->request, tst::deadline_in(3s));
    CHECK(res.core.outcome == SendOutcome::Definite);
    CHECK(res.core.reason == Reason::Complete);
    CHECK(res.core.status == 200);

    const auto cs = tst::settled(l, 1);
    INFO(tst::describe(cs));
    REQUIRE(cs.size() == 1);
    const auto& head = cs[0].request_head;
    const auto eol = head.find("\r\n");
    REQUIRE(eol != std::string::npos);
    // The request line is the rendered target, byte for byte: the transport added no encoding.
    CHECK(head.substr(0, eol) == "POST /api/v1/items/a%20b?mode=strict HTTP/1.1");
    // Each rendered header, the credential header and the content headers arrive with their exact
    // values (the transport and httplib add others of their own).
    CHECK(header_value(head, "X-Request-Id") == std::optional<std::string>{"req-a b"});
    CHECK(header_value(head, "Authorization") == std::optional<std::string>{"Bearer " + token});
    CHECK(header_value(head, "Content-Type") == std::optional<std::string>{"application/json"});
    CHECK(header_value(head, "Content-Length") ==
          std::optional<std::string>{std::to_string(expected_body.size())});
    // The body arrives whole. The fixture records its length, not its bytes.
    CHECK(cs[0].body_complete);
    CHECK(cs[0].body_bytes_received == expected_body.size());
    CHECK(cs[0].declared_content_length == std::optional<std::uint64_t>{expected_body.size()});
}

TEST_CASE("T-E2E a 200 from the fake vendor evaluates to Delivered through classify_send_result",
          "[outbound_prepare]") {
    fv::Response answer;
    answer.status = 200;
    answer.headers = {{"Location", "/items/abc"}};
    answer.body = R"({"id":"abc"})";
    fv::ListenerOptions opts;
    opts.fallback = fv::Script::respond(answer);
    fv::Listener l{opts};
    REQUIRE(l.ok());

    const auto def = create_item();
    VariableValues vars{{"item", "abc"}};
    auto r = render(def, RenderInput{"", AuthInjection{AuthScheme::None, ""}, vars, ""});
    REQUIRE(r.has_value());
    auto prepared =
        to_prepared_request(std::move(*r), "http", "127.0.0.1:" + std::to_string(l.port()),
                            yuzu::server::DestinationPolicy::legacy_delivery());
    REQUIRE(prepared.has_value());
    HttplibOutboundTransport t(tst::test_config(), tst::fixed_lookup({"127.0.0.1"}),
                               std::make_shared<tst::net::ResolverPool>());
    const auto res = t.send(prepared->request, tst::deadline_in(3s));
    REQUIRE(res.core.outcome == SendOutcome::Definite);

    const auto v = classify_send_result(def, res, ctx());
    CHECK(v.transport_reason == Reason::Complete);
    CHECK(v.verdict.evaluation.outcome == Out::Delivered);
    CHECK(v.verdict.evaluation.by_rule);
    CHECK(v.verdict.evaluation.rule_index == std::optional<std::size_t>{0});
    CHECK(v.verdict.extracted.reference == std::optional<std::string>{"abc"});
    REQUIRE(v.verdict.extracted.values.size() == 1);
    CHECK(v.verdict.extracted.values[0] ==
          std::pair<std::string, std::string>{"where", "/items/abc"});
    CHECK(v.verdict.extracted.faults.empty());

    // A 429 with Retry-After from a second listener: Throttled by rule, the fact filled.
    fv::Response slow;
    slow.status = 429;
    slow.headers = {{"Retry-After", "30"}};
    fv::ListenerOptions slow_opts;
    slow_opts.fallback = fv::Script::respond(slow);
    fv::Listener l2{slow_opts};
    REQUIRE(l2.ok());
    auto r2 = render(def, RenderInput{"", AuthInjection{AuthScheme::None, ""}, vars, ""});
    REQUIRE(r2.has_value());
    auto p2 = to_prepared_request(std::move(*r2), "http", "127.0.0.1:" + std::to_string(l2.port()),
                                  yuzu::server::DestinationPolicy::legacy_delivery());
    REQUIRE(p2.has_value());
    const auto res2 = t.send(p2->request, tst::deadline_in(3s));
    REQUIRE(res2.core.outcome == SendOutcome::Definite);
    const auto v2 = classify_send_result(def, res2, ctx());
    CHECK(v2.verdict.evaluation.outcome == Out::Throttled);
    CHECK(v2.verdict.evaluation.by_rule);
    REQUIRE(v2.verdict.evaluation.retry_after.has_value());
    CHECK(v2.verdict.evaluation.retry_after->delay == 30s);
}
