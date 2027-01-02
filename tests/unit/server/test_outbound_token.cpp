/**
 * test_outbound_token.cpp -- PR 3.1 (outbound REST engine): access tokens for connections that
 * authenticate with the OAuth 2.0 client credentials grant (outbound_token.hpp).
 *
 * Three groups. The pure parts (the request builder, the answer parser, the margin) run on their
 * own. The token source runs over a scripted transport and a fake clock: the cache, the
 * fingerprint, the failure memory, single-flight with real threads, the proven-token rule and the
 * metrics. The wire cases send the source's request through the real transport to the fake vendor
 * on loopback and check what arrives, byte for byte. The one call of a token request that the
 * source and the test of a staged credential share (call_token_endpoint) has cases of its own,
 * over the scripted transport and over the wire.
 *
 * Every leak case looks for the client secret, the client id and the access token in raw, Base64,
 * URL-encoded and hex form (and the Basic `id:secret` form) in every place a value could land:
 * faults, audit text, metrics text, log lines and the request body of the Basic style.
 */
#include "outbound_token.hpp"

#include "outbound_encoders.hpp"
#include "outbound_test_support.hpp"
#define YUZU_TEST_NO_OUTBOUND_ALIAS
#include "outbound_request_support.hpp"
#include "secure_buffer.hpp"

#include "../test_log_capture.hpp"

#include <catch2/catch_test_macros.hpp>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using namespace yuzu::server::outbound;
using namespace std::chrono_literals;
using yuzu::server::DestinationPolicy;
using yuzu::server::SecureBuffer;

namespace {

namespace tst = yuzu::test::outbound;
namespace fv = yuzu::test::fake_vendor;
using Clk = std::chrono::steady_clock;

constexpr std::string_view kClientId = "client-id";
constexpr std::string_view kClientSecret = "s3cret.value~1";
constexpr std::string_view kToken = "tok.ABC-123_xyz~";
/// Base64 of "client-id:s3cret.value~1".
constexpr std::string_view kBasicHeader = "Basic Y2xpZW50LWlkOnMzY3JldC52YWx1ZX4x";

[[nodiscard]] std::span<const std::uint8_t> bytes_of(std::string_view s) {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}

[[nodiscard]] std::string text_of(std::span<const std::uint8_t> b) {
    return std::string{reinterpret_cast<const char*>(b.data()), b.size()};
}

[[nodiscard]] Connection make_connection(std::int64_t id = 7, std::int64_t revision = 1) {
    Connection c;
    c.id = id;
    c.revision = revision;
    c.spec.slug = "records";
    c.spec.host = "records.example.test";
    c.spec.port = 443;
    c.spec.path_prefix = "/api";
    c.spec.auth = AuthScheme::OAuth2ClientCredentials;
    c.spec.oauth.token_host = "login.example.test";
    c.spec.oauth.token_port = 443;
    c.spec.oauth.token_path = "/oauth/token";
    c.spec.oauth.client_auth = OAuthClientAuth::Basic;
    return c;
}

[[nodiscard]] OpenedCredential opened(std::string_view id, std::string_view secret) {
    std::string both{id};
    both += secret;
    SecureBuffer buf{bytes_of(both)};
    return OpenedCredential{std::move(buf), 0, id.size(), id.size(), secret.size()};
}

[[nodiscard]] std::string token_json(std::string_view token, std::optional<int> expires_in = 1799,
                                     std::string_view extra = {}) {
    std::string out = "{\"access_token\":\"";
    out += token;
    out += "\",\"token_type\":\"Bearer\"";
    if (expires_in)
        out += ",\"expires_in\":" + std::to_string(*expires_in);
    if (!extra.empty()) {
        out += ',';
        out += extra;
    }
    out += '}';
    return out;
}

[[nodiscard]] SendResult answer(int status, std::string body = {}, Headers headers = {}) {
    SendResult r;
    r.core.outcome = SendOutcome::Definite;
    r.core.reason = OutcomeReason::Complete;
    r.core.status = status;
    r.core.response_body = std::move(body);
    r.core.response_headers = std::move(headers);
    return r;
}

[[nodiscard]] SendResult no_answer(SendOutcome outcome, OutcomeReason reason) {
    SendResult r;
    r.core.outcome = outcome;
    r.core.reason = reason;
    return r;
}

class ScriptedTransport final : public OutboundTransport {
public:
    std::function<SendResult(const PreparedRequest&)> handler;
    std::atomic<int> calls{0};
    std::mutex mu;
    std::vector<PreparedRequest> requests;
    std::vector<Deadline> deadlines;

    SendResult send(const PreparedRequest& request, Deadline deadline) override {
        {
            std::lock_guard lock(mu);
            requests.push_back(request);
            deadlines.push_back(deadline);
        }
        ++calls;
        return handler(request);
    }
};

struct FakeClock {
    std::atomic<std::int64_t> ns{0};
    [[nodiscard]] Clk::time_point operator()() const {
        return Clk::time_point{} + std::chrono::hours(1) + std::chrono::nanoseconds(ns.load());
    }
    void advance(std::chrono::nanoseconds d) { ns += d.count(); }
};

class Gate {
public:
    void wait() {
        std::unique_lock lock(mu_);
        cv_.wait_for(lock, 10s, [&] { return open_; });
    }
    void release() {
        {
            std::lock_guard lock(mu_);
            open_ = true;
        }
        cv_.notify_all();
    }

private:
    std::mutex mu_;
    std::condition_variable cv_;
    bool open_ = false;
};

[[nodiscard]] bool wait_for(const std::function<bool()>& pred,
                            std::chrono::milliseconds limit = 5s) {
    const auto end = Clk::now() + limit;
    while (Clk::now() < end) {
        if (pred())
            return true;
        std::this_thread::sleep_for(2ms);
    }
    return pred();
}

struct Rig {
    ScriptedTransport transport;
    FakeClock clock;
    yuzu::MetricsRegistry metrics;
    std::atomic<int> opens{0};
    std::string client_id{kClientId};
    std::string client_secret{kClientSecret};
    std::optional<ConnectionError> open_error;
    std::atomic<bool> open_throws{false};
    std::unique_ptr<OAuthTokenSource> source;

    explicit Rig(std::chrono::milliseconds wait_timeout = 15s,
                 const ClientIdentitySource* identities = nullptr) {
        transport.handler = [](const PreparedRequest&) {
            return answer(200, token_json(kToken));
        };
        source = std::make_unique<OAuthTokenSource>(OAuthTokenSource::Config{
            .transport = transport,
            .open = [this](const Connection&) -> std::expected<OpenedCredential, ConnectionError> {
                ++opens;
                if (open_throws)
                    throw std::runtime_error("open blew up");
                if (open_error)
                    return std::unexpected(*open_error);
                return opened(client_id, client_secret);
            },
            .now = [this] { return clock(); },
            .jitter = {},
            .metrics = &metrics,
            .url_scheme = "https",
            .policy = std::nullopt,
            .fetch_deadline = 10s,
            .wait_timeout = wait_timeout,
            .client_identities = identities});
        source->seed_metrics();
    }

    [[nodiscard]] double count(const char* name, const char* key, const char* label) {
        return metrics.counter(name, {{key, label}}).value();
    }
    [[nodiscard]] double fetches(const char* result) {
        return count("yuzu_server_outbound_token_fetches_total", "result", result);
    }
    [[nodiscard]] double cache(const char* result) {
        return count("yuzu_server_outbound_token_cache_total", "result", result);
    }
    [[nodiscard]] double rejections(const char* action) {
        return count("yuzu_server_outbound_token_rejections_total", "action", action);
    }
};

[[nodiscard]] std::string lease_text(const TokenLease& lease) {
    return text_of(lease.bytes());
}

// -- leak scan ---------------------------------------------------------------------------------

[[nodiscard]] std::string base64_of(std::string_view in) {
    constexpr std::string_view kAlphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    std::size_t i = 0;
    for (; i + 3 <= in.size(); i += 3) {
        const std::uint32_t n = (static_cast<unsigned char>(in[i]) << 16) |
                                (static_cast<unsigned char>(in[i + 1]) << 8) |
                                static_cast<unsigned char>(in[i + 2]);
        for (const int shift : {18, 12, 6, 0})
            out.push_back(kAlphabet[(n >> shift) & 0x3F]);
    }
    if (const auto rest = in.size() - i; rest > 0) {
        std::uint32_t n = static_cast<unsigned char>(in[i]) << 16;
        if (rest == 2)
            n |= static_cast<unsigned char>(in[i + 1]) << 8;
        out.push_back(kAlphabet[(n >> 18) & 0x3F]);
        out.push_back(kAlphabet[(n >> 12) & 0x3F]);
        out.push_back(rest == 2 ? kAlphabet[(n >> 6) & 0x3F] : '=');
        out.push_back('=');
    }
    return out;
}

[[nodiscard]] std::string hex_of(std::string_view in, bool upper) {
    const char* digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    std::string out;
    for (const char c : in) {
        out.push_back(digits[(static_cast<unsigned char>(c) >> 4) & 0xF]);
        out.push_back(digits[static_cast<unsigned char>(c) & 0xF]);
    }
    return out;
}

/// Every spelling of `value` the scan looks for: raw, Base64, URL-encoded, hex in both cases.
[[nodiscard]] std::vector<std::string> spellings(std::string_view value) {
    std::vector<std::string> out{std::string{value}, base64_of(value), hex_of(value, false),
                                 hex_of(value, true)};
    if (auto encoded = encode_query_value(value))
        out.push_back(*encoded);
    return out;
}

/// The needles of the client secret, the client id, the token and the Basic `id:secret` form.
[[nodiscard]] std::vector<std::string> all_needles() {
    std::vector<std::string> out;
    for (const auto v : {kClientSecret, kClientId, kToken}) {
        auto s = spellings(v);
        out.insert(out.end(), s.begin(), s.end());
    }
    out.push_back(base64_of(std::string{kClientId} + ":" + std::string{kClientSecret}));
    return out;
}

void expect_no_needle(std::string_view haystack, const std::vector<std::string>& needles) {
    for (const auto& n : needles) {
        INFO("needle: " << n);
        CHECK(haystack.find(n) == std::string_view::npos);
    }
}

[[nodiscard]] std::string fault_text(const TokenFault& f) {
    std::string out{token_fault_kind_name(f.kind)};
    out += ' ';
    out += connection_error_name(f.credential_error);
    out += ' ';
    out += std::to_string(f.retry_in.count());
    if (f.fetch)
        out += ' ' + token_fetch_audit_detail(7, *f.fetch);
    return out;
}

} // namespace

// ==================================================================================================
// The request builder
// ==================================================================================================

TEST_CASE("T-TOK request: the basic style sends the credentials in the header only",
          "[outbound_token]") {
    OAuthSettings oauth = make_connection().spec.oauth;
    const auto request = build_token_request(oauth, "https", DestinationPolicy::public_only(),
                                             bytes_of(kClientId), bytes_of(kClientSecret));
    REQUIRE(request.has_value());
    CHECK(request->url == "https://login.example.test:443/oauth/token");
    CHECK(request->method == "POST");
    CHECK(request->content_type == "application/x-www-form-urlencoded");
    CHECK(request->body == "grant_type=client_credentials");
    CHECK(request->policy.tier() == DestinationPolicy::AddressTier::PublicOnly);
    REQUIRE(request->headers.size() == 2);
    CHECK(request->headers[0] == std::pair<std::string, std::string>{"Accept", "application/json"});
    CHECK(request->headers[1].first == "Authorization");
    CHECK(request->headers[1].second == kBasicHeader);
    expect_no_needle(request->body, all_needles());
    expect_no_needle(request->url, all_needles());
}

TEST_CASE(
    "T-TOK request: the form style sends scope, the credentials and the extra fields in order",
    "[outbound_token]") {
    OAuthSettings oauth = make_connection().spec.oauth;
    oauth.client_auth = OAuthClientAuth::Form;
    oauth.scope = "read write";
    oauth.extra = {{"audience", "https://api.example.test/ x"}, {"tenant", "t-1"}};
    const std::string id = "id&=+%";
    const std::string secret = "p@ss/w+rd=";
    const auto request = build_token_request(oauth, "https", DestinationPolicy::public_only(),
                                             bytes_of(id), bytes_of(secret));
    REQUIRE(request.has_value());
    CHECK(request->body ==
          "grant_type=client_credentials&scope=read%20write&client_id=id%26%3D%2B%25"
          "&client_secret=p%40ss%2Fw%2Brd%3D&audience=https%3A%2F%2Fapi.example.test%2F%20x"
          "&tenant=t-1");
    REQUIRE(request->headers.size() == 1);
    CHECK(request->headers[0].first == "Accept");
}

TEST_CASE("T-TOK request: scope and extra fields are sent in the basic style as well",
          "[outbound_token]") {
    OAuthSettings oauth = make_connection().spec.oauth;
    oauth.scope = "a b";
    oauth.extra = {{"resource", "r 1"}};
    const auto request = build_token_request(oauth, "https", DestinationPolicy::public_only(),
                                             bytes_of(kClientId), bytes_of(kClientSecret));
    REQUIRE(request.has_value());
    CHECK(request->body == "grant_type=client_credentials&scope=a%20b&resource=r%201");
}

TEST_CASE("T-TOK request: a credential the style cannot send is refused", "[outbound_token]") {
    const auto build = [](OAuthClientAuth style, std::string_view id, std::string_view secret) {
        OAuthSettings oauth = make_connection().spec.oauth;
        oauth.client_auth = style;
        return build_token_request(oauth, "https", DestinationPolicy::public_only(), bytes_of(id),
                                   bytes_of(secret));
    };
    SECTION("basic needs unreserved characters only") {
        CHECK(build(OAuthClientAuth::Basic, "abc", "A-z_0.9~").has_value());
        CHECK_FALSE(build(OAuthClientAuth::Basic, "a+b", "secret").has_value());
        CHECK_FALSE(build(OAuthClientAuth::Basic, "abc", "p@ss").has_value());
        CHECK_FALSE(build(OAuthClientAuth::Basic, "abc", "a%20b").has_value());
        CHECK(build(OAuthClientAuth::Form, "a+b", "p@ss%20").has_value());
    }
    SECTION("empty, out of range, colon in the id, too long") {
        for (const auto style : {OAuthClientAuth::Basic, OAuthClientAuth::Form}) {
            CHECK_FALSE(build(style, "", "secret").has_value());
            CHECK_FALSE(build(style, "id", "").has_value());
            CHECK_FALSE(build(style, "i d", "secret").has_value());
            CHECK_FALSE(build(style, "id", "sec\tret").has_value());
            CHECK_FALSE(build(style, "id", "sec\x7f").has_value());
            CHECK_FALSE(build(style, "id", "sec\xc3\xa9").has_value());
            CHECK_FALSE(build(style, "a:b", "secret").has_value());
            CHECK_FALSE(
                build(style, std::string(kMaxCredentialUserBytes + 1, 'a'), "s").has_value());
            CHECK_FALSE(
                build(style, "id", std::string(kMaxCredentialSecretBytes + 1, 'a')).has_value());
            // The Basic header (`Basic ` and the base64 of id, ':' and secret) is held to
            // kMaxHeaderValueBytes: with the longest id (256 bytes) the longest secret is 2809
            // bytes. Form has no header, so both fields may be at their own maximum.
            const std::size_t longest_secret =
                style == OAuthClientAuth::Basic ? 2809 : kMaxCredentialSecretBytes;
            CHECK(build(style, std::string(kMaxCredentialUserBytes, 'a'),
                        std::string(longest_secret, 'b'))
                      .has_value());
            if (style == OAuthClientAuth::Basic)
                CHECK_FALSE(build(style, std::string(kMaxCredentialUserBytes, 'a'),
                                  std::string(longest_secret + 1, 'b'))
                                .has_value());
        }
    }
}

TEST_CASE("T-TOK request: the URL carries the scheme, host, port and path", "[outbound_token]") {
    OAuthSettings oauth = make_connection().spec.oauth;
    oauth.token_host = "2001:db8::1";
    oauth.token_port = 8443;
    oauth.token_path = "/v2/token";
    const auto request = build_token_request(oauth, "http", DestinationPolicy::legacy_delivery(),
                                             bytes_of(kClientId), bytes_of(kClientSecret));
    REQUIRE(request.has_value());
    CHECK(request->url == "http://[2001:db8::1]:8443/v2/token");
    CHECK(request->policy.tier() == DestinationPolicy::AddressTier::LegacyDelivery);
}

TEST_CASE("T-TOK request: the encoder agrees with the engine's query-value encoder",
          "[outbound_token]") {
    OAuthSettings oauth = make_connection().spec.oauth;
    oauth.client_auth = OAuthClientAuth::Form;
    for (int c = 0x21; c <= 0x7E; ++c) {
        const std::string secret(1, static_cast<char>(c));
        const auto request = build_token_request(oauth, "https", DestinationPolicy::public_only(),
                                                 bytes_of("id"), bytes_of(secret));
        REQUIRE(request.has_value());
        const auto expected = encode_query_value(secret);
        REQUIRE(expected.has_value());
        INFO("byte " << c);
        CHECK(request->body ==
              "grant_type=client_credentials&client_id=id&client_secret=" + *expected);
    }
}

// ==================================================================================================
// The answer parser
// ==================================================================================================

TEST_CASE("T-TOK response: a well-formed answer is read", "[outbound_token]") {
    const auto parsed = parse_token_response(token_json(kToken, 1799));
    REQUIRE(parsed.has_value());
    CHECK(text_of(parsed->token.span()) == kToken);
    CHECK(parsed->lifetime == 1799s);
}

TEST_CASE("T-TOK response: token_type is read without regard to letter case", "[outbound_token]") {
    for (const char* type : {"bearer", "Bearer", "BEARER", "bEaReR"}) {
        const std::string body =
            std::string{"{\"access_token\":\"t\",\"token_type\":\""} + type + "\"}";
        INFO(type);
        CHECK(parse_token_response(body).has_value());
    }
    for (const char* body :
         {"{\"access_token\":\"t\",\"token_type\":\"mac\"}",
          "{\"access_token\":\"t\",\"token_type\":\"Bearer \"}",
          "{\"access_token\":\"t\",\"token_type\":1}",
          "{\"access_token\":\"t\",\"token_type\":null}", "{\"access_token\":\"t\"}"}) {
        INFO(body);
        const auto parsed = parse_token_response(body);
        REQUIRE_FALSE(parsed.has_value());
        CHECK(parsed.error() == TokenParseFault::BadTokenType);
    }
}

TEST_CASE("T-TOK response: expires_in is an integer from 1 to 86400, and absent means 300",
          "[outbound_token]") {
    const auto with = [](std::string_view value) {
        return parse_token_response(
            "{\"access_token\":\"t\",\"token_type\":\"bearer\",\"expires_in\":" +
            std::string{value} + "}");
    };
    CHECK(parse_token_response("{\"access_token\":\"t\",\"token_type\":\"bearer\"}")->lifetime ==
          kDefaultTokenLifetime);
    CHECK(kDefaultTokenLifetime == 300s);
    CHECK(with("1")->lifetime == 1s);
    CHECK(with("86400")->lifetime == 86400s);
    for (const char* bad : {"0", "-1", "1.5", "1.0", "\"60\"", "86401", "true", "null",
                            "18446744073709551615", "1e3", "[]"}) {
        INFO(bad);
        const auto parsed = with(bad);
        REQUIRE_FALSE(parsed.has_value());
        CHECK(parsed.error() == TokenParseFault::BadExpiresIn);
    }
}

TEST_CASE("T-TOK response: the access token is visible ASCII within its bound",
          "[outbound_token]") {
    const auto with = [](std::string_view value_json) {
        return parse_token_response("{\"access_token\":" + std::string{value_json} +
                                    ",\"token_type\":\"bearer\"}");
    };
    CHECK(with("\"ab\\u0043d\"").has_value());
    CHECK(text_of(with("\"ab\\u0043d\"")->token.span()) == "abCd");
    CHECK(with("\"" + std::string(kMaxAccessTokenBytes, 'a') + "\"").has_value());
    CHECK(kMaxAccessTokenBytes + 7 == kMaxHeaderValueBytes);
    for (const std::string& bad :
         {std::string{"\"\""}, std::string{"\"a b\""}, std::string{"\"a\\tb\""},
          std::string{"\"a\\u007fb\""}, std::string{"\"a\xc3\xa9\""}, std::string{"null"},
          std::string{"12"}, std::string{"[\"a\"]"},
          "\"" + std::string(kMaxAccessTokenBytes + 1, 'a') + "\""}) {
        INFO(bad.substr(0, 20));
        const auto parsed = with(bad);
        REQUIRE_FALSE(parsed.has_value());
        CHECK(parsed.error() == TokenParseFault::BadAccessToken);
    }
    const auto missing = parse_token_response("{\"token_type\":\"bearer\"}");
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error() == TokenParseFault::NoAccessToken);
}

TEST_CASE("T-TOK response: other members are ignored and the body shape is strict",
          "[outbound_token]") {
    const auto ignored = parse_token_response(
        token_json(kToken, 60,
                   "\"refresh_token\":\"r\",\"instance_url\":\"https://elsewhere.example.test\","
                   "\"scope\":\"x\",\"id\":\"i\",\"signature\":\"s\",\"issued_at\":\"1\","
                   "\"nested\":{\"a\":[1]}"));
    REQUIRE(ignored.has_value());
    CHECK(text_of(ignored->token.span()) == kToken);
    CHECK(ignored->lifetime == 60s);

    CHECK(parse_token_response("{\"access_token\":\"a\",\"access_token\":\"b\","
                               "\"token_type\":\"bearer\"}")
              .error() == TokenParseFault::NotJson);
    CHECK(parse_token_response("not json").error() == TokenParseFault::NotJson);
    CHECK(parse_token_response("").error() == TokenParseFault::NotJson);
    CHECK(parse_token_response("{\"access_token\":\"a\",\"token_type\":\"bearer\"} x").error() ==
          TokenParseFault::NotJson);
    CHECK(parse_token_response("[\"a\"]").error() == TokenParseFault::NotObject);
    CHECK(parse_token_response("\"a\"").error() == TokenParseFault::NotObject);

    const std::string big =
        token_json(kToken, 60, "\"pad\":\"" + std::string(kMaxTokenResponseBytes, 'x') + "\"");
    CHECK(parse_token_response(big).error() == TokenParseFault::TooLarge);
}

// ==================================================================================================
// Margin and audit text
// ==================================================================================================

TEST_CASE("T-TOK margin: a quarter of the lifetime, at most 120 seconds", "[outbound_token]") {
    using D = std::chrono::steady_clock::duration;
    CHECK(token_margin(1799s) == std::chrono::duration_cast<D>(120s));
    CHECK(token_margin(480s) == std::chrono::duration_cast<D>(120s));
    CHECK(token_margin(479s) == std::chrono::duration_cast<D>(119750ms));
    CHECK(token_margin(300s) == std::chrono::duration_cast<D>(75s));
    CHECK(token_margin(10s) == std::chrono::duration_cast<D>(2500ms));
    CHECK(token_margin(1s) == std::chrono::duration_cast<D>(250ms));
    CHECK(token_margin(86400s) == std::chrono::duration_cast<D>(120s));
}

TEST_CASE("T-TOK audit detail: ids, a fixed result and a status class only", "[outbound_token]") {
    CHECK(token_fetch_audit_detail(42, TokenFetchNote{"refused", "4xx"}) ==
          "connection=42 result=refused status_class=4xx");
}

// ==================================================================================================
// The token source: cache and expiry
// ==================================================================================================

TEST_CASE("T-TOK source: a fetched token is cached and a hit opens no credential",
          "[outbound_token]") {
    Rig rig;
    const Connection c = make_connection();
    auto first = rig.source->acquire(c);
    REQUIRE(first.has_value());
    CHECK(lease_text(*first) == kToken);
    REQUIRE(first->fetch().has_value());
    CHECK(first->fetch()->result == "ok");
    CHECK(first->fetch()->status_class == "2xx");
    CHECK(rig.transport.calls == 1);
    CHECK(rig.opens == 1);
    CHECK(rig.source->cached() == 1);

    auto second = rig.source->acquire(c);
    REQUIRE(second.has_value());
    CHECK(lease_text(*second) == kToken);
    CHECK_FALSE(second->fetch().has_value());
    CHECK(second->generation() == first->generation());
    CHECK(rig.transport.calls == 1);
    CHECK(rig.opens == 1);
    CHECK(rig.cache("miss") == 1);
    CHECK(rig.cache("hit") == 1);
    CHECK(rig.fetches("ok") == 1);
    CHECK(rig.metrics.gauge("yuzu_server_outbound_tokens_cached").value() == 1.0);
}

TEST_CASE("T-TOK source: the token is replaced from the margin before its expiry",
          "[outbound_token]") {
    Rig rig;
    const Connection c = make_connection();
    REQUIRE(rig.source->acquire(c).has_value());
    rig.clock.advance(1678s);
    REQUIRE(rig.source->acquire(c).has_value());
    CHECK(rig.transport.calls == 1);
    rig.clock.advance(1s); // 1679 s: 1799 - 120
    auto renewed = rig.source->acquire(c);
    REQUIRE(renewed.has_value());
    CHECK(renewed->fetch().has_value());
    CHECK(rig.transport.calls == 2);
    CHECK(rig.opens == 2);
}

TEST_CASE("T-TOK source: an answer without expires_in lives 300 seconds less its margin",
          "[outbound_token]") {
    Rig rig;
    rig.transport.handler = [](const PreparedRequest&) {
        return answer(200, token_json(kToken, std::nullopt));
    };
    const Connection c = make_connection();
    REQUIRE(rig.source->acquire(c).has_value());
    rig.clock.advance(224s);
    REQUIRE(rig.source->acquire(c).has_value());
    CHECK(rig.transport.calls == 1);
    rig.clock.advance(1s); // 225 s: 300 - 75
    REQUIRE(rig.source->acquire(c).has_value());
    CHECK(rig.transport.calls == 2);
}

TEST_CASE("T-TOK source: the lifetime counts from before the request was sent",
          "[outbound_token]") {
    Rig rig;
    rig.transport.handler = [&rig](const PreparedRequest&) {
        rig.clock.advance(100s); // the answer took 100 seconds
        return answer(200, token_json(kToken, 1799));
    };
    const Connection c = make_connection();
    REQUIRE(rig.source->acquire(c).has_value());
    rig.clock.advance(1578s); // 100 + 1578 = 1678 s after the fetch began
    REQUIRE(rig.source->acquire(c).has_value());
    CHECK(rig.transport.calls == 1);
    rig.clock.advance(1s); // 1679 s after it began
    REQUIRE(rig.source->acquire(c).has_value());
    CHECK(rig.transport.calls == 2);
}

TEST_CASE("T-TOK source: a change to any covered field drops the entry", "[outbound_token]") {
    Rig rig;
    const Connection base = make_connection();
    REQUIRE(rig.source->acquire(base).has_value());
    REQUIRE(rig.source->acquire(base).has_value());
    CHECK(rig.transport.calls == 1);

    const std::vector<std::pair<const char*, std::function<void(Connection&)>>> changes = {
        {"revision",
         [](Connection& c) {
             c.revision += 1;
         }},
        {"host",
         [](Connection& c) {
             c.spec.host = "other.example.test";
         }},
        {"port",
         [](Connection& c) {
             c.spec.port = 8443;
         }},
        {"path prefix",
         [](Connection& c) {
             c.spec.path_prefix = "/v2";
         }},
        {"token host",
         [](Connection& c) {
             c.spec.oauth.token_host = "other-login.example.test";
         }},
        {"token port",
         [](Connection& c) {
             c.spec.oauth.token_port = 8443;
         }},
        {"token path",
         [](Connection& c) {
             c.spec.oauth.token_path = "/v2/token";
         }},
    };
    for (const auto& [what, change] : changes) {
        INFO(what);
        const int before = rig.transport.calls;
        Connection changed = base;
        change(changed);
        auto lease = rig.source->acquire(changed);
        REQUIRE(lease.has_value());
        CHECK(lease->fetch().has_value());
        CHECK(rig.transport.calls == before + 1);
        REQUIRE(rig.source->acquire(changed).has_value());
        CHECK(rig.transport.calls == before + 1);
    }
}

TEST_CASE("T-TOK source: a connection that does not use this scheme gets no token",
          "[outbound_token]") {
    Rig rig;
    Connection c = make_connection();
    c.spec.auth = AuthScheme::BearerStatic;
    const auto lease = rig.source->acquire(c);
    REQUIRE_FALSE(lease.has_value());
    CHECK(lease.error().kind == TokenFaultKind::Credential);
    CHECK(lease.error().credential_error == ConnectionError::CredentialMismatch);
    CHECK(rig.transport.calls == 0);
    CHECK(rig.opens == 0);
}

TEST_CASE("T-TOK source: forget drops the entry and a lease in use keeps its bytes",
          "[outbound_token]") {
    Rig rig;
    const Connection c = make_connection();
    auto lease = rig.source->acquire(c);
    REQUIRE(lease.has_value());
    CHECK(rig.source->cached() == 1);
    rig.source->forget(c.id);
    CHECK(rig.source->cached() == 0);
    CHECK(lease_text(*lease) == kToken);
    rig.source->forget(999); // an unknown id is nothing
    REQUIRE(rig.source->acquire(c).has_value());
    CHECK(rig.transport.calls == 2);
}

TEST_CASE("T-TOK source: at most 1000 entries are held", "[outbound_token]") {
    Rig rig;
    for (std::int64_t id = 1; id <= static_cast<std::int64_t>(kMaxConnections) + 1; ++id)
        REQUIRE(rig.source->acquire(make_connection(id)).has_value());
    CHECK(rig.source->cached() == kMaxConnections);
    const int calls = rig.transport.calls;
    auto newest =
        rig.source->acquire(make_connection(static_cast<std::int64_t>(kMaxConnections) + 1));
    REQUIRE(newest.has_value());
    CHECK_FALSE(newest->fetch().has_value());
    CHECK(rig.transport.calls == calls);
    // The entry that expires first went to make room.
    auto evicted = rig.source->acquire(make_connection(1));
    REQUIRE(evicted.has_value());
    CHECK(evicted->fetch().has_value());
    CHECK(rig.source->cached() == kMaxConnections);
}

TEST_CASE("T-TOK source: an expired entry is dropped before a live one is evicted",
          "[outbound_token]") {
    Rig rig;
    rig.transport.handler = [](const PreparedRequest&) {
        return answer(200, token_json(kToken, 10));
    };
    for (std::int64_t id = 1; id <= 3; ++id)
        REQUIRE(rig.source->acquire(make_connection(id)).has_value());
    rig.clock.advance(60s);
    for (std::int64_t id = 4; id <= static_cast<std::int64_t>(kMaxConnections) + 3; ++id)
        REQUIRE(rig.source->acquire(make_connection(id)).has_value());
    CHECK(rig.source->cached() == kMaxConnections);
    const int calls = rig.transport.calls;
    auto kept = rig.source->acquire(make_connection(4)); // created after the advance: still held
    REQUIRE(kept.has_value());
    CHECK_FALSE(kept->fetch().has_value());
    CHECK(rig.transport.calls == calls);
}

// ==================================================================================================
// The token source: failures
// ==================================================================================================

TEST_CASE("T-TOK source: each answer of the endpoint is classified", "[outbound_token]") {
    struct Row {
        const char* what;
        SendResult result;
        TokenFaultKind kind;
        std::chrono::seconds retry_in;
        const char* label;
        const char* status_class;
    };
    const std::vector<Row> rows = {
        {"401", answer(401, "{\"error\":\"invalid_client\"}"), TokenFaultKind::Refused, kAuthHold,
         "refused", "4xx"},
        {"403", answer(403), TokenFaultKind::Refused, kAuthHold, "refused", "4xx"},
        {"400", answer(400, "{\"error\":\"invalid_grant\"}"), TokenFaultKind::Refused, kAuthHold,
         "refused", "4xx"},
        {"404", answer(404), TokenFaultKind::Refused, kAuthHold, "refused", "4xx"},
        {"500", answer(500), TokenFaultKind::Unavailable, 5s, "unavailable", "5xx"},
        {"503", answer(503), TokenFaultKind::Unavailable, 5s, "unavailable", "5xx"},
        {"408", answer(408), TokenFaultKind::Unavailable, 5s, "unavailable", "4xx"},
        {"425", answer(425), TokenFaultKind::Unavailable, 5s, "unavailable", "4xx"},
        {"429", answer(429), TokenFaultKind::Unavailable, 5s, "unavailable", "4xx"},
        {"200 with no JSON", answer(200, "<html>"), TokenFaultKind::InvalidResponse, 5s,
         "invalid_response", "2xx"},
        {"200 with no token", answer(200, "{\"token_type\":\"bearer\"}"),
         TokenFaultKind::InvalidResponse, 5s, "invalid_response", "2xx"},
        {"200 with a mac token", answer(200, "{\"access_token\":\"t\",\"token_type\":\"mac\"}"),
         TokenFaultKind::InvalidResponse, 5s, "invalid_response", "2xx"},
        {"201", answer(201, token_json(kToken)), TokenFaultKind::InvalidResponse, 5s,
         "invalid_response", "2xx"},
        {"204", answer(204), TokenFaultKind::InvalidResponse, 5s, "invalid_response", "2xx"},
        {"302", answer(302, "", {{"Location", "https://elsewhere.example.test/"}}),
         TokenFaultKind::InvalidResponse, 5s, "invalid_response", "3xx"},
        {"not sent", no_answer(SendOutcome::NotSent, OutcomeReason::DestinationRefused),
         TokenFaultKind::Unavailable, 5s, "unavailable", "none"},
        {"ambiguous", no_answer(SendOutcome::Ambiguous, OutcomeReason::DeadlineExceeded),
         TokenFaultKind::Unavailable, 5s, "unavailable", "none"},
    };
    for (const auto& row : rows) {
        INFO(row.what);
        Rig rig;
        rig.transport.handler = [&row](const PreparedRequest&) {
            return row.result;
        };
        const auto lease = rig.source->acquire(make_connection());
        REQUIRE_FALSE(lease.has_value());
        CHECK(lease.error().kind == row.kind);
        CHECK(lease.error().retry_in == row.retry_in);
        REQUIRE(lease.error().fetch.has_value());
        CHECK(lease.error().fetch->result == row.label);
        CHECK(lease.error().fetch->status_class == row.status_class);
        CHECK(rig.source->cached() == 0);
        CHECK(rig.fetches(row.label) == 1);
    }
}

TEST_CASE("T-TOK source: an unusable answer of the endpoint is decided by status, not by text",
          "[outbound_token]") {
    Rig rig;
    rig.transport.handler = [](const PreparedRequest&) {
        return answer(401, "{\"error\":\"server_error\",\"error_description\":\"" +
                               std::string{kClientSecret} + " " + std::string{kToken} + "\"}");
    };
    const auto lease = rig.source->acquire(make_connection());
    REQUIRE_FALSE(lease.has_value());
    CHECK(lease.error().kind == TokenFaultKind::Refused);
    expect_no_needle(fault_text(lease.error()), all_needles());
    expect_no_needle(rig.metrics.serialize(), all_needles());
}

TEST_CASE("T-TOK source: the wait after a failure is the backoff, raised to Retry-After",
          "[outbound_token]") {
    SECTION("the backoff doubles to its cap and a success starts it over") {
        Rig rig;
        bool failing = true;
        rig.transport.handler = [&failing](const PreparedRequest&) {
            return failing ? answer(500) : answer(200, token_json(kToken, 5));
        };
        const Connection c = make_connection();
        for (const int want : {5, 10, 20, 40, 80, 160, 320, 640, 900, 900}) {
            const auto lease = rig.source->acquire(c);
            REQUIRE_FALSE(lease.has_value());
            CHECK(lease.error().retry_in == std::chrono::seconds{want});
            rig.clock.advance(std::chrono::seconds{want});
        }
        failing = false;
        REQUIRE(rig.source->acquire(c).has_value());
        rig.clock.advance(10s); // the 5 s token is stale
        failing = true;
        const auto again = rig.source->acquire(c);
        REQUIRE_FALSE(again.has_value());
        CHECK(again.error().retry_in == 5s);
    }
    SECTION("a longer Retry-After is the floor, a shorter one changes nothing") {
        Rig rig;
        rig.transport.handler = [](const PreparedRequest&) {
            return answer(503, "", {{"Retry-After", "120"}});
        };
        const Connection c = make_connection();
        CHECK(rig.source->acquire(c).error().retry_in == 120s);
        rig.clock.advance(120s);
        rig.transport.handler = [](const PreparedRequest&) {
            return answer(503, "", {{"Retry-After", "1"}});
        };
        CHECK(rig.source->acquire(c).error().retry_in == 10s);
    }
    SECTION("a refused client waits fifteen minutes whatever Retry-After says") {
        Rig rig;
        rig.transport.handler = [](const PreparedRequest&) {
            return answer(401, "", {{"Retry-After", "1"}});
        };
        CHECK(rig.source->acquire(make_connection()).error().retry_in == kAuthHold);
    }
}

TEST_CASE("T-TOK source: a failure is remembered and no call is made inside its wait",
          "[outbound_token]") {
    Rig rig;
    rig.transport.handler = [](const PreparedRequest&) {
        return answer(500);
    };
    const Connection c = make_connection();
    const auto first = rig.source->acquire(c);
    REQUIRE_FALSE(first.has_value());
    REQUIRE(first.error().fetch.has_value());
    CHECK(rig.transport.calls == 1);

    rig.clock.advance(1s);
    for (int i = 0; i < 20; ++i) {
        const auto again = rig.source->acquire(c);
        REQUIRE_FALSE(again.has_value());
        CHECK(again.error().kind == TokenFaultKind::Unavailable);
        CHECK(again.error().retry_in == 4s);
        CHECK_FALSE(again.error().fetch.has_value());
    }
    CHECK(rig.transport.calls == 1);
    CHECK(rig.opens == 1);

    rig.clock.advance(3s + 500ms);
    CHECK(rig.source->acquire(c).error().retry_in == 1s); // half a second left rounds up
    rig.clock.advance(500ms);
    CHECK(rig.source->acquire(c).error().retry_in == 10s);
    CHECK(rig.transport.calls == 2);
}

TEST_CASE("T-TOK source: a refused client is held fifteen minutes without a call",
          "[outbound_token]") {
    Rig rig;
    rig.transport.handler = [](const PreparedRequest&) {
        return answer(401);
    };
    const Connection c = make_connection();
    REQUIRE_FALSE(rig.source->acquire(c).has_value());
    rig.clock.advance(899s);
    const auto held = rig.source->acquire(c);
    REQUIRE_FALSE(held.has_value());
    CHECK(held.error().kind == TokenFaultKind::Refused);
    CHECK(held.error().retry_in == 1s);
    CHECK(rig.transport.calls == 1);
    rig.clock.advance(1s);
    REQUIRE_FALSE(rig.source->acquire(c).has_value());
    CHECK(rig.transport.calls == 2);
}

TEST_CASE("T-TOK source: a changed connection clears the failure memory", "[outbound_token]") {
    Rig rig;
    bool failing = true;
    rig.transport.handler = [&failing](const PreparedRequest&) {
        return failing ? answer(401) : answer(200, token_json(kToken));
    };
    Connection c = make_connection();
    REQUIRE_FALSE(rig.source->acquire(c).has_value());
    failing = false;
    c.revision += 1; // an administrator fixed the connection
    REQUIRE(rig.source->acquire(c).has_value());
    CHECK(rig.transport.calls == 2);
}

TEST_CASE("T-TOK source: a credential that cannot be opened is reported as it is, not remembered",
          "[outbound_token]") {
    Rig rig;
    for (const auto error :
         {ConnectionError::CredentialUnavailable, ConnectionError::CredentialMismatch,
          ConnectionError::CredentialMissing, ConnectionError::Changed,
          ConnectionError::NotFound}) {
        rig.open_error = error;
        const int opens = rig.opens;
        const auto lease = rig.source->acquire(make_connection());
        REQUIRE_FALSE(lease.has_value());
        CHECK(lease.error().kind == TokenFaultKind::Credential);
        CHECK(lease.error().credential_error == error);
        CHECK(lease.error().retry_in == 0s);
        CHECK_FALSE(lease.error().fetch.has_value());
        CHECK(rig.opens == opens + 1);
    }
    CHECK(rig.transport.calls == 0);
    rig.open_error.reset();
    REQUIRE(rig.source->acquire(make_connection()).has_value());
}

TEST_CASE("T-TOK source: a credential the style cannot send makes no call", "[outbound_token]") {
    Rig rig;
    rig.client_secret = "has+reserved@bytes";
    const auto lease = rig.source->acquire(make_connection());
    REQUIRE_FALSE(lease.has_value());
    CHECK(lease.error().kind == TokenFaultKind::Refused);
    CHECK(lease.error().retry_in == kAuthHold);
    CHECK_FALSE(lease.error().fetch.has_value());
    CHECK(rig.transport.calls == 0);
}

TEST_CASE("T-TOK source: the call is bounded by the fetch deadline and carries the request",
          "[outbound_token]") {
    Rig rig;
    const auto before = Clk::now();
    REQUIRE(rig.source->acquire(make_connection()).has_value());
    const auto after = Clk::now();
    REQUIRE(rig.transport.requests.size() == 1);
    const auto& request = rig.transport.requests[0];
    CHECK(request.url == "https://login.example.test:443/oauth/token");
    CHECK(request.body == "grant_type=client_credentials");
    CHECK(request.policy.tier() == DestinationPolicy::AddressTier::PublicOnly);
    REQUIRE(rig.transport.deadlines.size() == 1);
    CHECK(rig.transport.deadlines[0].at >= before + kTokenFetchDeadline);
    CHECK(rig.transport.deadlines[0].at <= after + kTokenFetchDeadline);
}

// ==================================================================================================
// One call to a token endpoint
// ==================================================================================================

namespace {

[[nodiscard]] OAuthSettings oauth_with(OAuthClientAuth style) {
    OAuthSettings oauth = make_connection().spec.oauth;
    oauth.client_auth = style;
    return oauth;
}

/// One call of `call_token_endpoint` on `transport` with the test's own client id and secret.
[[nodiscard]] TokenCall call_on(OutboundTransport& transport,
                                OAuthClientAuth style = OAuthClientAuth::Basic,
                                std::chrono::milliseconds deadline = 10s,
                                std::string_view id = kClientId,
                                std::string_view secret = kClientSecret,
                                const std::optional<TlsSettings>& tls = std::nullopt) {
    const OpenedCredential credential = opened(id, secret);
    return call_token_endpoint(transport, oauth_with(style), "https",
                               DestinationPolicy::public_only(), tls, credential, deadline);
}

} // namespace

TEST_CASE("T-TOK call: each answer of the endpoint is classified, with one send and no retry",
          "[outbound_token]") {
    struct Row {
        const char* what;
        SendResult result;
        bool token;
        TokenFaultKind kind; // meaningful when there is no token
        const char* label;
        const char* status_class;
    };
    SendResult encoded = answer(200, token_json(kToken));
    encoded.core.body_not_identity = true;
    const std::vector<Row> rows = {
        {"200 with a token", answer(200, token_json(kToken, 1799)), true,
         TokenFaultKind::Unavailable, "ok", "2xx"},
        {"401", answer(401, "{\"error\":\"invalid_client\"}"), false, TokenFaultKind::Refused,
         "refused", "4xx"},
        {"403", answer(403), false, TokenFaultKind::Refused, "refused", "4xx"},
        {"400", answer(400), false, TokenFaultKind::Refused, "refused", "4xx"},
        {"499", answer(499), false, TokenFaultKind::Refused, "refused", "4xx"},
        {"500", answer(500), false, TokenFaultKind::Unavailable, "unavailable", "5xx"},
        {"599", answer(599), false, TokenFaultKind::Unavailable, "unavailable", "5xx"},
        {"408", answer(408), false, TokenFaultKind::Unavailable, "unavailable", "4xx"},
        {"425", answer(425), false, TokenFaultKind::Unavailable, "unavailable", "4xx"},
        {"429", answer(429), false, TokenFaultKind::Unavailable, "unavailable", "4xx"},
        {"200 with no JSON", answer(200, "<html>"), false, TokenFaultKind::InvalidResponse,
         "invalid_response", "2xx"},
        {"200 with no token", answer(200, "{\"token_type\":\"bearer\"}"), false,
         TokenFaultKind::InvalidResponse, "invalid_response", "2xx"},
        {"200 with a mac token", answer(200, "{\"access_token\":\"t\",\"token_type\":\"mac\"}"),
         false, TokenFaultKind::InvalidResponse, "invalid_response", "2xx"},
        {"200 with an encoded body", encoded, false, TokenFaultKind::InvalidResponse,
         "invalid_response", "2xx"},
        {"201", answer(201, token_json(kToken)), false, TokenFaultKind::InvalidResponse,
         "invalid_response", "2xx"},
        {"204", answer(204), false, TokenFaultKind::InvalidResponse, "invalid_response", "2xx"},
        {"302", answer(302, "", {{"Location", "https://elsewhere.example.test/"}}), false,
         TokenFaultKind::InvalidResponse, "invalid_response", "3xx"},
        {"100", answer(100), false, TokenFaultKind::InvalidResponse, "invalid_response", "none"},
        {"600", answer(600), false, TokenFaultKind::InvalidResponse, "invalid_response", "none"},
        {"not sent", no_answer(SendOutcome::NotSent, OutcomeReason::DestinationRefused), false,
         TokenFaultKind::Unavailable, "unavailable", "none"},
        {"ambiguous", no_answer(SendOutcome::Ambiguous, OutcomeReason::DeadlineExceeded), false,
         TokenFaultKind::Unavailable, "unavailable", "none"},
    };
    for (const auto& row : rows) {
        INFO(row.what);
        ScriptedTransport transport;
        transport.handler = [&row](const PreparedRequest&) {
            return row.result;
        };
        const TokenCall call = call_on(transport);
        CHECK(transport.calls == 1);
        CHECK(call.token.has_value() == row.token);
        REQUIRE(call.note.has_value());
        CHECK(call.note->result == row.label);
        CHECK(call.note->status_class == row.status_class);
        if (row.token) {
            CHECK(text_of(call.token->token.span()) == kToken);
            CHECK(call.token->lifetime == 1799s);
        } else {
            CHECK(call.kind == row.kind);
        }
    }
}

TEST_CASE("T-TOK call: Retry-After is read from the statuses that may carry one and no other",
          "[outbound_token]") {
    const auto retry_of = [](int status, std::string body, Headers headers) {
        ScriptedTransport transport;
        transport.handler = [&](const PreparedRequest&) {
            return answer(status, body, headers);
        };
        return call_on(transport).retry_after;
    };
    for (const int status : {408, 425, 429, 500, 503, 599}) {
        INFO(status);
        const auto retry = retry_of(status, "", {{"Retry-After", "120"}});
        REQUIRE(retry.has_value());
        CHECK(retry->delay == 120s);
        CHECK_FALSE(retry_of(status, "", {}).has_value());
    }
    for (const int status : {400, 401, 404, 201, 302}) {
        INFO(status);
        CHECK_FALSE(retry_of(status, "", {{"Retry-After", "120"}}).has_value());
    }
    CHECK_FALSE(retry_of(200, token_json(kToken), {{"Retry-After", "120"}}).has_value());
    CHECK_FALSE(retry_of(200, "<html>", {{"Retry-After", "120"}}).has_value());
}

TEST_CASE(
    "T-TOK call: the request is the one the builder makes, in both client authentication styles",
    "[outbound_token]") {
    for (const auto style : {OAuthClientAuth::Basic, OAuthClientAuth::Form}) {
        INFO((style == OAuthClientAuth::Basic ? "basic" : "form"));
        OAuthSettings oauth = oauth_with(style);
        oauth.scope = "records.read records.write";
        oauth.extra = {{"audience", "records"}};
        const auto expected = build_token_request(oauth, "https", DestinationPolicy::public_only(),
                                                  bytes_of(kClientId), bytes_of(kClientSecret));
        REQUIRE(expected.has_value());

        ScriptedTransport transport;
        transport.handler = [](const PreparedRequest&) {
            return answer(200, token_json(kToken));
        };
        const OpenedCredential credential = opened(kClientId, kClientSecret);
        const TokenCall call =
            call_token_endpoint(transport, oauth, "https", DestinationPolicy::public_only(),
                                std::nullopt, credential, 10s);
        REQUIRE(call.token.has_value());
        REQUIRE(transport.requests.size() == 1);
        const auto& sent = transport.requests[0];
        CHECK(sent.url == expected->url);
        CHECK(sent.method == "POST");
        CHECK(sent.headers == expected->headers);
        CHECK(sent.body == expected->body);
        CHECK(sent.content_type == "application/x-www-form-urlencoded");
        CHECK(sent.policy.tier() == DestinationPolicy::AddressTier::PublicOnly);
        if (style == OAuthClientAuth::Basic) {
            REQUIRE(sent.headers.size() == 2);
            CHECK(sent.headers[1].first == "Authorization");
            CHECK(sent.headers[1].second == kBasicHeader);
        } else {
            CHECK(sent.headers.size() == 1);
        }
    }
}

TEST_CASE("T-TOK call: the policy and the scheme are the caller's, the deadline starts at the call",
          "[outbound_token]") {
    ScriptedTransport transport;
    transport.handler = [](const PreparedRequest&) {
        return answer(200, token_json(kToken));
    };
    const OpenedCredential credential = opened(kClientId, kClientSecret);
    const auto before = Clk::now();
    const TokenCall call =
        call_token_endpoint(transport, oauth_with(OAuthClientAuth::Basic), "http",
                            DestinationPolicy::legacy_delivery(), std::nullopt, credential, 250ms);
    const auto after = Clk::now();
    REQUIRE(call.token.has_value());
    REQUIRE(transport.requests.size() == 1);
    CHECK(transport.requests[0].url == "http://login.example.test:443/oauth/token");
    CHECK(transport.requests[0].policy.tier() == DestinationPolicy::AddressTier::LegacyDelivery);
    REQUIRE(transport.deadlines.size() == 1);
    CHECK(transport.deadlines[0].at >= before + 250ms);
    CHECK(transport.deadlines[0].at <= after + 250ms);
}

TEST_CASE("T-TOK call: a credential the style cannot send makes no call and leaves no note",
          "[outbound_token]") {
    struct Row {
        OAuthClientAuth style;
        std::string_view id;
        std::string_view secret;
    };
    const Row rows[] = {
        {OAuthClientAuth::Basic, "client-id", "has+reserved@bytes"},
        {OAuthClientAuth::Basic, "a b", "secret"},
        {OAuthClientAuth::Form, "client-id", ""},
        {OAuthClientAuth::Form, "client:id", "secret"},
        {OAuthClientAuth::Form, "client-id", "sec\tret"},
    };
    for (const auto& row : rows) {
        INFO(row.id << " " << row.secret.size());
        ScriptedTransport transport;
        transport.handler = [](const PreparedRequest&) {
            return answer(200, token_json(kToken));
        };
        const TokenCall call = call_on(transport, row.style, 10s, row.id, row.secret);
        CHECK(transport.calls == 0);
        CHECK_FALSE(call.token.has_value());
        CHECK(call.kind == TokenFaultKind::Refused);
        CHECK_FALSE(call.note.has_value());
        CHECK_FALSE(call.retry_after.has_value());
    }
}

TEST_CASE("T-TOK call: an exception from the transport reaches the caller, and nothing is kept",
          "[outbound_token]") {
    ScriptedTransport transport;
    transport.handler = [](const PreparedRequest&) -> SendResult {
        throw std::runtime_error("transport blew up");
    };
    CHECK_THROWS_AS(call_on(transport), std::runtime_error);
    CHECK(transport.calls == 1);
    // No state: the next call is a call of its own.
    transport.handler = [](const PreparedRequest&) {
        return answer(200, token_json(kToken));
    };
    CHECK(call_on(transport).token.has_value());
    CHECK(call_on(transport).token.has_value());
    CHECK(transport.calls == 3);
}

TEST_CASE("T-TOK call: a vendor that echoes the credentials leaves them out of the result",
          "[outbound_token][security]") {
    yuzu::test::LogCapture logs;
    std::string seen;
    {
        ScriptedTransport transport;
        transport.handler = [](const PreparedRequest&) {
            return answer(401,
                          "{\"error\":\"invalid_client\",\"error_description\":\"" +
                              std::string{kClientSecret} + " " + std::string{kClientId} + " " +
                              std::string{kToken} + "\"}",
                          {{"X-Echo", std::string{kClientSecret}}, {"Retry-After", "30"}});
        };
        const TokenCall call = call_on(transport);
        REQUIRE_FALSE(call.token.has_value());
        REQUIRE(call.note.has_value());
        seen = token_fetch_audit_detail(7, *call.note);
        seen += ' ';
        seen += token_fault_kind_name(call.kind);
    }
    logs.stop();
    expect_no_needle(seen, all_needles());
    expect_no_needle(logs.text(), all_needles());
}

// ==================================================================================================
// Rejected and accepted tokens
// ==================================================================================================

TEST_CASE("T-TOK reject: a token never accepted is dropped and the caller holds",
          "[outbound_token]") {
    Rig rig;
    const Connection c = make_connection();
    auto lease = rig.source->acquire(c);
    REQUIRE(lease.has_value());
    CHECK(rig.source->report_rejected(c.id, lease->generation()) == RejectAction::Hold);
    CHECK(rig.source->cached() == 0);
    CHECK(rig.rejections("hold") == 1);
    CHECK(rig.rejections("refresh") == 0);
    auto next = rig.source->acquire(c);
    REQUIRE(next.has_value());
    CHECK(next->generation() != lease->generation());
}

TEST_CASE("T-TOK reject: a token that was accepted before is dropped and refreshed",
          "[outbound_token]") {
    Rig rig;
    const Connection c = make_connection();
    auto lease = rig.source->acquire(c);
    REQUIRE(lease.has_value());
    rig.source->report_accepted(c.id, lease->generation());
    CHECK(rig.source->report_rejected(c.id, lease->generation()) == RejectAction::Refresh);
    CHECK(rig.source->cached() == 0);
    CHECK(rig.rejections("refresh") == 1);
    // The new token has not been accepted yet: one early retry per token, no more.
    auto next = rig.source->acquire(c);
    REQUIRE(next.has_value());
    CHECK(rig.transport.calls == 2);
    CHECK(rig.source->report_rejected(c.id, next->generation()) == RejectAction::Hold);
}

TEST_CASE("T-TOK reject: a generation that is not the cached one changes nothing",
          "[outbound_token]") {
    Rig rig;
    const Connection c = make_connection();
    auto lease = rig.source->acquire(c);
    REQUIRE(lease.has_value());
    rig.source->report_accepted(c.id, lease->generation() + 100); // another token's acceptance
    CHECK(rig.source->report_rejected(c.id, lease->generation() + 100) == RejectAction::Hold);
    CHECK(rig.source->cached() == 1);
    // The acceptance of another generation did not prove this token.
    CHECK(rig.source->report_rejected(c.id, lease->generation()) == RejectAction::Hold);
    CHECK(rig.source->report_rejected(12345, 1) == RejectAction::Hold);
}

// ==================================================================================================
// Single-flight, with real threads
// ==================================================================================================

namespace {

using Result = std::expected<TokenLease, TokenFault>;

/// Leaves a test with no thread running. Declare it after the threads it adopts and after the gate
/// they may wait on. When the scope ends, including by a failed REQUIRE, it opens the gate (if one
/// was given) and joins every adopted thread that is still joinable, so a failed assertion cannot
/// destroy a joinable `std::thread`.
class ThreadJoiner {
public:
    explicit ThreadJoiner(Gate* gate = nullptr) : gate_(gate) {}
    ThreadJoiner(const ThreadJoiner&) = delete;
    ThreadJoiner& operator=(const ThreadJoiner&) = delete;
    ~ThreadJoiner() {
        if (gate_ != nullptr)
            gate_->release();
        for (auto* t : singles_) {
            if (t->joinable())
                t->join();
        }
        for (auto* v : groups_) {
            for (auto& t : *v) {
                if (t.joinable())
                    t.join();
            }
        }
    }
    void adopt(std::thread& t) { singles_.push_back(&t); }
    void adopt(std::vector<std::thread>& v) { groups_.push_back(&v); }

private:
    Gate* gate_;
    std::vector<std::thread*> singles_;
    std::vector<std::vector<std::thread>*> groups_;
};

/// Runs `body` on a test thread so that no exception leaves the thread: an exception sets
/// `escaped`, which the test thread checks after the join, so a thread that throws fails an
/// assertion and never reaches `std::terminate`.
template <class F> void run_caught(std::atomic<bool>& escaped, F&& body) {
    try {
        body();
    } catch (...) {
        escaped = true;
    }
}

/// Runs `n` callers of `acquire(c)` at once and returns their results once `release` was called
/// after the first transport call began.
[[nodiscard]] std::vector<std::optional<Result>> run_callers(Rig& rig, Gate& gate,
                                                             const Connection& c, int n) {
    std::vector<std::optional<Result>> results(static_cast<std::size_t>(n));
    std::atomic<int> entered{0};
    std::atomic<bool> escaped{false};
    std::vector<std::thread> threads;
    ThreadJoiner joiner(&gate);
    joiner.adopt(threads);
    for (int i = 0; i < n; ++i) {
        threads.emplace_back([&, i] {
            ++entered;
            run_caught(escaped, [&] {
                results[static_cast<std::size_t>(i)].emplace(rig.source->acquire(c));
            });
        });
    }
    CHECK(wait_for([&] { return entered == n; }));
    CHECK(wait_for([&] { return rig.transport.calls >= 1; }));
    std::this_thread::sleep_for(150ms); // the others reach the wait
    gate.release();
    for (auto& t : threads)
        t.join();
    CHECK_FALSE(escaped.load());
    return results;
}

} // namespace

TEST_CASE("T-TOK single-flight: sixteen callers make one call and share its token",
          "[outbound_token]") {
    Rig rig;
    Gate gate;
    rig.transport.handler = [&gate](const PreparedRequest&) {
        gate.wait();
        return answer(200, token_json(kToken));
    };
    const auto results = run_callers(rig, gate, make_connection(), 16);
    CHECK(rig.transport.calls == 1);
    CHECK(rig.opens == 1);
    int fetchers = 0;
    std::uint64_t generation = 0;
    for (const auto& r : results) {
        REQUIRE(r.has_value());
        REQUIRE(r->has_value());
        CHECK(lease_text(**r) == kToken);
        if ((*r)->fetch())
            ++fetchers;
        if (generation == 0)
            generation = (*r)->generation();
        CHECK((*r)->generation() == generation);
    }
    CHECK(fetchers == 1);
    CHECK(rig.cache("miss") == 1);
    CHECK(rig.cache("joined") + rig.cache("hit") == 15);
    CHECK(rig.cache("joined") >= 1);
}

TEST_CASE("T-TOK single-flight: when the call fails every caller gets the fault, from one call",
          "[outbound_token]") {
    Rig rig;
    Gate gate;
    rig.transport.handler = [&gate](const PreparedRequest&) {
        gate.wait();
        return answer(503);
    };
    const auto results = run_callers(rig, gate, make_connection(), 16);
    CHECK(rig.transport.calls == 1);
    int fetchers = 0;
    for (const auto& r : results) {
        REQUIRE(r.has_value());
        REQUIRE_FALSE(r->has_value());
        CHECK(r->error().kind == TokenFaultKind::Unavailable);
        CHECK(r->error().retry_in >= 1s);
        if (r->error().fetch)
            ++fetchers;
    }
    CHECK(fetchers == 1);
}

TEST_CASE("T-TOK single-flight: a caller that waits too long is told to wait, and starts no call",
          "[outbound_token]") {
    Rig rig{100ms};
    Gate gate;
    rig.transport.handler = [&gate](const PreparedRequest&) {
        gate.wait();
        return answer(200, token_json(kToken));
    };
    std::optional<Result> first;
    std::atomic<bool> escaped{false};
    std::thread fetcher([&] {
        run_caught(escaped, [&] { first.emplace(rig.source->acquire(make_connection())); });
    });
    ThreadJoiner joiner(&gate);
    joiner.adopt(fetcher);
    REQUIRE(wait_for([&] { return rig.transport.calls == 1; }));

    const auto started = Clk::now();
    const auto waited = rig.source->acquire(make_connection());
    const auto took = Clk::now() - started;
    REQUIRE_FALSE(waited.has_value());
    CHECK(waited.error().kind == TokenFaultKind::Unavailable);
    CHECK(waited.error().retry_in == kTokenWaitFault);
    CHECK_FALSE(waited.error().fetch.has_value());
    CHECK(took >= 90ms);
    CHECK(took < 5s);
    CHECK(rig.transport.calls == 1);

    gate.release();
    fetcher.join();
    CHECK_FALSE(escaped.load());
    REQUIRE(first.has_value());
    CHECK(first->has_value());
}

TEST_CASE("T-TOK single-flight: an exception in the call resets the entry and wakes the waiters",
          "[outbound_token]") {
    Rig rig;
    Gate gate;
    rig.transport.handler = [&gate](const PreparedRequest&) -> SendResult {
        gate.wait();
        throw std::runtime_error("transport blew up");
    };
    std::atomic<bool> threw{false};
    std::atomic<bool> escaped{false};
    std::atomic<bool> waiter_threw{false};
    std::optional<Result> waiter_result;
    std::thread waiter; // started below; declared here so the joiner is destroyed first
    std::thread fetcher([&] {
        run_caught(escaped, [&] {
            try {
                (void)rig.source->acquire(make_connection());
            } catch (const std::runtime_error&) {
                threw = true;
            }
        });
    });
    ThreadJoiner joiner(&gate);
    joiner.adopt(fetcher);
    joiner.adopt(waiter);
    REQUIRE(wait_for([&] { return rig.transport.calls == 1; }));
    waiter = std::thread([&] {
        run_caught(waiter_threw,
                   [&] { waiter_result.emplace(rig.source->acquire(make_connection())); });
    });
    std::this_thread::sleep_for(100ms);
    gate.release();
    fetcher.join();
    waiter.join();

    CHECK(threw.load());
    CHECK_FALSE(escaped.load());
    CHECK_FALSE(waiter_threw.load());
    REQUIRE(waiter_result.has_value());
    REQUIRE_FALSE(waiter_result->has_value());
    CHECK(waiter_result->error().kind == TokenFaultKind::Unavailable);
    CHECK(waiter_result->error().retry_in == kTokenWaitFault);
    CHECK(rig.transport.calls == 1);

    // The entry is usable again once the short wait is over.
    rig.transport.handler = [](const PreparedRequest&) {
        return answer(200, token_json(kToken));
    };
    rig.clock.advance(kTokenWaitFault);
    REQUIRE(rig.source->acquire(make_connection()).has_value());
    CHECK(rig.transport.calls == 2);
}

TEST_CASE("T-TOK single-flight: an exception before the call leaves the entry usable",
          "[outbound_token]") {
    // The open function runs after the entry is marked fetching and before the transport call, so
    // an exception from it is the nearest test of a fetch that ends before the call. (The metrics
    // registry has no seam that throws, so a throwing metric update is not driven here.)
    Rig rig;
    rig.open_throws = true;
    bool threw = false;
    try {
        (void)rig.source->acquire(make_connection());
    } catch (const std::runtime_error&) {
        threw = true;
    }
    CHECK(threw);
    CHECK(rig.transport.calls == 0);

    // The entry is not left fetching: the next caller is told the short wait at once, without
    // waiting for a fetch that is gone and without a call.
    const auto early = rig.source->acquire(make_connection());
    REQUIRE_FALSE(early.has_value());
    CHECK(early.error().kind == TokenFaultKind::Unavailable);
    CHECK(early.error().retry_in <= kTokenWaitFault);
    CHECK(rig.opens == 1);

    // Once the short wait is over, the next caller fetches.
    rig.open_throws = false;
    rig.clock.advance(kTokenWaitFault);
    REQUIRE(rig.source->acquire(make_connection()).has_value());
    CHECK(rig.transport.calls == 1);
    CHECK(rig.opens == 2);
}

TEST_CASE("T-TOK single-flight: two connections fetch at the same time", "[outbound_token]") {
    Rig rig;
    std::mutex mu;
    std::condition_variable cv;
    int inflight = 0;
    int peak = 0;
    rig.transport.handler = [&](const PreparedRequest&) {
        std::unique_lock lock(mu);
        ++inflight;
        peak = std::max(peak, inflight);
        cv.notify_all();
        cv.wait_for(lock, 5s, [&] { return inflight >= 2; });
        return answer(200, token_json(kToken));
    };
    std::optional<Result> a;
    std::optional<Result> b;
    std::atomic<bool> escaped{false};
    std::thread ta(
        [&] { run_caught(escaped, [&] { a.emplace(rig.source->acquire(make_connection(1))); }); });
    std::thread tb(
        [&] { run_caught(escaped, [&] { b.emplace(rig.source->acquire(make_connection(2))); }); });
    ThreadJoiner joiner;
    joiner.adopt(ta);
    joiner.adopt(tb);
    ta.join();
    tb.join();
    CHECK_FALSE(escaped.load());
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    CHECK(a->has_value());
    CHECK(b->has_value());
    CHECK(peak == 2);
    CHECK(rig.transport.calls == 2);
}

// ==================================================================================================
// Metrics and the leak scan
// ==================================================================================================

TEST_CASE("T-TOK metrics: the four series are described and pre-seeded", "[outbound_token]") {
    Rig rig;
    const std::string text = rig.metrics.serialize();
    for (const char* name :
         {"yuzu_server_outbound_token_fetches_total", "yuzu_server_outbound_token_cache_total",
          "yuzu_server_outbound_token_rejections_total", "yuzu_server_outbound_tokens_cached"}) {
        INFO(name);
        CHECK(text.find(std::string{"# HELP "} + name + " ") != std::string::npos);
    }
    for (const char* label : {"\"ok\"", "\"refused\"", "\"unavailable\"", "\"invalid_response\"",
                              "\"hit\"", "\"miss\"", "\"joined\"", "\"refresh\"", "\"hold\""}) {
        INFO(label);
        CHECK(text.find(label) != std::string::npos);
    }
    CHECK(std::ranges::all_of(text, [](char c) { return static_cast<unsigned char>(c) < 0x80; }));
}

TEST_CASE(
    "T-TOK leak: no secret, id or token reaches a fault, an audit text, a metric or a log line",
    "[outbound_token][security]") {
    yuzu::test::LogCapture logs;
    {
        Rig rig;
        const Connection c = make_connection();
        std::vector<std::string> seen;
        auto lease = rig.source->acquire(c);
        REQUIRE(lease.has_value());
        REQUIRE(lease->fetch().has_value());
        seen.push_back(token_fetch_audit_detail(c.id, *lease->fetch()));
        rig.source->report_accepted(c.id, lease->generation());
        (void)rig.source->report_rejected(c.id, lease->generation());

        rig.transport.handler = [](const PreparedRequest&) {
            return answer(400,
                          "{\"error\":\"invalid_client\",\"error_description\":\"" +
                              std::string{kClientSecret} + " " + std::string{kClientId} + " " +
                              std::string{kToken} + "\"}",
                          {{"X-Echo", std::string{kClientSecret}}});
        };
        const auto refused = rig.source->acquire(c);
        REQUIRE_FALSE(refused.has_value());
        seen.push_back(fault_text(refused.error()));
        rig.open_error = ConnectionError::CredentialMismatch;
        rig.clock.advance(kAuthHold);
        const auto mismatch = rig.source->acquire(make_connection(8));
        REQUIRE_FALSE(mismatch.has_value());
        seen.push_back(fault_text(mismatch.error()));
        seen.push_back(rig.metrics.serialize());

        const auto needles = all_needles();
        for (const auto& s : seen)
            expect_no_needle(s, needles);
    }
    logs.stop();
    expect_no_needle(logs.text(), all_needles());
}

// ==================================================================================================
// The wire: the real transport against the fake vendor
// ==================================================================================================

namespace {

[[nodiscard]] std::vector<std::string> header_values_of(const std::string& head,
                                                        std::string_view name) {
    std::vector<std::string> out;
    std::size_t at = head.find("\r\n");
    while (at != std::string::npos) {
        const std::size_t start = at + 2;
        const std::size_t end = head.find("\r\n", start);
        if (end == std::string::npos || end == start)
            break;
        const std::string line = head.substr(start, end - start);
        const auto colon = line.find(':');
        if (colon != std::string::npos && line.size() > name.size() &&
            std::equal(name.begin(), name.end(), line.begin(),
                       [](char a, char b) {
                           return std::tolower(static_cast<unsigned char>(a)) ==
                                  std::tolower(static_cast<unsigned char>(b));
                       }) &&
            colon == name.size()) {
            auto v = line.substr(colon + 1);
            while (!v.empty() && v.front() == ' ')
                v.erase(v.begin());
            out.push_back(v);
        }
        at = end;
    }
    return out;
}

/// This server's own addresses as a test sets them; `rules()` borrows this object.
struct OwnSet {
    std::vector<std::string> addresses;
    bool unknown{false}; ///< every read answers "could not be determined"
    std::atomic<int> reads{0};
    [[nodiscard]] std::shared_ptr<const yuzu::server::AddressRules> rules() {
        yuzu::server::AddressRules r;
        r.own_addresses = [this]() -> std::optional<std::set<yuzu::server::net::IpAddr>> {
            ++reads;
            if (unknown)
                return std::nullopt;
            std::set<yuzu::server::net::IpAddr> out;
            for (const auto& text : addresses)
                out.insert(*yuzu::server::net::parse_ip_addr(text));
            return out;
        };
        return std::make_shared<const yuzu::server::AddressRules>(std::move(r));
    }
};

struct WireRig {
    std::unique_ptr<fv::Listener> listener;
    std::unique_ptr<HttplibOutboundTransport> transport;
    std::unique_ptr<OAuthTokenSource> source;
    std::string client_id{"wire-client"};
    std::string client_secret{"Wire-Secret_9"};

    explicit WireRig(fv::ListenerOptions options, std::chrono::milliseconds deadline = 3s,
                     std::shared_ptr<const yuzu::server::AddressRules> rules = {}) {
        listener = std::make_unique<fv::Listener>(std::move(options));
        REQUIRE(listener->ok());
        auto config = tst::test_config();
        config.address_rules = std::move(rules);
        transport = std::make_unique<HttplibOutboundTransport>(
            config, tst::fixed_lookup({"127.0.0.1"}), std::make_shared<tst::net::ResolverPool>());
        source = std::make_unique<OAuthTokenSource>(OAuthTokenSource::Config{
            .transport = *transport,
            .open = [this](const Connection&) -> std::expected<OpenedCredential, ConnectionError> {
                return opened(client_id, client_secret);
            },
            .now = {},
            .jitter = {},
            .metrics = nullptr,
            .url_scheme = "http",
            .policy = DestinationPolicy::legacy_delivery(),
            .fetch_deadline = deadline,
            .wait_timeout = 15s});
    }

    [[nodiscard]] Connection connection(OAuthClientAuth style = OAuthClientAuth::Basic,
                                        std::string path = "/oauth/token") const {
        Connection c = make_connection();
        c.spec.oauth.token_host = "127.0.0.1";
        c.spec.oauth.token_port = static_cast<std::uint16_t>(listener->port());
        c.spec.oauth.token_path = std::move(path);
        c.spec.oauth.client_auth = style;
        return c;
    }

    [[nodiscard]] std::vector<fv::ConnectionRecord> records(std::size_t n) const {
        return tst::settled(*listener, n);
    }
};

[[nodiscard]] fv::ListenerOptions answering(fv::Script script) {
    fv::ListenerOptions options;
    options.fallback = std::move(script);
    return options;
}

} // namespace

TEST_CASE("T-TOK wire: the basic style on the wire", "[outbound_token][outbound_contract]") {
    WireRig rig{answering(fv::Script::token_response("wire-token-1", 1799))};
    const auto lease = rig.source->acquire(rig.connection());
    REQUIRE(lease.has_value());
    CHECK(lease_text(*lease) == "wire-token-1");

    const auto cs = rig.records(1);
    REQUIRE(cs.size() == 1);
    const auto& head = cs[0].request_head;
    CHECK(head.substr(0, head.find("\r\n")) == "POST /oauth/token HTTP/1.1");
    CHECK(header_values_of(head, "Authorization") ==
          std::vector<std::string>{"Basic d2lyZS1jbGllbnQ6V2lyZS1TZWNyZXRfOQ=="});
    CHECK(header_values_of(head, "Content-Type") ==
          std::vector<std::string>{"application/x-www-form-urlencoded"});
    CHECK(header_values_of(head, "Accept") == std::vector<std::string>{"application/json"});
    CHECK(cs[0].request_body == "grant_type=client_credentials");
    CHECK(cs[0].body_complete);
}

TEST_CASE("T-TOK wire: the form style with a scope and an extra field",
          "[outbound_token][outbound_contract]") {
    WireRig rig{answering(fv::Script::token_response("wire-token-2", 600))};
    Connection c = rig.connection(OAuthClientAuth::Form);
    c.spec.oauth.scope = "records.read records.write";
    c.spec.oauth.extra = {{"audience", "records"}};
    REQUIRE(rig.source->acquire(c).has_value());

    const auto cs = rig.records(1);
    REQUIRE(cs.size() == 1);
    CHECK(cs[0].request_body ==
          "grant_type=client_credentials&scope=records.read%20records.write"
          "&client_id=wire-client&client_secret=Wire-Secret_9&audience=records");
    CHECK(header_values_of(cs[0].request_head, "Authorization").empty());
}

TEST_CASE("T-TOK wire: the secret of the basic style is nowhere in the request body",
          "[outbound_token][outbound_contract][security]") {
    WireRig rig{answering(fv::Script::token_response("wire-token-3", 600))};
    REQUIRE(rig.source->acquire(rig.connection()).has_value());
    const auto cs = rig.records(1);
    REQUIRE(cs.size() == 1);
    for (const auto& n : spellings(rig.client_secret))
        CHECK(cs[0].request_body.find(n) == std::string::npos);
    for (const auto& n : spellings(rig.client_id))
        CHECK(cs[0].request_body.find(n) == std::string::npos);
}

TEST_CASE("T-TOK wire: a refusal, a server error and an unparseable answer",
          "[outbound_token][outbound_contract]") {
    struct Row {
        int status;
        std::string body;
        TokenFaultKind kind;
    };
    const std::vector<Row> rows = {
        {401, "{\"error\":\"invalid_client\"}", TokenFaultKind::Refused},
        {500, "", TokenFaultKind::Unavailable},
        {200, "not json", TokenFaultKind::InvalidResponse},
    };
    for (const auto& row : rows) {
        INFO(row.status);
        fv::Response r;
        r.status = row.status;
        r.body = row.body;
        WireRig rig{answering(fv::Script::respond(r))};
        const auto lease = rig.source->acquire(rig.connection());
        REQUIRE_FALSE(lease.has_value());
        CHECK(lease.error().kind == row.kind);
        CHECK(rig.records(1).size() == 1);
        CHECK(rig.listener->accepted() == 1);
    }
}

TEST_CASE("T-TOK wire: a slow endpoint ends at the deadline",
          "[outbound_token][outbound_contract]") {
    fv::Script slow = fv::Script::token_response("late", 600);
    slow.pause = 3000ms;
    WireRig rig{answering(slow), 500ms};
    const auto started = Clk::now();
    const auto lease = rig.source->acquire(rig.connection());
    const auto took = Clk::now() - started;
    REQUIRE_FALSE(lease.has_value());
    CHECK(lease.error().kind == TokenFaultKind::Unavailable);
    CHECK(took < 2500ms);
    CHECK(rig.records(1).size() == 1);
    CHECK(rig.listener->accepted() == 1);
}

TEST_CASE("T-TOK wire: a redirect is not followed", "[outbound_token][outbound_contract]") {
    fv::Listener target;
    REQUIRE(target.ok());
    WireRig rig{answering(fv::Script::redirect(302, target.url("/steal")))};
    const auto lease = rig.source->acquire(rig.connection());
    REQUIRE_FALSE(lease.has_value());
    CHECK(lease.error().kind == TokenFaultKind::InvalidResponse);
    CHECK(rig.records(1).size() == 1);
    std::this_thread::sleep_for(tst::kQuiet);
    CHECK(target.accepted() == 0);
}

TEST_CASE("T-TOK wire: an answer over 16 KiB or without an end is not read as a token",
          "[outbound_token][outbound_contract]") {
    SECTION("a body over 16 KiB") {
        WireRig rig{answering(fv::Script::token_response(
            "wire-token-4", 600, "\"pad\":\"" + std::string(kMaxTokenResponseBytes, 'x') + "\""))};
        const auto lease = rig.source->acquire(rig.connection());
        REQUIRE_FALSE(lease.has_value());
        CHECK(lease.error().kind == TokenFaultKind::InvalidResponse);
    }
    SECTION("a body that never ends") {
        fv::Response r;
        r.framing = fv::Framing::Chunked;
        r.body = "{";
        r.endless = true;
        WireRig rig{answering(fv::Script::respond(r)), 4000ms};
        const auto lease = rig.source->acquire(rig.connection());
        REQUIRE_FALSE(lease.has_value());
        CHECK(lease.error().kind == TokenFaultKind::Unavailable);
    }
}

TEST_CASE("T-TOK wire: an endpoint that echoes the credentials leaks nothing",
          "[outbound_token][outbound_contract][security]") {
    yuzu::test::LogCapture logs;
    std::string echoed;
    {
        fv::Response r;
        r.status = 401;
        r.headers.emplace_back("X-Echo", "Wire-Secret_9");
        r.body = "{\"error\":\"invalid_client\",\"error_description\":\"wire-client Wire-Secret_9 "
                 "Basic d2lyZS1jbGllbnQ6V2lyZS1TZWNyZXRfOQ==\"}";
        WireRig rig{answering(fv::Script::respond(r))};
        const auto lease = rig.source->acquire(rig.connection());
        REQUIRE_FALSE(lease.has_value());
        echoed = fault_text(lease.error());
        (void)rig.records(1);
    }
    logs.stop();
    std::vector<std::string> needles = spellings("Wire-Secret_9");
    for (auto& n : spellings("wire-client"))
        needles.push_back(std::move(n));
    needles.push_back("d2lyZS1jbGllbnQ6V2lyZS1TZWNyZXRfOQ==");
    expect_no_needle(echoed, needles);
    expect_no_needle(logs.text(), needles);
}

TEST_CASE(
    "T-TOK wire: two endpoint styles run through the same code with only connection data differing",
    "[outbound_token][outbound_contract]") {
    struct Style {
        const char* label;
        OAuthClientAuth auth;
        std::string path;
        std::string scope;
        std::string extra_members; // extra members the endpoint adds to its answer
        bool expects_authorization;
        std::string expected_body;
    };
    const std::vector<Style> styles = {
        {"header credentials", OAuthClientAuth::Basic, "/oauth/token", "", "", true,
         "grant_type=client_credentials"},
        {"body credentials", OAuthClientAuth::Form, "/v2/auth/issue", "api",
         "\"instance_url\":\"https://elsewhere.example.test\",\"signature\":\"s\"", false,
         "grant_type=client_credentials&scope=api&client_id=wire-client&client_secret=Wire-Secret_"
         "9"},
    };
    for (const auto& s : styles) {
        INFO(s.label);
        WireRig rig{answering(fv::Script::token_response("neutral-token", 1799, s.extra_members))};
        Connection c = rig.connection(s.auth, s.path);
        c.spec.oauth.scope = s.scope;
        const auto lease = rig.source->acquire(c);
        REQUIRE(lease.has_value());
        CHECK(lease_text(*lease) == "neutral-token");
        const auto cs = rig.records(1);
        REQUIRE(cs.size() == 1);
        CHECK(cs[0].request_head.substr(0, cs[0].request_head.find("\r\n")) ==
              "POST " + s.path + " HTTP/1.1");
        CHECK(cs[0].request_body == s.expected_body);
        CHECK(header_values_of(cs[0].request_head, "Authorization").empty() !=
              s.expects_authorization);
    }
}

// ==================================================================================================
// One call, on the wire
// ==================================================================================================

namespace {

/// A fake vendor and the real transport, for a call of `call_token_endpoint` with no source.
struct CallWire {
    std::unique_ptr<fv::Listener> listener;
    std::unique_ptr<HttplibOutboundTransport> transport;

    explicit CallWire(fv::ListenerOptions options,
                      std::shared_ptr<const yuzu::server::AddressRules> rules = {}) {
        listener = std::make_unique<fv::Listener>(std::move(options));
        REQUIRE(listener->ok());
        auto config = tst::test_config();
        config.address_rules = std::move(rules);
        transport = std::make_unique<HttplibOutboundTransport>(
            config, tst::fixed_lookup({"127.0.0.1"}), std::make_shared<tst::net::ResolverPool>());
    }

    [[nodiscard]] OAuthSettings oauth(OAuthClientAuth style) const {
        OAuthSettings out = make_connection().spec.oauth;
        out.token_host = "127.0.0.1";
        out.token_port = static_cast<std::uint16_t>(listener->port());
        out.token_path = "/oauth/token";
        out.client_auth = style;
        return out;
    }

    [[nodiscard]] TokenCall call(OAuthClientAuth style, const DestinationPolicy& policy,
                                 std::chrono::milliseconds deadline = 3s) const {
        const OpenedCredential credential = opened("wire-client", "Wire-Secret_9");
        return call_token_endpoint(*transport, oauth(style), "http", policy, std::nullopt,
                                   credential, deadline);
    }
};

} // namespace

TEST_CASE("T-TOK call wire: both client authentication styles send what the sender sends",
          "[outbound_token][outbound_contract]") {
    {
        CallWire rig{answering(fv::Script::token_response("wire-token-5", 1799))};
        const TokenCall call =
            rig.call(OAuthClientAuth::Basic, DestinationPolicy::legacy_delivery());
        REQUIRE(call.token.has_value());
        CHECK(text_of(call.token->token.span()) == "wire-token-5");
        const auto cs = tst::settled(*rig.listener, 1);
        REQUIRE(cs.size() == 1);
        CHECK(cs[0].request_head.substr(0, cs[0].request_head.find("\r\n")) ==
              "POST /oauth/token HTTP/1.1");
        CHECK(header_values_of(cs[0].request_head, "Authorization") ==
              std::vector<std::string>{"Basic d2lyZS1jbGllbnQ6V2lyZS1TZWNyZXRfOQ=="});
        CHECK(cs[0].request_body == "grant_type=client_credentials");
    }
    {
        CallWire rig{answering(fv::Script::token_response("wire-token-6", 600))};
        const TokenCall call =
            rig.call(OAuthClientAuth::Form, DestinationPolicy::legacy_delivery());
        REQUIRE(call.token.has_value());
        const auto cs = tst::settled(*rig.listener, 1);
        REQUIRE(cs.size() == 1);
        CHECK(cs[0].request_body ==
              "grant_type=client_credentials&client_id=wire-client&client_secret=Wire-Secret_9");
        CHECK(header_values_of(cs[0].request_head, "Authorization").empty());
    }
}

TEST_CASE("T-TOK call wire: a redirect is not followed", "[outbound_token][outbound_contract]") {
    fv::Listener target;
    REQUIRE(target.ok());
    CallWire rig{answering(fv::Script::redirect(302, target.url("/steal")))};
    const TokenCall call = rig.call(OAuthClientAuth::Basic, DestinationPolicy::legacy_delivery());
    CHECK_FALSE(call.token.has_value());
    CHECK(call.kind == TokenFaultKind::InvalidResponse);
    REQUIRE(call.note.has_value());
    CHECK(call.note->result == "invalid_response");
    CHECK(call.note->status_class == "3xx");
    CHECK(tst::settled(*rig.listener, 1).size() == 1);
    std::this_thread::sleep_for(tst::kQuiet);
    CHECK(target.accepted() == 0);
}

TEST_CASE("T-TOK call wire: a destination in a private range is refused and nothing is sent",
          "[outbound_token][outbound_contract]") {
    CallWire rig{answering(fv::Script::token_response("never-sent", 600))};
    // The listener is on 127.0.0.1: under the public tier the transport refuses it at call time.
    for (const auto style : {OAuthClientAuth::Basic, OAuthClientAuth::Form}) {
        const TokenCall call = rig.call(style, DestinationPolicy::public_only());
        CHECK_FALSE(call.token.has_value());
        CHECK(call.kind == TokenFaultKind::Unavailable);
        REQUIRE(call.note.has_value());
        CHECK(call.note->result == "unavailable");
        CHECK(call.note->status_class == "none");
    }
    std::this_thread::sleep_for(tst::kQuiet);
    CHECK(rig.listener->accepted() == 0);
}

TEST_CASE("T-TOK call wire: this server's own address is not called, and the set is read again "
          "on each call",
          "[outbound_token][outbound_contract][outbound_address_rules]") {
    OwnSet own;
    CallWire rig{answering(fv::Script::token_response("wire-token-7", 600)), own.rules()};
    const auto refused = [](const TokenCall& call) {
        CHECK_FALSE(call.token.has_value());
        CHECK(call.kind == TokenFaultKind::Unavailable);
        REQUIRE(call.note.has_value());
        CHECK(call.note->result == "unavailable");
        CHECK(call.note->status_class == "none");
    };
    // The token endpoint is on an address the server holds.
    own.addresses = {"127.0.0.1"};
    for (const auto style : {OAuthClientAuth::Basic, OAuthClientAuth::Form})
        refused(rig.call(style, DestinationPolicy::legacy_delivery()));
    CHECK(own.reads == 2);
    // The set cannot be read.
    own.unknown = true;
    refused(rig.call(OAuthClientAuth::Basic, DestinationPolicy::legacy_delivery()));
    CHECK(own.reads == 3);
    std::this_thread::sleep_for(tst::kQuiet);
    CHECK(rig.listener->accepted() == 0);
    // Readable, and not the endpoint's address: the retry is sent.
    own.unknown = false;
    own.addresses = {"192.0.2.1"};
    const TokenCall call = rig.call(OAuthClientAuth::Basic, DestinationPolicy::legacy_delivery());
    REQUIRE(call.token.has_value());
    CHECK(own.reads == 4);
    CHECK(tst::settled(*rig.listener, 1).size() == 1);
}

TEST_CASE("T-TOK wire: the token source does not call this server's own address",
          "[outbound_token][outbound_contract][outbound_address_rules]") {
    OwnSet own;
    own.addresses = {"127.0.0.1"};
    WireRig rig{answering(fv::Script::token_response("wire-token-8", 600)), 3s, own.rules()};
    const auto refused = rig.source->acquire(rig.connection());
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().kind == TokenFaultKind::Unavailable);
    CHECK(own.reads == 1);
    std::this_thread::sleep_for(tst::kQuiet);
    CHECK(rig.listener->accepted() == 0);

    OwnSet other;
    other.addresses = {"192.0.2.1"};
    WireRig open{answering(fv::Script::token_response("wire-token-9", 600)), 3s, other.rules()};
    const auto lease = open.source->acquire(open.connection());
    REQUIRE(lease.has_value());
    CHECK(lease_text(*lease) == "wire-token-9");
    CHECK(other.reads == 1);
}

TEST_CASE("T-TOK call wire: a slow endpoint ends at the deadline the caller gave",
          "[outbound_token][outbound_contract]") {
    fv::Script slow = fv::Script::token_response("late", 600);
    slow.pause = 3000ms;
    CallWire rig{answering(slow)};
    const auto started = Clk::now();
    const TokenCall call =
        rig.call(OAuthClientAuth::Basic, DestinationPolicy::legacy_delivery(), 500ms);
    const auto took = Clk::now() - started;
    CHECK_FALSE(call.token.has_value());
    CHECK(call.kind == TokenFaultKind::Unavailable);
    CHECK(took < 2500ms);
}

// ==================================================================================================
// The TLS trust settings of the connection reach the token request
// ==================================================================================================

namespace {

constexpr std::string_view kPinZero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
constexpr std::string_view kPinOther = "jEi7U4li8aavfAlW4ksvcCxZ7lywns1Vmmm6oKtjtHo=";

/// Settings with a real CA bundle, two pins and the given floor.
[[nodiscard]] TlsSettings trust_for_test(TlsFloor floor = TlsFloor::Tls13) {
    const auto ca = canonical_ca_bundle(fv::shared_test_pki().ca_pem);
    REQUIRE(ca.has_value());
    TlsSettings settings;
    settings.ca_pem = *ca;
    settings.spki_pins = {std::string{kPinZero}, std::string{kPinOther}};
    settings.min_version = floor;
    return settings;
}

/// Only a floor of 1.3.
[[nodiscard]] TlsSettings floor_only_for_test() {
    TlsSettings settings;
    settings.min_version = TlsFloor::Tls13;
    return settings;
}

/// The connection's own address is the token endpoint's.
void same_endpoint(Connection& c) {
    c.spec.host = c.spec.oauth.token_host;
    c.spec.port = c.spec.oauth.token_port;
}

} // namespace

TEST_CASE(
    "T-TOK tls call: the settings the caller gives are on the one request, and none means none",
    "[outbound_token][outbound_tls]") {
    ScriptedTransport transport;
    transport.handler = [](const PreparedRequest&) {
        return answer(200, token_json(kToken));
    };
    const TlsSettings given = trust_for_test();
    REQUIRE(call_on(transport, OAuthClientAuth::Basic, 10s, kClientId, kClientSecret, given)
                .token.has_value());
    REQUIRE(call_on(transport).token.has_value());
    REQUIRE(call_on(transport, OAuthClientAuth::Form, 10s, kClientId, kClientSecret,
                    floor_only_for_test())
                .token.has_value());
    REQUIRE(transport.requests.size() == 3);
    CHECK(transport.requests[0].tls == std::optional<TlsSettings>{given});
    CHECK_FALSE(transport.requests[1].tls.has_value());
    CHECK(transport.requests[2].tls == std::optional<TlsSettings>{floor_only_for_test()});
}

TEST_CASE("T-TOK tls call: a credential the style cannot send makes no call, whatever the settings",
          "[outbound_token][outbound_tls]") {
    ScriptedTransport transport;
    transport.handler = [](const PreparedRequest&) {
        return answer(200, token_json(kToken));
    };
    const auto call = call_on(transport, OAuthClientAuth::Basic, 10s, "client:id", kClientSecret,
                              trust_for_test());
    CHECK(call.kind == TokenFaultKind::Refused);
    CHECK(transport.calls == 0);
}

TEST_CASE("T-TOK tls source: the token request carries the connection's settings by its address",
          "[outbound_token][outbound_tls]") {
    struct Row {
        const char* name;
        std::function<void(Connection&)> arrange;
        std::optional<TlsSettings> expected;
    };
    const std::vector<Row> rows{
        {"the token endpoint is the connection's own: every setting",
         [](Connection& c) {
             c.spec.tls = trust_for_test();
             same_endpoint(c);
         },
         trust_for_test()},
        {"another host: the floor only", [](Connection& c) { c.spec.tls = trust_for_test(); },
         floor_only_for_test()},
        {"the same host and another port: the floor only",
         [](Connection& c) {
             c.spec.tls = trust_for_test();
             same_endpoint(c);
             c.spec.oauth.token_port = 8443;
         },
         floor_only_for_test()},
        {"another host and a floor that is the default: nothing",
         [](Connection& c) { c.spec.tls = trust_for_test(TlsFloor::Tls12); }, std::nullopt},
        {"the same host and port and a floor that is the default: the whole settings",
         [](Connection& c) {
             c.spec.tls = trust_for_test(TlsFloor::Tls12);
             same_endpoint(c);
         },
         trust_for_test(TlsFloor::Tls12)},
        {"a connection with no settings: nothing", [](Connection& c) { same_endpoint(c); },
         std::nullopt},
    };
    for (const auto& row : rows) {
        INFO(row.name);
        Rig rig;
        Connection c = make_connection();
        row.arrange(c);
        REQUIRE(rig.source->acquire(c).has_value());
        REQUIRE(rig.transport.requests.size() == 1);
        CHECK(rig.transport.requests[0].tls == row.expected);
    }
}

TEST_CASE("T-TOK tls source: a change to any TLS setting drops the cached token",
          "[outbound_token][outbound_tls]") {
    struct Row {
        const char* name;
        std::function<void(TlsSettings&)> change;
    };
    const std::vector<Row> rows{
        {"the CA bundle removed",
         [](TlsSettings& s) {
             s.ca_pem.clear();
         }},
        {"a pin added",
         [](TlsSettings& s) {
             s.spki_pins.emplace_back("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzw=");
         }},
        {"a pin replaced",
         [](TlsSettings& s) {
             s.spki_pins[1] = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzw=";
         }},
        {"a pin removed",
         [](TlsSettings& s) {
             s.spki_pins.pop_back();
         }},
        {"the floor raised",
         [](TlsSettings& s) {
             s.min_version = TlsFloor::Tls13;
         }},
    };
    for (const auto& row : rows) {
        INFO(row.name);
        Rig rig;
        Connection base = make_connection();
        base.spec.tls = trust_for_test(TlsFloor::Tls12);
        REQUIRE(rig.source->acquire(base).has_value());
        REQUIRE(rig.source->acquire(base).has_value());
        CHECK(rig.transport.calls == 1);

        Connection changed = base;
        row.change(*changed.spec.tls);
        auto lease = rig.source->acquire(changed);
        REQUIRE(lease.has_value());
        CHECK(lease->fetch().has_value());
        CHECK(rig.transport.calls == 2);
        REQUIRE(rig.source->acquire(changed).has_value());
        CHECK(rig.transport.calls == 2);
    }
    SECTION("settings added to a connection that had none") {
        Rig rig;
        const Connection base = make_connection();
        REQUIRE(rig.source->acquire(base).has_value());
        Connection changed = base;
        changed.spec.tls = trust_for_test(TlsFloor::Tls12);
        REQUIRE(rig.source->acquire(changed).has_value());
        CHECK(rig.transport.calls == 2);
    }
    SECTION("settings removed from a connection that had them") {
        Rig rig;
        Connection base = make_connection();
        base.spec.tls = trust_for_test(TlsFloor::Tls12);
        REQUIRE(rig.source->acquire(base).has_value());
        Connection changed = base;
        changed.spec.tls.reset();
        REQUIRE(rig.source->acquire(changed).has_value());
        CHECK(rig.transport.calls == 2);
    }
}

// ==================================================================================================
// Our client certificate on a token call
// ==================================================================================================

TEST_CASE("T-TOK client key: the identity is read for a call to the connection's own endpoint and "
          "for no other",
          "[outbound_token][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    yuzu::test::ClientIdentityFixture ids;
    struct Row {
        const char* name;
        std::function<void(Connection&)> arrange;
        bool carries;
    };
    const std::vector<Row> rows{
        {"the token endpoint is the connection's own", [](Connection& c) { same_endpoint(c); },
         true},
        {"another host", [](Connection&) {}, false},
        {"the same host and another port",
         [](Connection& c) {
             same_endpoint(c);
             c.spec.oauth.token_port = 8443;
         },
         false},
    };
    for (const auto& row : rows) {
        INFO(row.name);
        yuzu::test::CountingIdentitySource counting{ids.source()};
        Rig rig{15s, &counting};
        Connection c = make_connection();
        TlsSettings settings = ids.settings();
        settings.min_version = TlsFloor::Tls13;
        c.spec.tls = settings;
        row.arrange(c);
        REQUIRE(rig.source->acquire(c).has_value());
        REQUIRE(rig.transport.requests.size() == 1);
        CHECK((rig.transport.requests[0].client_identity != nullptr) == row.carries);
        CHECK(counting.loads() == (row.carries ? 1 : 0));
        if (row.carries) {
            CHECK(rig.transport.requests[0].tls == std::optional<TlsSettings>{settings});
        } else {
            CHECK(rig.transport.requests[0].tls == std::optional<TlsSettings>{floor_only_for_test()});
        }
    }
}

TEST_CASE("T-TOK client key: a connection that names no client certificate never reads a key",
          "[outbound_token][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    yuzu::test::ClientIdentityFixture ids;
    yuzu::test::CountingIdentitySource counting{ids.source()};
    Rig rig{15s, &counting};
    Connection c = make_connection();
    same_endpoint(c);
    c.spec.tls = trust_for_test();
    REQUIRE(rig.source->acquire(c).has_value());
    CHECK(counting.loads() == 0);
    REQUIRE(rig.transport.requests.size() == 1);
    CHECK(rig.transport.requests[0].client_identity == nullptr);
}

TEST_CASE("T-TOK client key: a fault reading the key ends the fetch with no call, no note and no "
          "wait, and the next caller reads the key again",
          "[outbound_token][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    struct Row {
        const char* name;
        ClientIdentityFault fault;
        TokenFaultKind kind;
    };
    const std::vector<Row> rows{
        {"key unavailable", ClientIdentityFault::KeyUnavailable,
         TokenFaultKind::ClientKeyUnavailable},
        {"certificate expired", ClientIdentityFault::CertificateExpired,
         TokenFaultKind::ClientCertificateExpired},
    };
    for (const auto& row : rows) {
        INFO(row.name);
        yuzu::test::ClientIdentityFixture ids;
        yuzu::test::CountingIdentitySource counting{ids.source()};
        Rig rig{15s, &counting};
        Connection c = make_connection();
        same_endpoint(c);
        c.spec.tls = ids.settings();
        counting.fail_with(row.fault);
        for (int attempt = 1; attempt <= 2; ++attempt) {
            auto lease = rig.source->acquire(c);
            REQUIRE_FALSE(lease.has_value());
            const TokenFault& fault = lease.error();
            CHECK(fault.kind == row.kind);
            CHECK_FALSE(fault.fetch.has_value());
            CHECK(fault.retry_in == 0s);
            CHECK(counting.loads() == attempt);
        }
        CHECK(rig.transport.calls == 0);
        for (const char* result : {"ok", "refused", "unavailable", "invalid_response"})
            CHECK(rig.fetches(result) == 0.0);
        // Fixed: the very next caller fetches, with the identity.
        counting.fail_with(std::nullopt);
        REQUIRE(rig.source->acquire(c).has_value());
        CHECK(rig.transport.calls == 1);
        REQUIRE(rig.transport.requests.size() == 1);
        CHECK(rig.transport.requests[0].client_identity != nullptr);
    }
    CHECK(token_fault_kind_name(TokenFaultKind::ClientKeyUnavailable) == "client_key_unavailable");
    CHECK(token_fault_kind_name(TokenFaultKind::ClientCertificateExpired) ==
          "client_certificate_expired");
}

TEST_CASE("T-TOK client key: a key file that is gone or a clock past the certificate gives the "
          "same faults through the real source",
          "[outbound_token][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    yuzu::test::ClientIdentityFixture ids;
    Rig rig{15s, &ids.source()};
    Connection c = make_connection();
    same_endpoint(c);
    c.spec.tls = ids.settings();
    ids.remove_key();
    auto missing = rig.source->acquire(c);
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error().kind == TokenFaultKind::ClientKeyUnavailable);
    ids.write_key();
    ids.expire();
    auto expired = rig.source->acquire(c);
    REQUIRE_FALSE(expired.has_value());
    CHECK(expired.error().kind == TokenFaultKind::ClientCertificateExpired);
    ids.unexpire();
    REQUIRE(rig.source->acquire(c).has_value());
    CHECK(rig.transport.calls == 1);
    for (const auto& secret : ids.secrets()) {
        CHECK(fault_text(missing.error()).find(secret) == std::string::npos);
        CHECK(rig.metrics.serialize().find(secret) == std::string::npos);
    }
}

TEST_CASE("T-TOK client key: with no source a call that names a certificate is never made",
          "[outbound_token][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    yuzu::test::ClientIdentityFixture ids;
    Rig rig; // no identity source
    Connection c = make_connection();
    same_endpoint(c);
    c.spec.tls = ids.settings();
    auto lease = rig.source->acquire(c);
    REQUIRE_FALSE(lease.has_value());
    CHECK(lease.error().kind == TokenFaultKind::ClientKeyUnavailable);
    CHECK(rig.transport.calls == 0);

    // The shared helper: no settings and no certificate need no source; a certificate does.
    const auto none = load_client_identity(nullptr, std::nullopt);
    REQUIRE(none.has_value());
    CHECK(*none == nullptr);
    const auto floor = load_client_identity(nullptr, std::optional<TlsSettings>{floor_only_for_test()});
    REQUIRE(floor.has_value());
    CHECK(*floor == nullptr);
    const auto named = load_client_identity(nullptr, std::optional<TlsSettings>{ids.settings()});
    REQUIRE_FALSE(named.has_value());
    CHECK(named.error() == ClientIdentityFault::KeyUnavailable);
}

TEST_CASE("T-TOK client key: a direct call puts the identity it is given on its one request",
          "[outbound_token][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    yuzu::test::ClientIdentityFixture ids;
    ScriptedTransport transport;
    transport.handler = [](const PreparedRequest&) {
        return answer(200, token_json(kToken));
    };
    const auto loaded = ids.source().load(ids.settings());
    REQUIRE(loaded.has_value());
    const OpenedCredential credential = opened(kClientId, kClientSecret);
    const auto call = call_token_endpoint(transport, oauth_with(OAuthClientAuth::Basic), "https",
                                          DestinationPolicy::public_only(),
                                          std::optional<TlsSettings>{ids.settings()}, credential,
                                          10s, *loaded);
    REQUIRE(call.token.has_value());
    REQUIRE(transport.requests.size() == 1);
    CHECK(transport.requests[0].client_identity == *loaded);
}
