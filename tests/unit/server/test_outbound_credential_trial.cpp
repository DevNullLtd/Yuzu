/**
 * test_outbound_credential_trial.cpp -- the test of a staged OAuth client credential
 * (outbound_credential_trial.hpp).
 *
 * Four groups. The limiter and the run go over a scripted transport and an injected clock: every
 * result and status class, the one call, the interval to the millisecond, the place given back on
 * every way out, and the stop checks. The same limiter is then driven by real threads, over the
 * scripted transport and over a held fake vendor. The wire cases send the test's request through
 * the real transport to the fake vendor on loopback and check what arrives and what comes back.
 * That the trial has no token source is a source check (tests/test_outbound_seam_lexical.py).
 *
 * The last group, the leak cases, looks for the client secret, the client id and the access token
 * in raw, Base64, URL-encoded and hex form (and the Basic `id:secret` form) in the result, the
 * error and every captured log line, with a vendor that echoes them.
 */
#include "outbound_credential_trial.hpp"

#include "outbound_encoders.hpp"
#include "outbound_test_support.hpp"
#define YUZU_TEST_NO_OUTBOUND_ALIAS
#include "outbound_request_support.hpp"
#include "outbound_token.hpp"
#include "secure_buffer.hpp"

#include "../test_log_capture.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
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
#include <span>
#include <stdexcept>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <vector>

using namespace yuzu::server::outbound;
using namespace std::chrono_literals;
using yuzu::server::DestinationPolicy;
using yuzu::server::SecureBuffer;

namespace {

namespace tst = yuzu::test::outbound;
namespace fv = yuzu::test::fake_vendor;
using Clk = std::chrono::steady_clock;
using Trial = CredentialTrial;

// A permit is the one holder of a place: a copy would give it back twice. The trial holds a mutex
// and its permits point at it, so it cannot move or be copied either.
static_assert(!std::is_copy_constructible_v<Trial::Permit>);
static_assert(!std::is_copy_assignable_v<Trial::Permit>);
static_assert(!std::is_move_assignable_v<Trial::Permit>);
static_assert(std::is_nothrow_move_constructible_v<Trial::Permit>);
static_assert(!std::is_copy_constructible_v<Trial>);
static_assert(!std::is_copy_assignable_v<Trial>);
static_assert(!std::is_move_constructible_v<Trial>);
static_assert(!std::is_move_assignable_v<Trial>);

constexpr std::string_view kClientId = "client-id";
constexpr std::string_view kClientSecret = "s3cret.value~1";
constexpr std::string_view kToken = "tok.ABC-123_xyz~";
/// Base64 of "client-id:s3cret.value~1".
constexpr std::string_view kBasicHeader = "Basic Y2xpZW50LWlkOnMzY3JldC52YWx1ZX4x";

[[nodiscard]] std::span<const std::uint8_t> bytes_of(std::string_view s) {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}

/// The connection a test of `id` opens. The token path carries the id so a scripted endpoint can
/// tell the connections apart.
[[nodiscard]] Connection make_connection(std::int64_t id, OAuthClientAuth style) {
    Connection c;
    c.id = id;
    c.revision = 1;
    c.spec.slug = "records";
    c.spec.host = "records.example.test";
    c.spec.port = 443;
    c.spec.path_prefix = "/api";
    c.spec.auth = AuthScheme::OAuth2ClientCredentials;
    c.spec.oauth.token_host = "login.example.test";
    c.spec.oauth.token_port = 443;
    c.spec.oauth.token_path = "/oauth/token/" + std::to_string(id);
    c.spec.oauth.client_auth = style;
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

/// Leaves a test with no thread running: opens the gate and joins every thread when the scope ends,
/// a failed REQUIRE included, so a failed assertion cannot destroy a joinable `std::thread`.
class ThreadJoiner {
public:
    explicit ThreadJoiner(Gate* gate = nullptr) : gate_(gate) {}
    ThreadJoiner(const ThreadJoiner&) = delete;
    ThreadJoiner& operator=(const ThreadJoiner&) = delete;
    ~ThreadJoiner() {
        if (gate_ != nullptr)
            gate_->release();
        for (auto& t : threads)
            if (t.joinable())
                t.join();
    }
    std::vector<std::thread> threads;

private:
    Gate* gate_;
};

/// The scripted rig: a trial over a scripted transport and an injected clock.
struct Rig {
    Gate gate;
    ScriptedTransport* transport = nullptr; ///< owned by the trial
    FakeClock clock;
    std::atomic<int> opens{0};
    std::mutex args_mu;
    std::vector<std::array<std::int64_t, 3>> open_args;
    std::string client_id{kClientId};
    std::string client_secret{kClientSecret};
    OAuthClientAuth style = OAuthClientAuth::Basic;
    /// Changes the connection the open function returns.
    std::function<void(Connection&)> tweak;
    std::optional<ConnectionError> open_error;
    std::atomic<bool> open_throws{false};
    std::atomic<bool> stopping{false};
    std::atomic<bool> stop_after_open{false};
    std::atomic<bool> clock_throws{false};
    std::chrono::nanoseconds open_advances{0};
    std::unique_ptr<Trial> trial;

    explicit Rig(std::optional<std::chrono::milliseconds> deadline = std::nullopt,
                 std::optional<DestinationPolicy> policy = std::nullopt,
                 std::string scheme = "https", const ClientIdentitySource* identities = nullptr) {
        auto owned = std::make_unique<ScriptedTransport>();
        transport = owned.get();
        transport->handler = [](const PreparedRequest&) {
            return answer(200, token_json(kToken));
        };
        Trial::Config cfg;
        cfg.open =
            [this](std::int64_t id, std::int64_t revision,
                   std::int64_t next_revision) -> std::expected<OpenedNext, ConnectionError> {
            ++opens;
            {
                std::lock_guard lock(args_mu);
                open_args.push_back({id, revision, next_revision});
            }
            if (open_throws)
                throw std::runtime_error("open blew up");
            clock.advance(open_advances);
            if (stop_after_open)
                stopping = true;
            if (open_error)
                return std::unexpected(*open_error);
            Connection c = make_connection(id, style);
            if (tweak)
                tweak(c);
            return OpenedNext{std::move(c), opened(client_id, client_secret)};
        };
        cfg.transport = std::move(owned);
        cfg.stopping = [this] {
            return stopping.load();
        };
        cfg.now = [this] {
            if (clock_throws)
                throw std::runtime_error("clock blew up");
            return clock();
        };
        cfg.url_scheme = std::move(scheme);
        cfg.policy = policy;
        cfg.deadline = deadline;
        cfg.client_identities = identities;
        trial = std::make_unique<Trial>(std::move(cfg));
    }

    /// Admits and runs one test of `id`, with the numbers 1 and 2.
    [[nodiscard]] std::expected<TrialResult, ConnectionError> test(std::int64_t id) {
        auto permit = trial->admit(id);
        REQUIRE(permit.has_value());
        return trial->run(std::move(*permit), 1, 2);
    }

    [[nodiscard]] std::optional<Trial::Permit> take(std::int64_t id) {
        auto permit = trial->admit(id);
        if (!permit)
            return std::nullopt;
        return std::move(*permit);
    }

    [[nodiscard]] TrialDenied refused(std::int64_t id) {
        auto permit = trial->admit(id);
        REQUIRE_FALSE(permit.has_value());
        return permit.error();
    }

    /// True when no test is counted as running: two fresh connections are admitted at once and a
    /// third is refused as busy. The permits are dropped unused.
    [[nodiscard]] bool no_test_counted() {
        auto a = trial->admit(900001);
        auto b = trial->admit(900002);
        auto c = trial->admit(900003);
        return a.has_value() && b.has_value() && !c.has_value() &&
               c.error().error == ConnectionError::TestBusy;
    }
};

[[nodiscard]] std::chrono::milliseconds ms_of(std::chrono::seconds s) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(s);
}

/// Settings with a real CA bundle, two pins and the given floor.
[[nodiscard]] TlsSettings trust_for_test(TlsFloor floor = TlsFloor::Tls13) {
    const auto ca = canonical_ca_bundle(fv::shared_test_pki().ca_pem);
    REQUIRE(ca.has_value());
    TlsSettings settings;
    settings.ca_pem = *ca;
    settings.spki_pins = {std::string(43, 'A') + "=",
                          "jEi7U4li8aavfAlW4ksvcCxZ7lywns1Vmmm6oKtjtHo="};
    settings.min_version = floor;
    return settings;
}

/// Only a floor of 1.3.
[[nodiscard]] TlsSettings floor_only_for_test() {
    TlsSettings settings;
    settings.min_version = TlsFloor::Tls13;
    return settings;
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

/// The needles of a secret, an id and a token, and the Basic `id:secret` form.
[[nodiscard]] std::vector<std::string> needles_of(std::string_view id, std::string_view secret,
                                                  std::string_view token) {
    std::vector<std::string> out;
    for (const auto v : {secret, id, token}) {
        auto s = spellings(v);
        out.insert(out.end(), s.begin(), s.end());
    }
    out.push_back(base64_of(std::string{id} + ":" + std::string{secret}));
    return out;
}

void expect_no_needle(std::string_view haystack, const std::vector<std::string>& needles) {
    for (const auto& n : needles) {
        INFO("needle: " << n);
        CHECK(haystack.find(n) == std::string_view::npos);
    }
}

[[nodiscard]] std::string text_of(const TrialResult& r) {
    return std::string{r.result} + " " + std::string{r.status_class};
}

[[nodiscard]] std::vector<std::string> header_values_of(const Headers& headers,
                                                        std::string_view name) {
    std::vector<std::string> out;
    for (const auto& [k, v] : headers) {
        if (k.size() == name.size() &&
            std::equal(k.begin(), k.end(), name.begin(), [](char a, char b) {
                return std::tolower(static_cast<unsigned char>(a)) ==
                       std::tolower(static_cast<unsigned char>(b));
            }))
            out.push_back(v);
    }
    return out;
}

} // namespace

// ==================================================================================================
// The result of a test
// ==================================================================================================

TEST_CASE("T-TRIAL result: each answer of the endpoint gives one result and one status class",
          "[outbound_credential_trial]") {
    struct Row {
        const char* what;
        SendResult sent;
        const char* result;
        const char* status_class;
    };
    SendResult encoded = answer(200, token_json(kToken));
    encoded.core.body_not_identity = true;
    SendResult assumed = answer(200, token_json(kToken));
    assumed.core.outcome = SendOutcome::EffectAssumed;
    const std::vector<Row> rows = {
        {"200 with a token", answer(200, token_json(kToken)), "ok", "2xx"},
        {"200 with a token and no expires_in", answer(200, token_json(kToken, std::nullopt)), "ok",
         "2xx"},
        {"200 with no JSON", answer(200, "<html>"), "invalid_response", "2xx"},
        {"200 with no token", answer(200, "{\"token_type\":\"bearer\"}"), "invalid_response",
         "2xx"},
        {"200 with a mac token", answer(200, "{\"access_token\":\"t\",\"token_type\":\"mac\"}"),
         "invalid_response", "2xx"},
        {"200 with a bad lifetime", answer(200, token_json(kToken, 0)), "invalid_response", "2xx"},
        {"200 with a body in an encoding", encoded, "invalid_response", "2xx"},
        {"200 whose effect is assumed", assumed, "unavailable", "2xx"},
        {"201", answer(201, token_json(kToken)), "invalid_response", "2xx"},
        {"204", answer(204), "invalid_response", "2xx"},
        {"302", answer(302, "", {{"Location", "https://elsewhere.example.test/"}}),
         "invalid_response", "3xx"},
        {"400", answer(400, "{\"error\":\"invalid_grant\"}"), "refused", "4xx"},
        {"401", answer(401, "{\"error\":\"invalid_client\"}"), "refused", "4xx"},
        {"403", answer(403), "refused", "4xx"},
        {"404", answer(404), "refused", "4xx"},
        {"408", answer(408), "unavailable", "4xx"},
        {"425", answer(425), "unavailable", "4xx"},
        {"429", answer(429, "", {{"Retry-After", "30"}}), "unavailable", "4xx"},
        {"500", answer(500), "unavailable", "5xx"},
        {"503", answer(503), "unavailable", "5xx"},
        {"a status outside every class", answer(600), "invalid_response", "none"},
        {"an informational status", answer(100), "invalid_response", "none"},
        {"not sent", no_answer(SendOutcome::NotSent, OutcomeReason::DestinationRefused),
         "unavailable", "none"},
        {"ambiguous", no_answer(SendOutcome::Ambiguous, OutcomeReason::DeadlineExceeded),
         "unavailable", "none"},
    };
    for (const auto& row : rows) {
        INFO(row.what);
        Rig rig;
        rig.transport->handler = [&row](const PreparedRequest&) {
            return row.sent;
        };
        const auto out = rig.test(7);
        REQUIRE(out.has_value());
        CHECK(out->result == row.result);
        CHECK(out->status_class == row.status_class);
        CHECK(rig.transport->calls == 1);
        CHECK(rig.opens == 1);
        // A call was made: its minute is used, and its place is back.
        CHECK(rig.refused(7).error == ConnectionError::TestTooSoon);
        CHECK(rig.no_test_counted());
    }
}

TEST_CASE("T-TRIAL result: one call, no retry, whatever the endpoint answers",
          "[outbound_credential_trial]") {
    for (const int status : {429, 500, 503, 401}) {
        INFO(status);
        Rig rig;
        rig.transport->handler = [status](const PreparedRequest&) {
            return answer(status, "", {{"Retry-After", "1"}});
        };
        REQUIRE(rig.test(7).has_value());
        rig.clock.advance(5s);
        CHECK(rig.transport->calls == 1);
    }
}

TEST_CASE("T-TRIAL result: the opened credential is asked for with the numbers the caller gave",
          "[outbound_credential_trial]") {
    Rig rig;
    auto permit = rig.take(41);
    REQUIRE(permit.has_value());
    REQUIRE(rig.trial->run(std::move(*permit), 5, 9).has_value());
    std::lock_guard lock(rig.args_mu);
    REQUIRE(rig.open_args.size() == 1);
    CHECK(rig.open_args[0] == std::array<std::int64_t, 3>{41, 5, 9});
}

// ==================================================================================================
// The request
// ==================================================================================================

TEST_CASE(
    "T-TRIAL request: the request is the one the sender builds, for both authentication styles",
    "[outbound_credential_trial]") {
    for (const auto style : {OAuthClientAuth::Basic, OAuthClientAuth::Form}) {
        Rig rig;
        rig.style = style;
        REQUIRE(rig.test(7).has_value());
        REQUIRE(rig.transport->requests.size() == 1);
        const PreparedRequest& sent = rig.transport->requests[0];

        const Connection c = make_connection(7, style);
        const auto expected = build_token_request(c.spec.oauth, "https", c.destination_policy(),
                                                  bytes_of(kClientId), bytes_of(kClientSecret));
        REQUIRE(expected.has_value());
        CHECK(sent.url == expected->url);
        CHECK(sent.method == expected->method);
        CHECK(sent.headers == expected->headers);
        CHECK(sent.body == expected->body);
        CHECK(sent.content_type == expected->content_type);
        CHECK(sent.policy.tier() == expected->policy.tier());
        CHECK(sent.url == "https://login.example.test:443/oauth/token/7");
        CHECK(sent.policy.tier() == DestinationPolicy::AddressTier::PublicOnly);
        if (style == OAuthClientAuth::Basic) {
            CHECK(header_values_of(sent.headers, "Authorization") ==
                  std::vector<std::string>{std::string{kBasicHeader}});
            CHECK(sent.body == "grant_type=client_credentials");
        } else {
            CHECK(header_values_of(sent.headers, "Authorization").empty());
            CHECK(sent.body.find("client_secret=") != std::string::npos);
        }
    }
}

TEST_CASE("T-TRIAL request: the scope and the extra fields of the connection are sent",
          "[outbound_credential_trial]") {
    for (const auto style : {OAuthClientAuth::Basic, OAuthClientAuth::Form}) {
        Rig rig;
        rig.style = style;
        rig.tweak = [](Connection& c) {
            c.spec.oauth.scope = "records.read records.write";
            c.spec.oauth.extra = {{"audience", "records"}};
        };
        REQUIRE(rig.test(7).has_value());
        REQUIRE(rig.transport->requests.size() == 1);
        Connection c = make_connection(7, style);
        rig.tweak(c);
        const auto expected = build_token_request(c.spec.oauth, "https", c.destination_policy(),
                                                  bytes_of(kClientId), bytes_of(kClientSecret));
        REQUIRE(expected.has_value());
        CHECK(rig.transport->requests[0].body == expected->body);
        CHECK(rig.transport->requests[0].body.find("scope=records.read%20records.write") !=
              std::string::npos);
        CHECK(rig.transport->requests[0].body.find("audience=records") != std::string::npos);
    }
}

TEST_CASE("T-TRIAL request: the call is bounded by the token deadline, or by the test seam",
          "[outbound_credential_trial]") {
    SECTION("the token deadline") {
        Rig rig;
        const auto before = Clk::now();
        REQUIRE(rig.test(7).has_value());
        const auto after = Clk::now();
        REQUIRE(rig.transport->deadlines.size() == 1);
        CHECK(rig.transport->deadlines[0].at >= before + kTokenFetchDeadline);
        CHECK(rig.transport->deadlines[0].at <= after + kTokenFetchDeadline);
    }
    SECTION("the seam") {
        Rig rig{750ms};
        const auto before = Clk::now();
        REQUIRE(rig.test(7).has_value());
        const auto after = Clk::now();
        REQUIRE(rig.transport->deadlines.size() == 1);
        CHECK(rig.transport->deadlines[0].at >= before + 750ms);
        CHECK(rig.transport->deadlines[0].at <= after + 750ms);
    }
}

TEST_CASE("T-TRIAL request: the seams give the scheme and the address tier of the call",
          "[outbound_credential_trial]") {
    Rig rig{std::nullopt, DestinationPolicy::legacy_delivery(), "http"};
    REQUIRE(rig.test(7).has_value());
    REQUIRE(rig.transport->requests.size() == 1);
    CHECK(rig.transport->requests[0].url == "http://login.example.test:443/oauth/token/7");
    CHECK(rig.transport->requests[0].policy.tier() == DestinationPolicy::legacy_delivery().tier());
}

TEST_CASE("T-TRIAL request: the TLS settings follow the token address table, as a send does",
          "[outbound_credential_trial][outbound_tls]") {
    struct Row {
        const char* name;
        std::function<void(Connection&)> arrange;
        std::optional<TlsSettings> expected;
    };
    const std::vector<Row> rows{
        {"the token endpoint is the connection's own: every setting",
         [](Connection& c) {
             c.spec.tls = trust_for_test();
             c.spec.host = c.spec.oauth.token_host;
             c.spec.port = c.spec.oauth.token_port;
         },
         trust_for_test()},
        {"another host: the floor only", [](Connection& c) { c.spec.tls = trust_for_test(); },
         floor_only_for_test()},
        {"the same host and another port: the floor only",
         [](Connection& c) {
             c.spec.tls = trust_for_test();
             c.spec.host = c.spec.oauth.token_host;
             c.spec.port = 8443;
         },
         floor_only_for_test()},
        {"another host and a floor that is the default: nothing",
         [](Connection& c) { c.spec.tls = trust_for_test(TlsFloor::Tls12); }, std::nullopt},
        {"a connection with no settings: nothing", [](Connection&) {}, std::nullopt},
    };
    for (const auto& row : rows) {
        INFO(row.name);
        for (const auto style : {OAuthClientAuth::Basic, OAuthClientAuth::Form}) {
            Rig rig;
            rig.style = style;
            rig.tweak = row.arrange;
            REQUIRE(rig.test(7).has_value());
            REQUIRE(rig.transport->requests.size() == 1);
            CHECK(rig.transport->requests[0].tls == row.expected);
            // The same settings as the token source of a send would put on its request.
            Connection c = make_connection(7, style);
            row.arrange(c);
            CHECK(rig.transport->requests[0].tls == token_endpoint_tls(c.spec));
        }
    }
}

// ==================================================================================================
// A test that makes no call
// ==================================================================================================

TEST_CASE("T-TRIAL no call: a credential the style cannot send is NextUnusable and the minute is "
          "not used",
          "[outbound_credential_trial]") {
    Rig rig;
    rig.client_secret = "bad secret"; // a space is outside the visible ASCII the request takes
    const auto out = rig.test(7);
    REQUIRE_FALSE(out.has_value());
    CHECK(out.error() == ConnectionError::NextUnusable);
    CHECK(rig.transport->calls == 0);
    CHECK(rig.opens == 1);
    // Nothing was sent: the next test of the connection is admitted at once.
    auto again = rig.take(7);
    CHECK(again.has_value());
    again.reset();
    CHECK(rig.no_test_counted());
}

TEST_CASE("T-TRIAL no call: an error of the open is passed on as it is, and nothing is used up",
          "[outbound_credential_trial]") {
    for (const auto error :
         {ConnectionError::Changed, ConnectionError::NextMissing, ConnectionError::NextUnusable,
          ConnectionError::NotFound, ConnectionError::StoreUnavailable, ConnectionError::DbError}) {
        INFO(connection_error_name(error));
        Rig rig;
        rig.open_error = error;
        const auto out = rig.test(7);
        REQUIRE_FALSE(out.has_value());
        CHECK(out.error() == error);
        CHECK(rig.transport->calls == 0);
        auto again = rig.take(7);
        CHECK(again.has_value());
        again.reset();
        CHECK(rig.no_test_counted());
    }
}

TEST_CASE("T-TRIAL no call: an exception of the open gives the place back and propagates",
          "[outbound_credential_trial]") {
    Rig rig;
    rig.open_throws = true;
    auto permit = rig.take(7);
    REQUIRE(permit.has_value());
    CHECK_THROWS_AS(rig.trial->run(std::move(*permit), 1, 2), std::runtime_error);
    CHECK(rig.transport->calls == 0);
    rig.open_throws = false;
    auto again = rig.take(7); // the minute was not used
    CHECK(again.has_value());
    again.reset();
    CHECK(rig.no_test_counted());
}

TEST_CASE("T-TRIAL no call: a trial with no open function or no transport makes no test",
          "[outbound_credential_trial]") {
    std::atomic<int> opens{0};
    const auto open = [&opens](std::int64_t, std::int64_t,
                               std::int64_t) -> std::expected<OpenedNext, ConnectionError> {
        ++opens;
        return std::unexpected(ConnectionError::NotFound);
    };
    SECTION("no open function") {
        Trial::Config cfg;
        auto transport = std::make_unique<ScriptedTransport>();
        auto* seen = transport.get();
        cfg.transport = std::move(transport);
        Trial trial{std::move(cfg)};
        auto permit = trial.admit(7);
        REQUIRE(permit.has_value());
        const auto out = trial.run(std::move(*permit), 1, 2);
        REQUIRE_FALSE(out.has_value());
        CHECK(out.error() == ConnectionError::StoreUnavailable);
        CHECK(seen->calls == 0);
        CHECK(trial.admit(7).has_value()); // the place is back and the minute is not used
    }
    SECTION("no transport") {
        Trial::Config cfg;
        cfg.open = open;
        Trial trial{std::move(cfg)};
        auto permit = trial.admit(7);
        REQUIRE(permit.has_value());
        const auto out = trial.run(std::move(*permit), 1, 2);
        REQUIRE_FALSE(out.has_value());
        // The guard answers before the open does: the open's own answer would be NotFound.
        CHECK(out.error() == ConnectionError::StoreUnavailable);
        CHECK(opens == 0);
        CHECK(trial.admit(7).has_value());
    }
}

TEST_CASE("T-TRIAL no call: a clock that throws in admit leaves the limiter as it was",
          "[outbound_credential_trial]") {
    Rig rig;
    REQUIRE(rig.test(7).has_value()); // 7 has used its minute
    auto running = rig.take(8);       // 8 holds a place
    REQUIRE(running.has_value());
    rig.clock_throws = true;
    CHECK_THROWS_AS(rig.trial->admit(9), std::runtime_error);
    CHECK_THROWS_AS(rig.trial->admit(7), std::runtime_error);
    rig.clock_throws = false;
    // Nothing was counted or dropped: 7 still waits its whole minute, 8 still runs, one place is
    // free, and 9 was never admitted.
    const auto denied = rig.refused(7);
    CHECK(denied.error == ConnectionError::TestTooSoon);
    CHECK(denied.retry_after == 60000ms);
    CHECK(rig.refused(8).error == ConnectionError::TestTooSoon);
    auto nine = rig.take(9);
    CHECK(nine.has_value());
    CHECK(rig.refused(10).error == ConnectionError::TestBusy);
    CHECK(rig.transport->calls == 1);
}

TEST_CASE("T-TRIAL no call: a clock that throws just before the call makes no call and gives the "
          "place back",
          "[outbound_credential_trial]") {
    Rig rig;
    // The first read of the clock is the admit's, the second is the run's, just before the call.
    auto permit = rig.take(7);
    REQUIRE(permit.has_value());
    rig.clock_throws = true;
    CHECK_THROWS_AS(rig.trial->run(std::move(*permit), 1, 2), std::runtime_error);
    rig.clock_throws = false;
    CHECK(rig.transport->calls == 0);
    CHECK(rig.opens == 1);
    // The place is back and the minute is not used: the same connection is admitted at once.
    CHECK(rig.no_test_counted());
    auto again = rig.take(7);
    CHECK(again.has_value());
}

// ==================================================================================================
// The stop checks
// ==================================================================================================

TEST_CASE("T-TRIAL stopping: no test is admitted once the server is stopping",
          "[outbound_credential_trial]") {
    Rig rig;
    rig.stopping = true;
    const auto denied = rig.trial->admit(7);
    REQUIRE_FALSE(denied.has_value());
    CHECK(denied.error().error == ConnectionError::StoreUnavailable);
    CHECK(denied.error().retry_after == 0ms);
    rig.stopping = false;
    CHECK(rig.no_test_counted());
}

TEST_CASE("T-TRIAL stopping: a test admitted before the stop does not open or call after it",
          "[outbound_credential_trial]") {
    Rig rig;
    auto permit = rig.take(7);
    REQUIRE(permit.has_value());
    rig.stopping = true;
    const auto out = rig.trial->run(std::move(*permit), 1, 2);
    REQUIRE_FALSE(out.has_value());
    CHECK(out.error() == ConnectionError::StoreUnavailable);
    CHECK(rig.opens == 0);
    CHECK(rig.transport->calls == 0);
    rig.stopping = false;
    CHECK(rig.take(7).has_value()); // its place and its minute are back
}

TEST_CASE("T-TRIAL stopping: a stop between the open and the call makes no call",
          "[outbound_credential_trial]") {
    Rig rig;
    rig.stop_after_open = true;
    auto permit = rig.take(7);
    REQUIRE(permit.has_value());
    const auto out = rig.trial->run(std::move(*permit), 1, 2);
    REQUIRE_FALSE(out.has_value());
    CHECK(out.error() == ConnectionError::StoreUnavailable);
    CHECK(rig.opens == 1);
    CHECK(rig.transport->calls == 0);
    rig.stopping = false;
    rig.stop_after_open = false;
    auto again = rig.take(7); // no call: the minute is not used
    CHECK(again.has_value());
    again.reset();
    CHECK(rig.no_test_counted());
}

// ==================================================================================================
// The limiter
// ==================================================================================================

TEST_CASE("T-TRIAL limit: one test of a connection per 60 seconds, to the millisecond",
          "[outbound_credential_trial]") {
    Rig rig;
    REQUIRE(rig.test(7).has_value());

    auto denied = rig.refused(7);
    CHECK(denied.error == ConnectionError::TestTooSoon);
    CHECK(denied.retry_after == 60000ms);

    rig.clock.advance(30s);
    denied = rig.refused(7);
    CHECK(denied.error == ConnectionError::TestTooSoon);
    CHECK(denied.retry_after == 30000ms);

    rig.clock.advance(29s + 999ms);
    denied = rig.refused(7);
    CHECK(denied.error == ConnectionError::TestTooSoon);
    CHECK(denied.retry_after == 1ms);

    rig.clock.advance(1ms);
    auto permit = rig.take(7);
    CHECK(permit.has_value());
}

TEST_CASE("T-TRIAL limit: the retry hint is the time left, rounded up to a millisecond",
          "[outbound_credential_trial]") {
    Rig rig;
    REQUIRE(rig.test(7).has_value());
    rig.clock.advance(59s + 998ms + 500us); // 1.5 ms left
    CHECK(rig.refused(7).retry_after == 2ms);
    rig.clock.advance(1ms); // 0.5 ms left
    CHECK(rig.refused(7).retry_after == 1ms);
}

TEST_CASE("T-TRIAL limit: a clock set back never gives a hint longer than the interval",
          "[outbound_credential_trial]") {
    Rig rig;
    REQUIRE(rig.test(7).has_value());
    rig.clock.advance(-5s);
    const auto denied = rig.refused(7);
    CHECK(denied.error == ConnectionError::TestTooSoon);
    CHECK(denied.retry_after == 60000ms);
}

TEST_CASE("T-TRIAL limit: the minute is counted from the start of the call, not from its end",
          "[outbound_credential_trial]") {
    Rig rig;
    rig.open_advances = 3s; // the clock moves during the open: the call starts after that
    rig.transport->handler = [&rig](const PreparedRequest&) {
        rig.clock.advance(10s); // the call itself takes 10 s
        return answer(200, token_json(kToken));
    };
    REQUIRE(rig.test(7).has_value());
    // 10 s into the minute. 49.999 s later it is 59.999 s from the start of the call.
    rig.clock.advance(49s + 999ms);
    CHECK(rig.refused(7).retry_after == 1ms);
    rig.clock.advance(1ms);
    CHECK(rig.take(7).has_value());
}

TEST_CASE("T-TRIAL limit: two connections do not share an interval",
          "[outbound_credential_trial]") {
    Rig rig;
    REQUIRE(rig.test(7).has_value());
    REQUIRE(rig.test(8).has_value());
    CHECK(rig.refused(7).error == ConnectionError::TestTooSoon);
    CHECK(rig.refused(8).error == ConnectionError::TestTooSoon);
    rig.clock.advance(30s);
    REQUIRE(rig.test(9).has_value());
    rig.clock.advance(30s); // 7 and 8 are over, 9 is not
    CHECK(rig.refused(9).error == ConnectionError::TestTooSoon);
    CHECK(rig.refused(9).retry_after == 30000ms);
    CHECK(rig.take(7).has_value());
    CHECK(rig.take(8).has_value());
}

TEST_CASE("T-TRIAL limit: the same connection twice at once, the second is told to wait",
          "[outbound_credential_trial]") {
    Rig rig;
    auto first = rig.take(7);
    REQUIRE(first.has_value());
    const auto denied = rig.refused(7);
    CHECK(denied.error == ConnectionError::TestTooSoon);
    CHECK(denied.retry_after == ms_of(kTrialBusyRetry));
    first.reset();
    CHECK(rig.take(7).has_value()); // given back unused
}

TEST_CASE("T-TRIAL limit: a third connection at once is busy, and a place given back is free again",
          "[outbound_credential_trial]") {
    Rig rig;
    auto a = rig.take(1);
    auto b = rig.take(2);
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    const auto busy = rig.refused(3);
    CHECK(busy.error == ConnectionError::TestBusy);
    CHECK(busy.retry_after == ms_of(kTrialBusyRetry));
    // A connection that already runs is told to wait, not that the server is busy.
    CHECK(rig.refused(1).error == ConnectionError::TestTooSoon);

    b.reset();
    auto c = rig.take(3);
    CHECK(c.has_value());
    CHECK(rig.refused(4).error == ConnectionError::TestBusy);
}

TEST_CASE("T-TRIAL limit: the place is given back by a permit dropped unused",
          "[outbound_credential_trial]") {
    Rig rig;
    {
        auto a = rig.take(1);
        auto b = rig.take(2);
        REQUIRE(a.has_value());
        REQUIRE(b.has_value());
    }
    CHECK(rig.no_test_counted());
    // Dropped unused: no minute was used either.
    CHECK(rig.take(1).has_value());
}

TEST_CASE(
    "T-TRIAL limit: the place is given back when the open fails or throws, and by a finished call",
    "[outbound_credential_trial]") {
    SECTION("the open fails") {
        Rig rig;
        rig.open_error = ConnectionError::NextUnusable;
        REQUIRE_FALSE(rig.test(1).has_value());
        REQUIRE_FALSE(rig.test(2).has_value());
        CHECK(rig.no_test_counted());
    }
    SECTION("the open throws") {
        Rig rig;
        rig.open_throws = true;
        for (const std::int64_t id : {1, 2}) {
            auto permit = rig.take(id);
            REQUIRE(permit.has_value());
            CHECK_THROWS_AS(rig.trial->run(std::move(*permit), 1, 2), std::runtime_error);
        }
        CHECK(rig.no_test_counted());
    }
    SECTION("the call throws") {
        Rig rig;
        rig.transport->handler = [](const PreparedRequest&) -> SendResult {
            throw std::runtime_error("transport blew up");
        };
        for (const std::int64_t id : {1, 2}) {
            auto permit = rig.take(id);
            REQUIRE(permit.has_value());
            CHECK_THROWS_AS(rig.trial->run(std::move(*permit), 1, 2), std::runtime_error);
        }
        CHECK(rig.no_test_counted());
    }
    SECTION("the call finishes") {
        Rig rig;
        REQUIRE(rig.test(1).has_value());
        REQUIRE(rig.test(2).has_value());
        CHECK(rig.no_test_counted());
    }
}

TEST_CASE("T-TRIAL limit: a call that throws has used the minute", "[outbound_credential_trial]") {
    Rig rig;
    rig.transport->handler = [](const PreparedRequest&) -> SendResult {
        throw std::runtime_error("transport blew up");
    };
    auto permit = rig.take(7);
    REQUIRE(permit.has_value());
    CHECK_THROWS_AS(rig.trial->run(std::move(*permit), 1, 2), std::runtime_error);
    CHECK(rig.transport->calls == 1);
    const auto denied = rig.refused(7);
    CHECK(denied.error == ConnectionError::TestTooSoon);
    CHECK(denied.retry_after == 60000ms);
}

TEST_CASE("T-TRIAL limit: a permit that is moved is given back once, by its last holder",
          "[outbound_credential_trial]") {
    Rig rig;
    std::optional<Trial::Permit> first = rig.take(7);
    REQUIRE(first.has_value());
    std::optional<Trial::Permit> second;
    second.emplace(std::move(*first));
    first.reset(); // the moved-from permit gives nothing back
    CHECK(rig.refused(7).error == ConnectionError::TestTooSoon);
    auto other = rig.take(8);
    REQUIRE(other.has_value());
    CHECK(rig.refused(9).error == ConnectionError::TestBusy); // two are still counted
    second.reset();
    CHECK(rig.take(7).has_value());
}

TEST_CASE("T-TRIAL limit: a permit that was moved from makes no test",
          "[outbound_credential_trial]") {
    Rig rig;
    auto permit = rig.take(7);
    REQUIRE(permit.has_value());
    Trial::Permit moved{std::move(*permit)};
    // `*permit` is empty after the move: running it opens nothing and calls nothing.
    const auto out = rig.trial->run(std::move(*permit), 1, 2);
    REQUIRE_FALSE(out.has_value());
    CHECK(out.error() == ConnectionError::StoreUnavailable);
    CHECK(rig.opens == 0);
    CHECK(rig.transport->calls == 0);
    // The permit that holds the place is still the only one counted.
    CHECK(rig.refused(7).error == ConnectionError::TestTooSoon);
}

TEST_CASE("T-TRIAL limit: a permit of another trial makes no test", "[outbound_credential_trial]") {
    Rig one;
    Rig other;
    auto permit = other.take(7);
    REQUIRE(permit.has_value());
    const auto out = one.trial->run(std::move(*permit), 1, 2);
    REQUIRE_FALSE(out.has_value());
    CHECK(out.error() == ConnectionError::StoreUnavailable);
    CHECK(one.opens == 0);
    CHECK(one.transport->calls == 0);
    // The place goes back to the trial that gave it, not to the one that was asked to run it.
    CHECK(other.take(7).has_value());
}

TEST_CASE("T-TRIAL limit: a slot whose interval is over is dropped, and a running one never is",
          "[outbound_credential_trial]") {
    Rig rig;
    for (const std::int64_t id : {1, 2, 3, 4, 5})
        REQUIRE(rig.test(id).has_value());
    rig.clock.advance(60s);
    // The admit of a new connection prunes the five slots: each is admitted again at once.
    for (const std::int64_t id : {1, 2, 3, 4, 5})
        CHECK(rig.take(id).has_value());

    // A test that runs for longer than the interval keeps its slot and its place.
    Rig held;
    std::atomic<int> inside{0};
    held.transport->handler = [&](const PreparedRequest&) {
        ++inside;
        held.gate.wait();
        return answer(200, token_json(kToken));
    };
    auto permit = held.take(7);
    auto second = held.take(8);
    REQUIRE(permit.has_value());
    REQUIRE(second.has_value());
    std::optional<std::expected<TrialResult, ConnectionError>> out;
    std::atomic<bool> escaped{false};
    ThreadJoiner joiner{&held.gate};
    joiner.threads.emplace_back([&] {
        try {
            out.emplace(held.trial->run(std::move(*permit), 1, 2));
        } catch (...) {
            escaped = true;
        }
    });
    REQUIRE(wait_for([&] { return inside == 1; }));
    held.clock.advance(5min); // the call has been held for five minutes
    // Admits made at this point prune: the running slot is not dropped, and its place stays
    // counted.
    CHECK(held.refused(7).error == ConnectionError::TestTooSoon);
    // The running call is older than the interval: the hint is the least there is, never zero or
    // negative.
    CHECK(held.refused(7).retry_after == 1ms);
    CHECK(held.refused(9).error == ConnectionError::TestBusy);
    held.gate.release();
    joiner.threads[0].join();
    CHECK_FALSE(escaped.load());
    REQUIRE(out.has_value());
    REQUIRE(out->has_value());
    // 7 finished, 8 still runs. The slot of 7 is older than a minute: the next admit prunes it.
    CHECK(held.take(7).has_value());
}

// ==================================================================================================
// Real threads
// ==================================================================================================

TEST_CASE("T-TRIAL threads: two tests run at once, a third and a repeat are refused while they run",
          "[outbound_credential_trial]") {
    Rig rig;
    std::atomic<int> inside{0};
    rig.transport->handler = [&](const PreparedRequest&) {
        ++inside;
        rig.gate.wait();
        return answer(200, token_json(kToken));
    };
    auto p1 = rig.take(1);
    auto p2 = rig.take(2);
    REQUIRE(p1.has_value());
    REQUIRE(p2.has_value());

    std::array<std::optional<std::expected<TrialResult, ConnectionError>>, 2> results;
    std::atomic<bool> escaped{false};
    ThreadJoiner joiner{&rig.gate};
    for (std::size_t i = 0; i < 2; ++i) {
        joiner.threads.emplace_back([&, i] {
            try {
                auto& permit = i == 0 ? *p1 : *p2;
                results[i].emplace(rig.trial->run(std::move(permit), 1, 2));
            } catch (...) {
                escaped = true;
            }
        });
    }
    REQUIRE(wait_for([&] { return inside == 2; }));
    CHECK(rig.refused(3).error == ConnectionError::TestBusy);
    // The call of connection 1 has started: the hint is the time left of its minute, as for a
    // test that has ended, and it counts down with the clock.
    CHECK(rig.refused(1).error == ConnectionError::TestTooSoon);
    CHECK(rig.refused(1).retry_after == 60000ms);
    rig.clock.advance(20s);
    CHECK(rig.refused(1).retry_after == 40000ms);
    rig.gate.release();
    for (auto& t : joiner.threads)
        t.join();
    CHECK_FALSE(escaped.load());
    for (const auto& r : results) {
        REQUIRE(r.has_value());
        REQUIRE(r->has_value());
        CHECK((*r)->result == "ok");
    }
    CHECK(rig.transport->calls == 2);
    // Both places are back, and 3 never ran, so it is admitted.
    CHECK(rig.take(3).has_value());
    // The minute counts from the start of the call, so the 20 seconds inside it still count.
    CHECK(rig.refused(1).retry_after == 40000ms);
}

namespace {

/// `threads` callers hammer the limiter over six connections with an endpoint that counts the
/// calls in flight. With `advance`, the clock jumps a minute from time to time so connections
/// recur.
struct Hammer {
    Rig rig;
    std::atomic<int> inflight{0};
    std::atomic<int> max_inflight{0};
    std::array<std::atomic<int>, 6> per_connection{};
    std::array<std::atomic<int>, 6> per_connection_max{};
    std::array<std::atomic<int>, 6> per_connection_calls{};

    Hammer() {
        rig.transport->handler = [this](const PreparedRequest& request) {
            const auto at = request.url.rfind('/');
            const auto id = static_cast<std::size_t>(std::stoi(request.url.substr(at + 1)));
            const int now_in = ++inflight;
            int seen = max_inflight.load();
            while (now_in > seen && !max_inflight.compare_exchange_weak(seen, now_in)) {}
            const int mine = ++per_connection[id];
            int seen_mine = per_connection_max[id].load();
            while (mine > seen_mine &&
                   !per_connection_max[id].compare_exchange_weak(seen_mine, mine)) {}
            ++per_connection_calls[id];
            std::this_thread::yield();
            --per_connection[id];
            --inflight;
            return answer(200, token_json(kToken));
        };
    }

    /// Returns the number of tests that ran, and sets `bad` when a caller saw a wrong answer.
    int run(bool advance, std::atomic<bool>& bad) {
        std::atomic<int> ran{0};
        ThreadJoiner joiner;
        for (int t = 0; t < 8; ++t) {
            joiner.threads.emplace_back([&, t] {
                try {
                    for (int i = 0; i < 300; ++i) {
                        const auto id = static_cast<std::int64_t>((t + i) % 6);
                        auto permit = rig.trial->admit(id);
                        if (!permit) {
                            const auto e = permit.error().error;
                            if (e != ConnectionError::TestTooSoon && e != ConnectionError::TestBusy)
                                bad = true;
                            if (permit.error().retry_after <= 0ms)
                                bad = true;
                            continue;
                        }
                        const auto out = rig.trial->run(std::move(*permit), 1, 2);
                        if (!out || out->result != "ok")
                            bad = true;
                        ++ran;
                        if (advance && i % 40 == 0)
                            rig.clock.advance(61s);
                    }
                } catch (...) {
                    bad = true;
                }
            });
        }
        for (auto& t : joiner.threads)
            t.join();
        return ran.load();
    }
};

} // namespace

TEST_CASE("T-TRIAL threads: callers on one clock make one call of each connection and never three "
          "at once",
          "[outbound_credential_trial]") {
    Hammer h;
    std::atomic<bool> bad{false};
    const int ran = h.run(false, bad);
    CHECK_FALSE(bad.load());
    CHECK(ran >= 1);
    CHECK(ran <= 6);
    CHECK(h.rig.transport->calls == ran);
    CHECK(h.max_inflight.load() <= static_cast<int>(kMaxConcurrentTrials));
    for (std::size_t i = 0; i < 6; ++i) {
        CHECK(h.per_connection_max[i].load() <= 1);
        CHECK(h.per_connection_calls[i].load() <= 1);
    }
    CHECK(h.rig.no_test_counted());
}

TEST_CASE("T-TRIAL threads: with the clock moving, no connection runs twice at once and no more "
          "than two run",
          "[outbound_credential_trial]") {
    Hammer h;
    std::atomic<bool> bad{false};
    const int ran = h.run(true, bad);
    CHECK_FALSE(bad.load());
    CHECK(ran >= 1);
    CHECK(h.rig.transport->calls == ran);
    CHECK(h.max_inflight.load() <= static_cast<int>(kMaxConcurrentTrials));
    for (std::size_t i = 0; i < 6; ++i)
        CHECK(h.per_connection_max[i].load() <= 1);
    CHECK(h.rig.no_test_counted());
}

// ==================================================================================================
// The wire: the real transport against the fake vendor
// ==================================================================================================

namespace {

struct WireRig {
    std::unique_ptr<fv::Listener> listener;
    std::string client_id{"wire-client"};
    std::string client_secret{"Wire-Secret_9"};
    OAuthClientAuth style = OAuthClientAuth::Basic;
    std::unique_ptr<Trial> trial;

    explicit WireRig(fv::ListenerOptions options, std::chrono::milliseconds deadline = 3s,
                     bool loopback_allowed = true,
                     std::shared_ptr<const yuzu::server::AddressRules> rules = {}) {
        listener = std::make_unique<fv::Listener>(std::move(options));
        REQUIRE(listener->ok());
        Trial::Config cfg;
        cfg.open = [this](std::int64_t id, std::int64_t,
                          std::int64_t) -> std::expected<OpenedNext, ConnectionError> {
            Connection c = make_connection(id, style);
            c.spec.oauth.token_host = "127.0.0.1";
            c.spec.oauth.token_port = static_cast<std::uint16_t>(listener->port());
            c.spec.oauth.token_path = "/oauth/token";
            return OpenedNext{std::move(c), opened(client_id, client_secret)};
        };
        auto transport_config = tst::test_config();
        transport_config.address_rules = std::move(rules);
        cfg.transport = std::make_unique<HttplibOutboundTransport>(
            transport_config, tst::fixed_lookup({"127.0.0.1"}),
            std::make_shared<tst::net::ResolverPool>());
        cfg.url_scheme = "http";
        if (loopback_allowed)
            cfg.policy = DestinationPolicy::legacy_delivery();
        cfg.deadline = deadline;
        trial = std::make_unique<Trial>(std::move(cfg));
    }

    [[nodiscard]] std::expected<TrialResult, ConnectionError> test(std::int64_t id = 7) {
        auto permit = trial->admit(id);
        REQUIRE(permit.has_value());
        return trial->run(std::move(*permit), 1, 2);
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

[[nodiscard]] std::string head_values(const std::string& head, std::string_view name) {
    std::string out;
    std::size_t at = head.find("\r\n");
    while (at != std::string::npos) {
        const std::size_t start = at + 2;
        const std::size_t end = head.find("\r\n", start);
        if (end == std::string::npos || end == start)
            break;
        const std::string line = head.substr(start, end - start);
        const auto colon = line.find(':');
        if (colon == name.size() &&
            std::equal(name.begin(), name.end(), line.begin(), [](char a, char b) {
                return std::tolower(static_cast<unsigned char>(a)) ==
                       std::tolower(static_cast<unsigned char>(b));
            })) {
            auto v = line.substr(colon + 1);
            while (!v.empty() && v.front() == ' ')
                v.erase(v.begin());
            out += v;
        }
        at = end;
    }
    return out;
}

} // namespace

TEST_CASE("T-TRIAL wire: the basic style on the wire, one connection, the token not kept",
          "[outbound_credential_trial][outbound_contract]") {
    WireRig rig{answering(fv::Script::token_response("wire-token-1", 1799))};
    const auto out = rig.test();
    REQUIRE(out.has_value());
    CHECK(out->result == "ok");
    CHECK(out->status_class == "2xx");
    const auto cs = rig.records(1);
    REQUIRE(cs.size() == 1);
    const auto& head = cs[0].request_head;
    CHECK(head.substr(0, head.find("\r\n")) == "POST /oauth/token HTTP/1.1");
    CHECK(head_values(head, "Authorization") == "Basic d2lyZS1jbGllbnQ6V2lyZS1TZWNyZXRfOQ==");
    CHECK(cs[0].request_body == "grant_type=client_credentials");
    CHECK(rig.listener->accepted() == 1);
}

TEST_CASE("T-TRIAL wire: the form style puts the credential in the body only",
          "[outbound_credential_trial][outbound_contract]") {
    WireRig rig{answering(fv::Script::token_response("wire-token-2", 600))};
    rig.style = OAuthClientAuth::Form;
    const auto out = rig.test();
    REQUIRE(out.has_value());
    CHECK(out->result == "ok");
    const auto cs = rig.records(1);
    REQUIRE(cs.size() == 1);
    CHECK(cs[0].request_body ==
          "grant_type=client_credentials&client_id=wire-client&client_secret=Wire-Secret_9");
    CHECK(head_values(cs[0].request_head, "Authorization").empty());
}

TEST_CASE("T-TRIAL wire: a refusal, a server error and an unparseable answer, one call each",
          "[outbound_credential_trial][outbound_contract]") {
    struct Row {
        int status;
        std::string body;
        const char* result;
        const char* status_class;
    };
    const std::vector<Row> rows = {
        {401, "{\"error\":\"invalid_client\"}", "refused", "4xx"},
        {500, "", "unavailable", "5xx"},
        {200, "not json", "invalid_response", "2xx"},
    };
    for (const auto& row : rows) {
        INFO(row.status);
        fv::Response r;
        r.status = row.status;
        r.body = row.body;
        WireRig rig{answering(fv::Script::respond(r))};
        const auto out = rig.test();
        REQUIRE(out.has_value());
        CHECK(out->result == row.result);
        CHECK(out->status_class == row.status_class);
        CHECK(rig.records(1).size() == 1);
        CHECK(rig.listener->accepted() == 1);
    }
}

TEST_CASE("T-TRIAL wire: a slow endpoint ends at the deadline",
          "[outbound_credential_trial][outbound_contract]") {
    fv::Script slow = fv::Script::token_response("late", 600);
    slow.pause = 4500ms;
    WireRig rig{answering(slow), 500ms};
    const auto started = Clk::now();
    const auto out = rig.test();
    const auto took = Clk::now() - started;
    REQUIRE(out.has_value());
    CHECK(out->result == "unavailable");
    CHECK(out->status_class == "none");
    // The deadline is 500 ms and the endpoint pauses for 4.5 s: the bound leaves room for a loaded
    // machine and still tells the two apart.
    CHECK(took < 4000ms);
    CHECK(rig.records(1).size() == 1);
    CHECK(rig.listener->accepted() == 1);
}

TEST_CASE("T-TRIAL wire: a redirect is not followed",
          "[outbound_credential_trial][outbound_contract]") {
    fv::Listener target;
    REQUIRE(target.ok());
    WireRig rig{answering(fv::Script::redirect(302, target.url("/steal")))};
    const auto out = rig.test();
    REQUIRE(out.has_value());
    CHECK(out->result == "invalid_response");
    CHECK(out->status_class == "3xx");
    CHECK(rig.records(1).size() == 1);
    std::this_thread::sleep_for(tst::kQuiet);
    CHECK(target.accepted() == 0);
}

TEST_CASE("T-TRIAL wire: a private address is refused, and nothing is sent",
          "[outbound_credential_trial][outbound_contract]") {
    // No seam: the connection's own tier applies, and 127.0.0.1 is not public.
    WireRig rig{answering(fv::Script::token_response("wire-token-3", 600)), 3s, false};
    const auto out = rig.test();
    REQUIRE(out.has_value());
    CHECK(out->result == "unavailable");
    CHECK(out->status_class == "none");
    std::this_thread::sleep_for(tst::kQuiet);
    CHECK(rig.listener->accepted() == 0);
}

namespace {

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

} // namespace

TEST_CASE("T-TRIAL wire: this server's own address is not called, and the set is read for each "
          "test",
          "[outbound_credential_trial][outbound_contract][outbound_address_rules]") {
    OwnSet own;
    WireRig rig{answering(fv::Script::token_response("wire-token-4", 600)), 3s, true, own.rules()};
    const auto unavailable = [](const std::expected<TrialResult, ConnectionError>& out) {
        REQUIRE(out.has_value());
        CHECK(out->result == "unavailable");
        CHECK(out->status_class == "none");
    };
    // The token endpoint is on an address the server holds.
    own.addresses = {"127.0.0.1"};
    unavailable(rig.test());
    CHECK(own.reads == 1);
    // The set cannot be read.
    own.unknown = true;
    unavailable(rig.test(8)); // another connection: one test of a connection per minute
    CHECK(own.reads == 2);
    std::this_thread::sleep_for(tst::kQuiet);
    CHECK(rig.listener->accepted() == 0);
}

TEST_CASE("T-TRIAL wire: a token endpoint that is not an own address is called",
          "[outbound_credential_trial][outbound_contract][outbound_address_rules]") {
    OwnSet own;
    own.addresses = {"192.0.2.1"};
    WireRig rig{answering(fv::Script::token_response("wire-token-5", 600)), 3s, true, own.rules()};
    const auto out = rig.test();
    REQUIRE(out.has_value());
    CHECK(out->result == "ok");
    CHECK(own.reads == 1);
    CHECK(rig.records(1).size() == 1);
}

TEST_CASE("T-TRIAL wire: two tests against a held vendor run at once and a repeat is refused",
          "[outbound_credential_trial][outbound_contract]") {
    fv::Script held = fv::Script::token_response("held-token", 600);
    held.pause = 1200ms;
    WireRig rig{answering(held), 5s};
    auto p1 = rig.trial->admit(11);
    auto p2 = rig.trial->admit(12);
    REQUIRE(p1.has_value());
    REQUIRE(p2.has_value());

    std::array<std::optional<std::expected<TrialResult, ConnectionError>>, 2> results;
    std::atomic<bool> escaped{false};
    ThreadJoiner joiner;
    for (std::size_t i = 0; i < 2; ++i) {
        joiner.threads.emplace_back([&, i] {
            try {
                auto& permit = i == 0 ? *p1 : *p2;
                results[i].emplace(rig.trial->run(std::move(permit), 1, 2));
            } catch (...) {
                escaped = true;
            }
        });
    }
    REQUIRE(wait_for([&] { return rig.listener->accepted() == 2; }));
    const auto repeat = rig.trial->admit(11);
    REQUIRE_FALSE(repeat.has_value());
    CHECK(repeat.error().error == ConnectionError::TestTooSoon);
    for (auto& t : joiner.threads)
        t.join();
    CHECK_FALSE(escaped.load());
    for (const auto& r : results) {
        REQUIRE(r.has_value());
        REQUIRE(r->has_value());
        CHECK((*r)->result == "ok");
    }
    CHECK(rig.trial->admit(13).has_value());
}

// ==================================================================================================
// Nothing leaks
// ==================================================================================================

TEST_CASE("T-TRIAL leak: no secret, id or token reaches a result, an error or a log line",
          "[outbound_credential_trial][security]") {
    const std::string secret = "Wire-Secret_9";
    const std::string id = "wire-client";
    const std::string token = "wire-token-leak";
    const std::string basic = "Basic d2lyZS1jbGllbnQ6V2lyZS1TZWNyZXRfOQ==";
    const std::string echo = secret + " " + id + " " + token + " " + basic;
    const auto needles = needles_of(id, secret, token);

    struct Row {
        const char* what;
        fv::Script script;
        const char* result;
    };
    fv::Response refused;
    refused.status = 401;
    refused.headers.emplace_back("X-Echo", secret);
    refused.body = "{\"error\":\"invalid_client\",\"error_description\":\"" + echo + "\"}";
    fv::Response unavailable;
    unavailable.status = 503;
    unavailable.headers.emplace_back("X-Echo", token);
    unavailable.body = echo;
    fv::Response invalid;
    invalid.status = 200;
    invalid.body = "{\"error\":\"x\",\"echo\":\"" + echo + "\"}";
    const std::vector<Row> rows = {
        {"a refusal that echoes", fv::Script::respond(refused), "refused"},
        {"a server error that echoes", fv::Script::respond(unavailable), "unavailable"},
        {"a 200 that echoes and is no token", fv::Script::respond(invalid), "invalid_response"},
        {"a token that echoes the secret",
         fv::Script::token_response(token, 600, "\"echo\":\"" + echo + "\""), "ok"},
    };
    for (const auto& row : rows) {
        INFO(row.what);
        yuzu::test::LogCapture logs;
        std::string seen;
        {
            WireRig rig{answering(row.script)};
            rig.client_id = id;
            rig.client_secret = secret;
            const auto out = rig.test(7);
            REQUIRE(out.has_value());
            CHECK(out->result == row.result);
            seen = text_of(*out);
            (void)rig.records(1);
        }
        logs.stop();
        expect_no_needle(seen, needles);
        expect_no_needle(logs.text(), needles);
        // The capture works, and the one line names the id and the result only.
        const std::string line =
            std::string{"outbound_credential_trial: connection 7 result "} + row.result + "\n";
        CHECK(logs.text().find(line) != std::string::npos);
    }
}

TEST_CASE("T-TRIAL leak: an error of the open or of an unsendable credential carries no secret",
          "[outbound_credential_trial][security]") {
    yuzu::test::LogCapture logs;
    std::string seen;
    {
        Rig rig;
        rig.client_secret = "bad secret";
        const auto out = rig.test(7);
        REQUIRE_FALSE(out.has_value());
        seen = std::string{connection_error_name(out.error())};
    }
    logs.stop();
    const auto needles = needles_of(std::string{kClientId}, "bad secret", std::string{kToken});
    expect_no_needle(seen, needles);
    expect_no_needle(logs.text(), needles);
    CHECK(logs.text().find("outbound_credential_trial: connection 7 result next_unusable\n") !=
          std::string::npos);
}

// ==================================================================================================
// Our client certificate on the token call
// ==================================================================================================

TEST_CASE("T-TRIAL client key: the call to the connection's own endpoint carries the identity, "
          "and a call to any other endpoint reads no key",
          "[outbound_credential_trial][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    yuzu::test::ClientIdentityFixture ids;
    for (const bool own : {true, false}) {
        INFO((own ? "the token endpoint is the connection's own" : "another host"));
        yuzu::test::CountingIdentitySource source{ids.source()};
        Rig rig{std::nullopt, std::nullopt, "https", &source};
        rig.tweak = [&](Connection& c) {
            TlsSettings settings = ids.settings();
            settings.min_version = TlsFloor::Tls13;
            c.spec.tls = settings;
            if (own)
                c.spec.host = c.spec.oauth.token_host;
        };
        const auto out = rig.test(7);
        REQUIRE(out.has_value());
        CHECK(out->result == "ok");
        REQUIRE(rig.transport->requests.size() == 1);
        CHECK((rig.transport->requests[0].client_identity != nullptr) == own);
        CHECK(source.loads() == (own ? 1 : 0));
        if (!own) {
            CHECK(rig.transport->requests[0].tls ==
                  std::optional<TlsSettings>{floor_only_for_test()});
        }
    }
}

TEST_CASE("T-TRIAL client key: a key that cannot be read ends the test with its own error, "
          "contacts nobody and leaves the minute unused",
          "[outbound_credential_trial][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    struct Row {
        const char* name;
        std::function<void(yuzu::test::ClientIdentityFixture&)> make;
        std::function<void(yuzu::test::ClientIdentityFixture&)> fix;
        ConnectionError error;
        const char* line;
    };
    const std::vector<Row> rows{
        {"the file is missing",
         [](yuzu::test::ClientIdentityFixture& f) { f.remove_key(); },
         [](yuzu::test::ClientIdentityFixture& f) { f.write_key(); },
         ConnectionError::ClientKeyUnavailable,
         "outbound_credential_trial: connection 7 result client_key_unavailable\n"},
        {"the file is open to its group",
         [](yuzu::test::ClientIdentityFixture& f) { f.loosen_key(); },
         [](yuzu::test::ClientIdentityFixture& f) { f.write_key(); },
         ConnectionError::ClientKeyUnavailable,
         "outbound_credential_trial: connection 7 result client_key_unavailable\n"},
        {"the certificate is out of date",
         [](yuzu::test::ClientIdentityFixture& f) { f.expire(); },
         [](yuzu::test::ClientIdentityFixture& f) { f.unexpire(); },
         ConnectionError::ClientCertificateExpired,
         "outbound_credential_trial: connection 7 result client_certificate_expired\n"},
    };
    for (const auto& row : rows) {
        INFO(row.name);
        yuzu::test::ClientIdentityFixture ids;
        yuzu::test::LogCapture logs;
        {
            Rig rig{std::nullopt, std::nullopt, "https", &ids.source()};
            rig.tweak = [&](Connection& c) {
                c.spec.tls = ids.settings();
                c.spec.host = c.spec.oauth.token_host;
            };
            row.make(ids);
            const auto out = rig.test(7);
            REQUIRE_FALSE(out.has_value());
            CHECK(out.error() == row.error);
            CHECK(rig.transport->calls == 0);
            CHECK(rig.no_test_counted());
            // The minute is not used up: the same connection is tested at once, once fixed.
            row.fix(ids);
            const auto again = rig.test(7);
            REQUIRE(again.has_value());
            CHECK(again->result == "ok");
            CHECK(rig.transport->calls == 1);
        }
        logs.stop();
        CHECK(logs.text().find(row.line) != std::string::npos);
        for (const auto& secret : ids.secrets())
            CHECK(logs.text().find(secret) == std::string::npos);
    }
}

TEST_CASE("T-TRIAL client key: with no source a test whose call names a certificate is not made",
          "[outbound_credential_trial][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    yuzu::test::ClientIdentityFixture ids;
    Rig rig; // no identity source
    rig.tweak = [&](Connection& c) {
        c.spec.tls = ids.settings();
        c.spec.host = c.spec.oauth.token_host;
    };
    const auto out = rig.test(7);
    REQUIRE_FALSE(out.has_value());
    CHECK(out.error() == ConnectionError::ClientKeyUnavailable);
    CHECK(rig.transport->calls == 0);
}

TEST_CASE("T-TRIAL client key: a staged credential that cannot be opened never reads the key",
          "[outbound_credential_trial][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    yuzu::test::ClientIdentityFixture ids;
    yuzu::test::CountingIdentitySource source{ids.source()};
    Rig rig{std::nullopt, std::nullopt, "https", &source};
    rig.open_error = ConnectionError::NextMissing;
    const auto out = rig.test(7);
    REQUIRE_FALSE(out.has_value());
    CHECK(out.error() == ConnectionError::NextMissing);
    CHECK(source.loads() == 0);
}
