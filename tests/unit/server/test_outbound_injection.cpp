/**
 * test_outbound_injection.cpp -- PR 1.1c-2 (outbound REST engine): inject_credential() of
 * outbound_credential_injection.hpp, the one place a credential is put into a prepared request.
 * Each refusal below is a request that must go out with no credential rather than with a wrong
 * one (a header smuggled through a secret, a second Authorization header, a reserved header
 * name), and a refusal leaves the request exactly as it was. Each case has a positive twin.
 *
 * Pure: no I/O, no network, no clock. The request is built by hand and never sent. Every expected
 * header value is written out, the base64 text included.
 */
#include "outbound_credential_injection.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <iterator>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

#include "outbound_header_names.hpp"
#include "outbound_sweep_support.hpp"

using namespace yuzu::server::outbound;
using namespace std::string_literals;
using Bytes = std::vector<std::uint8_t>;

namespace {

Bytes bytes(std::string_view s) {
    return {s.begin(), s.end()};
}

PreparedRequest request() {
    return PreparedRequest{"https://host.example/items",
                           "POST",
                           {{"X-Request-Id", "r-1"}, {"Accept", "application/json"}},
                           R"({"a":1})",
                           "application/json",
                           yuzu::server::DestinationPolicy::legacy_delivery()};
}

/// Every field of two requests is the same.
bool same(const PreparedRequest& a, const PreparedRequest& b) {
    return a.url == b.url && a.method == b.method && a.headers == b.headers && a.body == b.body &&
           a.content_type == b.content_type && a.policy.tier() == b.policy.tier();
}

using Fault = InjectFault;

std::expected<void, InjectFault> inject(PreparedRequest& r, AuthScheme scheme,
                                        std::string_view user, std::string_view secret,
                                        std::string name = "") {
    const Bytes u = bytes(user);
    const Bytes s = bytes(secret);
    return inject_credential(
        r, AuthInjection{scheme, std::move(name)},
        CredentialView{std::span<const std::uint8_t>{u}, std::span<const std::uint8_t>{s}});
}

/// A refusal: the code is `want` and the request is unchanged.
void check_refused(AuthScheme scheme, std::string_view user, std::string_view secret,
                   const std::string& name, InjectFault want, PreparedRequest r = request()) {
    const PreparedRequest before = r;
    const auto res = inject(r, scheme, user, secret, name);
    REQUIRE_FALSE(res.has_value());
    CHECK(res.error() == want);
    CHECK(same(r, before));
}

} // namespace

TEST_CASE("T20 basic: RFC 7617 vector (Aladdin / open sesame) and non-ASCII bytes",
          "[outbound_injection]") {
    auto r = request();
    REQUIRE(inject(r, AuthScheme::Basic, "Aladdin", "open sesame").has_value());
    REQUIRE(r.headers.size() == 3);
    // Exactly one header added, at the end; the others are as they were.
    CHECK(r.headers[0] == std::pair<std::string, std::string>{"X-Request-Id", "r-1"});
    CHECK(r.headers[1] == std::pair<std::string, std::string>{"Accept", "application/json"});
    CHECK(r.headers[2] == std::pair<std::string, std::string>{
                              "Authorization", "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="});
    const auto base = request();
    CHECK(r.url == base.url);
    CHECK(r.method == base.method);
    CHECK(r.body == base.body);
    CHECK(r.content_type == base.content_type);

    // Non-ASCII bytes in the user and the secret: base64 of the raw bytes C3 A9 3A FF.
    auto n = request();
    REQUIRE(inject(n, AuthScheme::Basic, "\xC3\xA9", "\xFF").has_value());
    CHECK(n.headers.back().second == "Basic w6k6/w==");
    // An empty user is allowed: base64 of ":secret".
    auto e = request();
    REQUIRE(inject(e, AuthScheme::Basic, "", "secret").has_value());
    CHECK(e.headers.back().second == "Basic OnNlY3JldA==");
    // NUL, 0xFF, CR, LF, space and ':' in the secret are not refused: Basic encodes any bytes.
    auto z = request();
    REQUIRE(inject(z, AuthScheme::Basic, "u", "\0\xFF"s).has_value());
    CHECK(z.headers.back().second == "Basic dToA/w==");
    auto c = request();
    REQUIRE(inject(c, AuthScheme::Basic, "u", "a:b c\r\n").has_value());
    CHECK(c.headers.back().second == "Basic dTphOmIgYw0K");
}

TEST_CASE("T20 base64 vectors 0 to 6 bytes and 0x00 / 0xFF bytes", "[outbound_injection]") {
    // RFC 4648 section 10: the test vectors, then the byte values the sections above cover.
    const std::vector<std::pair<std::string, std::string>> vectors = {
        {"", ""},
        {"f", "Zg=="},
        {"fo", "Zm8="},
        {"foo", "Zm9v"},
        {"foob", "Zm9vYg=="},
        {"fooba", "Zm9vYmE="},
        {"foobar", "Zm9vYmFy"},
        {"\0"s, "AA=="},
        {"\xFF", "/w=="},
        {"\0\xFF"s, "AP8="},
        {"\xFF\xFF\xFF", "////"},
        {"\0\0\0"s, "AAAA"},
        {"\xFB\xEF\xBE", "++++"},
        {">?", "Pj8="},
    };
    for (const auto& [in, want] : vectors) {
        std::string out;
        detail::append_base64(out, in);
        INFO(want);
        CHECK(out == want);
    }
    // It appends: text already in the string is kept.
    std::string out = "Basic ";
    detail::append_base64(out, "foo");
    CHECK(out == "Basic Zm9v");
}

TEST_CASE("T20 bearer", "[outbound_injection]") {
    auto r = request();
    REQUIRE(inject(r, AuthScheme::BearerStatic, "", "abc.DEF-123_~+/=").has_value());
    REQUIRE(r.headers.size() == 3);
    CHECK(r.headers.back() ==
          std::pair<std::string, std::string>{"Authorization", "Bearer abc.DEF-123_~+/="});
    // The visible ASCII range is 0x21 to 0x7E, both ends included.
    auto lo = request();
    REQUIRE(inject(lo, AuthScheme::BearerStatic, "", "!").has_value());
    CHECK(lo.headers.back().second == "Bearer !");
    auto hi = request();
    REQUIRE(inject(hi, AuthScheme::BearerStatic, "", "~").has_value());
    CHECK(hi.headers.back().second == "Bearer ~");
    // A user name is not part of a bearer credential.
    auto u = request();
    REQUIRE(inject(u, AuthScheme::BearerStatic, "ignored", "tok").has_value());
    CHECK(u.headers.back().second == "Bearer tok");
}

TEST_CASE("T20 api key header", "[outbound_injection]") {
    auto r = request();
    REQUIRE(inject(r, AuthScheme::ApiKeyHeader, "", "k-123", "X-Service-Key").has_value());
    REQUIRE(r.headers.size() == 3);
    // The name as the connection gave it, the value the secret alone.
    CHECK(r.headers.back() == std::pair<std::string, std::string>{"X-Service-Key", "k-123"});
    // A header with a similar name is not a clash.
    auto similar = request();
    similar.headers.emplace_back("X-Service-Key2", "other");
    similar.headers.emplace_back("X-Service", "other");
    REQUIRE(inject(similar, AuthScheme::ApiKeyHeader, "", "k", "X-Service-Key").has_value());
    CHECK(similar.headers.size() == 5);
    // Case of the connection's name is kept.
    auto lower = request();
    REQUIRE(inject(lower, AuthScheme::ApiKeyHeader, "", "k", "x-service-key").has_value());
    CHECK(lower.headers.back().first == "x-service-key");
}

TEST_CASE("T20 none is a no-op", "[outbound_injection]") {
    auto r = request();
    const auto before = r;
    REQUIRE(inject(r, AuthScheme::None, "", "").has_value());
    CHECK(same(r, before));
    // With credential bytes, a header name and an Authorization header already there: still a
    // no-op that succeeds.
    r.headers.emplace_back("Authorization", "Basic existing");
    const auto with_auth = r;
    REQUIRE(inject(r, AuthScheme::None, "user", "secret", "X-Whatever").has_value());
    CHECK(same(r, with_auth));
}

TEST_CASE("T20 refusals leave the request unchanged: colon in user, header present in any case, "
          "bad header name, CR/LF, space, 0x80, empty secret",
          "[outbound_injection]") {
    // A colon in a Basic user name.
    check_refused(AuthScheme::Basic, "a:b", "secret", "", Fault::BasicUserColon);
    check_refused(AuthScheme::Basic, ":", "secret", "", Fault::BasicUserColon);
    // An empty Basic secret.
    check_refused(AuthScheme::Basic, "user", "", "", Fault::BadCredentialBytes);

    // The header is already there, in any letter case.
    for (const char* present :
         {"Authorization", "authorization", "AUTHORIZATION", "aUtHoRiZaTiOn"}) {
        for (const auto scheme : {AuthScheme::Basic, AuthScheme::BearerStatic}) {
            auto r = request();
            r.headers.emplace_back(present, "x");
            INFO(present);
            check_refused(scheme, "u", "secret", "", Fault::HeaderPresent, r);
        }
    }
    for (const char* present : {"X-Service-Key", "x-service-key", "X-SERVICE-KEY"}) {
        auto r = request();
        r.headers.emplace_back(present, "x");
        INFO(present);
        check_refused(AuthScheme::ApiKeyHeader, "", "secret", "X-Service-Key", Fault::HeaderPresent,
                      r);
    }

    // A header name an ApiKeyHeader may not use: not a token, a `_`, reserved, empty.
    for (const char* bad :
         {"X_Key", "X_Api_Key", "Authorization", "authorization", "Host", "Cookie", "Content-Type",
          "Proxy-Foo", "Bad Name", "", "X:Y", "x\r\ny", "X-K\xC3\xA9"}) {
        INFO(bad);
        check_refused(AuthScheme::ApiKeyHeader, "", "secret", bad, Fault::BadHeaderName);
    }

    // A secret a bearer token or an API key may not hold: empty, space, controls, DEL, bytes of
    // 0x80 or above.
    for (const auto scheme : {AuthScheme::BearerStatic, AuthScheme::ApiKeyHeader}) {
        const std::string name = scheme == AuthScheme::ApiKeyHeader ? "X-Service-Key" : "";
        for (const auto& secret :
             {""s, " "s, "a b"s, "a\r\nb"s, "a\nb"s, "a\rb"s, "a\tb"s, "a\0b"s, "\x1F"s, "a\x7F"s,
              "\x80"s, "\xFF"s, "caf\xC3\xA9"s, " tok"s, "tok "s}) {
            INFO("secret of " << secret.size() << " bytes");
            check_refused(scheme, "", secret, name, Fault::BadCredentialBytes);
        }
    }

    // Order of the checks: the header name, then a header already present, then the credential.
    {
        auto r = request();
        r.headers.emplace_back("X-Service-Key", "x");
        check_refused(AuthScheme::ApiKeyHeader, "", "a b", "X-Service-Key", Fault::HeaderPresent,
                      r);
        check_refused(AuthScheme::ApiKeyHeader, "", "a b", "X_Key", Fault::BadHeaderName, r);
        auto b = request();
        b.headers.emplace_back("Authorization", "x");
        check_refused(AuthScheme::Basic, "a:b", "", "", Fault::HeaderPresent, b);
        check_refused(AuthScheme::BearerStatic, "", "a b", "", Fault::HeaderPresent, b);
    }
    // A Basic user colon is checked before an empty secret.
    check_refused(AuthScheme::Basic, "a:b", "", "", Fault::BasicUserColon);
}

TEST_CASE("T20 no fault carries a credential byte (EC 9 sentinel scan starts here)",
          "[outbound_injection]") {
    // The fault is a plain one-byte enum: it cannot hold text.
    STATIC_REQUIRE(std::is_enum_v<InjectFault>);
    STATIC_REQUIRE(sizeof(InjectFault) == 1);

    const std::string sentinel = "SENTINEL-9d2e";
    const auto holds_sentinel = [&](const PreparedRequest& r) {
        const auto has = [&](const std::string& s) {
            return s.find("SENTINEL") != std::string::npos;
        };
        bool found = has(r.url) || has(r.method) || has(r.body) || has(r.content_type);
        for (const auto& [n, v] : r.headers)
            found = found || has(n) || has(v);
        return found;
    };
    // A refusal puts none of it anywhere in the request.
    for (const auto& [scheme, user, secret, name] :
         std::vector<std::tuple<AuthScheme, std::string, std::string, std::string>>{
             {AuthScheme::Basic, sentinel + ":x", sentinel, ""},
             {AuthScheme::Basic, sentinel, "", ""},
             {AuthScheme::BearerStatic, "", sentinel + " ", ""},
             {AuthScheme::ApiKeyHeader, "", sentinel + "\x01", "X-Service-Key"},
             {AuthScheme::ApiKeyHeader, "", sentinel, "X_" + sentinel},
         }) {
        auto r = request();
        const auto res = inject(r, scheme, user, secret, name);
        REQUIRE_FALSE(res.has_value());
        CHECK(static_cast<std::size_t>(res.error()) <
              static_cast<std::size_t>(InjectFault::kCount));
        CHECK_FALSE(holds_sentinel(r));
    }
    // A success holds the secret in the one header it added, and nowhere else in the request.
    // (This looks at the request only: it says nothing about the moved-from temporary.)
    auto ok = request();
    REQUIRE(inject(ok, AuthScheme::BearerStatic, "", sentinel).has_value());
    CHECK(ok.headers.back().second == "Bearer " + sentinel);
    ok.headers.pop_back();
    CHECK_FALSE(holds_sentinel(ok));

    // The guard zeroes the bytes a string still holds when it goes out of scope. (This string was
    // not moved from, and is longer than its small-string buffer, so the bytes sit in the heap
    // block it owns, which stays allocated while the string lives. A moved-from string is not
    // covered: see the known limit in docs/outbound-delivery-contract.md.)
    std::string secret(64, 'k');
    const char* block = secret.data();
    { const detail::ZeroOnExit wipe{secret}; }
    CHECK(secret.empty());
    for (std::size_t i = 0; i < 64; ++i)
        CHECK(block[i] == '\0');
}

TEST_CASE("T20 override and hop names, and names with other bytes, are BadHeaderName",
          "[outbound_injection]") {
    for (const auto n : yuzu::test::kOverrideAndHopHeaders) {
        for (const bool upper : {false, true}) {
            const auto name = yuzu::test::header_in_case(n, upper);
            INFO(name);
            check_refused(AuthScheme::ApiKeyHeader, "", "secret", name, Fault::BadHeaderName);
        }
    }
    for (const auto n : yuzu::test::kNonAlnumHeaderNames) {
        INFO(n);
        check_refused(AuthScheme::ApiKeyHeader, "", "secret", std::string{n}, Fault::BadHeaderName);
    }
}

TEST_CASE("T-SWEEP auth scheme: every scheme injects", "[outbound_injection]") {
    struct Want {
        AuthScheme scheme;
        std::size_t added;
        const char* name;
        const char* value;
    };
    const Want want[] = {
        {AuthScheme::None, 0, "", ""},
        {AuthScheme::Basic, 1, "Authorization", "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="},
        {AuthScheme::BearerStatic, 1, "Authorization", "Bearer open-sesame"},
        {AuthScheme::ApiKeyHeader, 1, "X-Service-Key", "open-sesame"},
        {AuthScheme::OAuth2ClientCredentials, 1, "Authorization", "Bearer open-sesame"},
    };
    static_assert(std::size(want) == static_cast<std::size_t>(AuthScheme::kCount));
    const auto failed = yuzu::server::outbound::test::sweep_failures<AuthScheme>([&](AuthScheme s) {
        const auto& w = want[static_cast<std::size_t>(s)];
        if (w.scheme != s)
            return false;
        auto r = request();
        const bool basic = s == AuthScheme::Basic;
        const auto res = inject(r, s, basic ? "Aladdin" : "", basic ? "open sesame" : "open-sesame",
                                s == AuthScheme::ApiKeyHeader ? "X-Service-Key" : "");
        if (!res.has_value() || r.headers.size() != 2 + w.added)
            return false;
        return w.added == 0 ||
               r.headers.back() == std::pair<std::string, std::string>{w.name, w.value};
    });
    CHECK(failed.empty());
}

TEST_CASE("T-AUTH auth scheme: refusals per scheme", "[outbound_injection]") {
    // Basic: a colon in the user, an empty secret.
    check_refused(AuthScheme::Basic, "a:b", "x", "", Fault::BasicUserColon);
    check_refused(AuthScheme::Basic, "a", "", "", Fault::BadCredentialBytes);
    // BearerStatic: a space in the secret.
    check_refused(AuthScheme::BearerStatic, "", "a b", "", Fault::BadCredentialBytes);
    // OAuth2ClientCredentials: the access token is the secret, and a space or an empty token is
    // refused like a bearer secret.
    check_refused(AuthScheme::OAuth2ClientCredentials, "", "a b", "", Fault::BadCredentialBytes);
    check_refused(AuthScheme::OAuth2ClientCredentials, "", "", "", Fault::BadCredentialBytes);
    // ApiKeyHeader: a reserved name.
    check_refused(AuthScheme::ApiKeyHeader, "", "k", "Authorization", Fault::BadHeaderName);
    // None refuses nothing, whatever it is given.
    auto r = request();
    r.headers.emplace_back("Authorization", "x");
    const auto before = r;
    REQUIRE(inject(r, AuthScheme::None, "a:b", "a b", "Host").has_value());
    CHECK(same(r, before));
    // A scheme outside the enum has no case: Unimplemented, request unchanged.
    for (const auto bad : {AuthScheme::kCount, static_cast<AuthScheme>(99)}) {
        auto q = request();
        const auto snapshot = q;
        const auto res = inject(q, bad, "u", "tok", "X-Service-Key");
        REQUIRE_FALSE(res.has_value());
        CHECK(res.error() == Fault::Unimplemented);
        CHECK(same(q, snapshot));
    }
}

TEST_CASE("contract rows: auth scheme table", "[outbound_injection]") {
    STATIC_REQUIRE(rows_complete<AuthScheme>(kRowsAuthScheme));
    for (const auto& r : kRowsAuthScheme) {
        CHECK(r.positive_test == "T-SWEEP auth scheme: every scheme injects");
        CHECK(r.negative_test == "T-AUTH auth scheme: refusals per scheme");
    }
}

TEST_CASE("T-AUTH X-Api-Key is a key header a connection may use", "[outbound_injection]") {
    for (const char* key : {"X-Api-Key", "x-api-key"}) {
        INFO(key);
        PreparedRequest r{"https://h.example/a",
                          "GET",
                          {},
                          {},
                          {},
                          yuzu::server::DestinationPolicy::public_only()};
        const std::string secret = "tok-1";
        const CredentialView view{
            {}, {reinterpret_cast<const std::uint8_t*>(secret.data()), secret.size()}};
        REQUIRE(
            inject_credential(r, AuthInjection{AuthScheme::ApiKeyHeader, key}, view).has_value());
        REQUIRE(r.headers.size() == 1);
        CHECK(r.headers[0].first == key);
        CHECK(r.headers[0].second == secret);
    }
}

TEST_CASE("T-AUTH a credential whose header value is over kMaxHeaderValueBytes is refused",
          "[outbound_injection]") {
    static_assert(kMaxHeaderValueBytes == 4096);
    const auto a = [](std::size_t n) {
        return std::string(n, 'a');
    };
    const auto accepted = [](AuthScheme scheme, const std::string& user, const std::string& secret,
                             const std::string& header, std::size_t value_bytes) {
        auto r = request();
        REQUIRE(inject(r, scheme, user, secret, header).has_value());
        CHECK(r.headers.back().second.size() == value_bytes);
    };
    accepted(AuthScheme::BearerStatic, "", a(4089), "", 4096);
    check_refused(AuthScheme::BearerStatic, "", a(4090), "", Fault::BadCredentialBytes);
    // An access token: "Bearer " and the token, the same limit.
    accepted(AuthScheme::OAuth2ClientCredentials, "", a(4089), "", 4096);
    check_refused(AuthScheme::OAuth2ClientCredentials, "", a(4090), "", Fault::BadCredentialBytes);
    accepted(AuthScheme::ApiKeyHeader, "", a(4096), "X-Service-Key", 4096);
    check_refused(AuthScheme::ApiKeyHeader, "", a(4097), "X-Service-Key",
                  Fault::BadCredentialBytes);
    accepted(AuthScheme::Basic, "", a(3065), "", 4094);
    check_refused(AuthScheme::Basic, "", a(3066), "", Fault::BadCredentialBytes);
}

TEST_CASE("T-AUTH the length of a value is judged from the two sizes, with no overflow",
          "[outbound_injection]") {
    using detail::kMaxBasicJoinedBytes;
    using detail::value_fits;
    constexpr auto kMax = std::numeric_limits<std::size_t>::max();
    static_assert(kMaxBasicJoinedBytes == 3066);

    // The limits, from the layout of each value.
    CHECK(value_fits(AuthScheme::BearerStatic, 0, 4089));
    CHECK_FALSE(value_fits(AuthScheme::BearerStatic, 0, 4090));
    CHECK(value_fits(AuthScheme::OAuth2ClientCredentials, 0, 4089));
    CHECK_FALSE(value_fits(AuthScheme::OAuth2ClientCredentials, 0, 4090));
    CHECK(value_fits(AuthScheme::ApiKeyHeader, 0, 4096));
    CHECK_FALSE(value_fits(AuthScheme::ApiKeyHeader, 0, 4097));
    CHECK(value_fits(AuthScheme::Basic, 0, 3065));
    CHECK_FALSE(value_fits(AuthScheme::Basic, 0, 3066));
    CHECK(value_fits(AuthScheme::Basic, 40, 3025));
    CHECK_FALSE(value_fits(AuthScheme::Basic, 40, 3026));
    CHECK(value_fits(AuthScheme::Basic, 3064, 1));
    CHECK_FALSE(value_fits(AuthScheme::Basic, 3065, 1));
    CHECK_FALSE(value_fits(AuthScheme::Basic, 3066, 0));
    CHECK_FALSE(value_fits(AuthScheme::Basic, 3100, 0));
    // A scheme with no value has nothing to fit.
    CHECK_FALSE(value_fits(AuthScheme::None, 0, 0));

    // Sizes no span has. A sum of two of them (or one with the colon, the prefix or the padding
    // added) wraps past zero into a small number; none of them fits.
    for (const std::size_t n :
         {std::size_t{1} << 40, kMax / 2, kMax - 8, kMax - 7, kMax - 3, kMax - 2, kMax - 1, kMax}) {
        INFO("size " << n);
        for (const auto scheme : {AuthScheme::BearerStatic, AuthScheme::OAuth2ClientCredentials,
                                  AuthScheme::ApiKeyHeader, AuthScheme::Basic}) {
            CHECK_FALSE(value_fits(scheme, 0, n));
            CHECK_FALSE(value_fits(scheme, 2, n));
            CHECK_FALSE(value_fits(scheme, n, n));
            // Only Basic reads the user size; for the others it is not looked at, so a secret
            // that fits fits whatever the user size says.
            if (scheme == AuthScheme::Basic) {
                CHECK_FALSE(value_fits(scheme, n, 0));
                CHECK_FALSE(value_fits(scheme, n, 1));
            } else {
                CHECK(value_fits(scheme, n, 1));
            }
        }
    }
    CHECK_FALSE(value_fits(AuthScheme::Basic, 2, kMax - 2));        // 2 + 1 + (kMax - 2) wraps to 0
    CHECK_FALSE(value_fits(AuthScheme::Basic, kMax - 1, 2));        // (kMax - 1) + 1 + 2 wraps to 2
    CHECK_FALSE(value_fits(AuthScheme::BearerStatic, 0, kMax - 6)); // 7 + (kMax - 6) wraps to 0
}

TEST_CASE("T-AUTH a Basic value is held to kMaxHeaderValueBytes by the user and secret together",
          "[outbound_injection]") {
    // `Basic ` and four base64 characters for each started group of three bytes of `user:secret`:
    // 3066 bytes of that text is the most a value of 4096 bytes can hold.
    const std::string user(40, 'u');
    {
        auto r = request();
        REQUIRE(inject(r, AuthScheme::Basic, user, std::string(3025, 's')).has_value());
        CHECK(r.headers.back().second.size() == 4094);
    }
    check_refused(AuthScheme::Basic, user, std::string(3026, 's'), "", Fault::BadCredentialBytes);
    check_refused(AuthScheme::Basic, std::string(3065, 'u'), "s", "", Fault::BadCredentialBytes);
    {
        auto r = request();
        REQUIRE(inject(r, AuthScheme::Basic, std::string(3064, 'u'), "s").has_value());
        CHECK(r.headers.back().second.size() == 4094);
    }
    // The colon in the user is still the first refusal, then the empty secret, then the size.
    check_refused(AuthScheme::Basic, "a:" + std::string(3100, 'u'), std::string(3100, 's'), "",
                  Fault::BasicUserColon);
    check_refused(AuthScheme::Basic, std::string(3100, 'u'), "", "", Fault::BadCredentialBytes);
}
