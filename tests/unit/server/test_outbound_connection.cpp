/**
 * test_outbound_connection.cpp -- PR 1.3 (outbound REST engine): the connection types and the
 * rules a write of a connection must pass (outbound_connection.hpp). Pure: no Postgres, no DNS,
 * no network. Expected fault codes are written out, never derived from the code under test.
 */
#include "outbound_connection.hpp"

#include "outbound_connection_support.hpp"
#include "outbound_prepare.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::server::outbound;
using Err = ConnectionError;
using yuzu::test::as_bytes;
using yuzu::test::spec_for;

namespace {

const DefinitionCatalogue& catalogue() {
    static const DefinitionCatalogue kCatalogue = yuzu::test::connection_catalogue();
    return kCatalogue;
}

std::optional<Err> check(const ConnectionSpec& spec) {
    return validate_connection(spec, catalogue());
}

ConnectionSpec base() {
    return spec_for(AuthScheme::None);
}

std::optional<Err> with_host(std::string host) {
    auto s = base();
    s.host = std::move(host);
    return check(s);
}

std::optional<Err> with_prefix(std::string prefix) {
    auto s = base();
    s.path_prefix = std::move(prefix);
    return check(s);
}

std::optional<Err> with_key_header(std::string header, std::vector<DefinitionRef> allowed = {}) {
    auto s = spec_for(AuthScheme::ApiKeyHeader);
    s.api_key_header = std::move(header);
    s.allowed = std::move(allowed);
    return check(s);
}

std::optional<Err> cred(AuthScheme scheme, std::string_view user, std::string_view secret) {
    return validate_credential(scheme, CredentialInput{as_bytes(user), as_bytes(secret)});
}

ConnectionSpec oauth_spec() {
    return spec_for(AuthScheme::OAuth2ClientCredentials);
}

/// The fault of an oauth2_client_credentials spec after `edit` changed its settings.
template <class Fn> std::optional<Err> with_oauth(Fn&& edit) {
    auto s = oauth_spec();
    edit(s.oauth);
    return check(s);
}

/// The fault of `user` and `secret` as the credential of `spec`.
std::optional<Err> cred_for(const ConnectionSpec& spec, std::string_view user,
                            std::string_view secret) {
    return validate_credential(spec, CredentialInput{as_bytes(user), as_bytes(secret)});
}

} // namespace

TEST_CASE("connection: a valid spec of each scheme is accepted", "[outbound_connection]") {
    for (const auto auth : {AuthScheme::None, AuthScheme::Basic, AuthScheme::BearerStatic,
                            AuthScheme::ApiKeyHeader, AuthScheme::OAuth2ClientCredentials}) {
        INFO(name(auth));
        CHECK_FALSE(check(spec_for(auth)).has_value());
    }
    auto s = base();
    s.host = "a-1_b.example.com";
    s.port = 65535;
    s.path_prefix = "";
    CHECK_FALSE(check(s).has_value());
    s.path_prefix = "/";
    s.port = 1;
    CHECK_FALSE(check(s).has_value());
}

TEST_CASE("connection: the slug is an identifier", "[outbound_connection]") {
    for (const char* bad : {"", "Records", "1abc", "a-b", "a b", "a.b", "_a"}) {
        INFO(bad);
        auto s = base();
        s.slug = bad;
        CHECK(check(s) == Err::BadSlug);
    }
    auto s = base();
    s.slug = std::string(65, 'a');
    CHECK(check(s) == Err::BadSlug);
    s.slug = std::string(64, 'a');
    CHECK_FALSE(check(s).has_value());
}

TEST_CASE("connection: the quota group is empty or an identifier of at most 64 bytes",
          "[outbound_connection]") {
    auto s = base();
    CHECK(s.quota_group.empty());
    CHECK_FALSE(check(s).has_value());
    for (const char* good : {"vendor_a", "a", "g1", "a_b_c"}) {
        INFO(good);
        s.quota_group = good;
        CHECK_FALSE(check(s).has_value());
    }
    s.quota_group = std::string(64, 'a');
    CHECK_FALSE(check(s).has_value());
    s.quota_group = std::string(65, 'a');
    CHECK(check(s) == Err::BadQuotaGroup);
    for (const char* bad : {"Vendor", "1abc", "_a", "a-b", "a b", "a.b", "a:b", "c:1", "a=b", "a,b",
                            " ", "\xc3\xa9"}) {
        INFO(bad);
        s.quota_group = bad;
        CHECK(check(s) == Err::BadQuotaGroup);
    }
    CHECK(connection_error_name(Err::BadQuotaGroup) == "bad_quota_group");
}

TEST_CASE("connection: a bad quota group does not hide an earlier fault", "[outbound_connection]") {
    auto s = base();
    s.quota_group = "Bad";
    s.slug = "Bad";
    CHECK(check(s) == Err::BadSlug);
    s = base();
    s.quota_group = "Bad";
    s.host = "Bad.example.com";
    CHECK(check(s) == Err::BadHost);
}

TEST_CASE("connection: a host is a lower-case DNS name or an IP literal",
          "[outbound_connection][security]") {
    for (const std::string& bad : std::vector<std::string>{
             "", "Records.example.com", "records.example.com.", ".example.com", "a..b",
             "user@example.com", "example.com:443", "exa%6dple.com", "[2001:4860::1]", "a b", "a/b",
             "a?b", "a#b", "a\\b", std::string("a\0b", 3), "caf\xC3\xA9.example",
             "2001:4860::1%eth0", "2001:4860:4860::ABCD", std::string(254, 'a')}) {
        INFO(bad);
        CHECK(with_host(bad) == Err::BadHost);
    }
    // 253 bytes is the longest name: four labels of at most 63 bytes (63 + 1 + 63 + 1 + 63 + 1 +
    // 61).
    CHECK_FALSE(with_host(std::string(63, 'a') + "." + std::string(63, 'b') + "." +
                          std::string(63, 'c') + "." + std::string(61, 'd'))
                    .has_value());
    CHECK_FALSE(with_host("localhost").has_value()); // a name: judged when it is resolved
}

TEST_CASE("connection: a host label is at most 63 bytes", "[outbound_connection][security]") {
    const auto label = [](std::size_t n) {
        return std::string(n, 'a');
    };
    // The same rule for the host and the token host, in every position of the name.
    CHECK_FALSE(with_host(label(63) + ".example.com").has_value());
    CHECK(with_host(label(64) + ".example.com") == Err::BadHost);
    CHECK_FALSE(with_host("www." + label(63)).has_value());
    CHECK(with_host("www." + label(64)) == Err::BadHost);
    CHECK_FALSE(with_host("www." + label(63) + ".com").has_value());
    CHECK(with_host("www." + label(64) + ".com") == Err::BadHost);
    CHECK(with_host(label(64)) == Err::BadHost);
    CHECK_FALSE(with_host(label(63)).has_value());
    // A long label is judged by its own length, not the name's: a long name of short labels is
    // fine.
    CHECK_FALSE(with_host(label(20) + "." + label(20) + "." + label(20) + "." + label(20) + "." +
                          label(20) + "." + label(20) + "." + label(20) + "." + label(20) + "." +
                          label(20) + "." + label(20) + ".example.com")
                    .has_value());
    // A digit, a hyphen and an underscore count as label bytes, and the dots do not.
    CHECK_FALSE(with_host(std::string(31, '1') + "-" + std::string(31, '_')).has_value());
    CHECK(with_host(std::string(31, '1') + "-" + std::string(32, '_')) == Err::BadHost);
    // A trailing dot and an empty label are refused, whatever the length of the other labels.
    CHECK(with_host(label(63) + ".") == Err::BadHost);
    CHECK(with_host(label(63) + "..com") == Err::BadHost);
    // The token host.
    const auto token = [](std::string host) {
        return with_oauth([&](OAuthSettings& o) { o.token_host = std::move(host); });
    };
    CHECK_FALSE(token(label(63) + ".example.com").has_value());
    CHECK(token(label(64) + ".example.com") == Err::BadHost);
    CHECK(token("login." + label(64)) == Err::BadHost);
    CHECK_FALSE(token("login." + label(63)).has_value());
    // An IP literal has no such labels.
    CHECK_FALSE(with_host("93.184.216.34").has_value());
    CHECK_FALSE(with_host("2606:4700::1111").has_value());
}

TEST_CASE("connection: a host name with underscores is accepted", "[outbound_connection]") {
    CHECK_FALSE(with_host("my_service.example.com").has_value());
    CHECK_FALSE(with_host("_dmarc.example.com").has_value());
}

TEST_CASE("connection: a literal host that is not a public address is refused",
          "[outbound_connection][security]") {
    for (const char* bad : {"127.0.0.1",
                            "10.0.0.5",
                            "172.16.0.1",
                            "192.168.1.1",
                            "100.64.0.1",
                            "169.254.169.254",
                            "169.254.0.1",
                            "168.63.129.16",
                            "0.0.0.0",
                            "224.0.0.1",
                            "240.0.0.1",
                            "192.0.2.1",
                            "::1",
                            "::",
                            "fd00::1",
                            "fe80::1",
                            "ff02::1",
                            "::ffff:10.0.0.5",
                            "::ffff:169.254.169.254",
                            "64:ff9b::a00:5",
                            "64:ff9b:1::a00:5",
                            "2002:a00:5::",
                            "2001:db8::1"}) {
        INFO(bad);
        CHECK(with_host(bad) == Err::DestinationRefused);
    }
    for (const char* good :
         {"93.184.216.34", "8.8.8.8", "2606:4700::1111", "::ffff:93.184.216.34"}) {
        INFO(good);
        CHECK_FALSE(with_host(good).has_value());
    }
}

TEST_CASE("connection: a numeric spelling the resolver reads as an address is refused",
          "[outbound_connection][security]") {
    for (const char* bad : {"2852039166", "0xa9fea9fe", "0251.0376.0251.0376", "0", "127.1",
                            "0x7f.1", "010.0.0.1", "8.8.8.8.", "1.2.3"}) {
        INFO(bad);
        const auto got = with_host(bad);
        REQUIRE(got.has_value());
        CHECK((*got == Err::DestinationRefused || *got == Err::BadHost));
    }
    CHECK(with_host("2852039166") == Err::DestinationRefused);
    CHECK(with_host("127.1") == Err::DestinationRefused);
    CHECK(with_host("0xa9fea9fe") == Err::DestinationRefused);
}

TEST_CASE("connection: port and path prefix", "[outbound_connection]") {
    auto s = base();
    s.port = 0;
    CHECK(check(s) == Err::BadPort);
    for (const char* bad : {"a", "a/b", "/a//b", "/a/../b", "/a/.", "/a?b", "/a#b", "/a b",
                            "/a%2Fb", "/a%2e", "//", "/a\\b"}) {
        INFO(bad);
        CHECK(with_prefix(bad) == Err::BadPathPrefix);
    }
    // Control bytes and anything outside ASCII are refused (CR, LF, NUL, DEL, a UTF-8 letter, a
    // lone high byte), each on its own and after valid segments.
    for (const std::string& bad :
         {std::string{"/a\r"}, std::string{"/a\nb"}, std::string{"/a\0b", 4}, std::string{"/\0", 2},
          std::string{"/a\x7f"}, std::string{"/\xc3\xa9"}, std::string{"/a/\xc3\xa9/b"},
          std::string{"/a\xff"}}) {
        INFO(bad.size() << " bytes, last byte "
                        << static_cast<int>(static_cast<unsigned char>(bad.back())));
        CHECK(with_prefix(bad) == Err::BadPathPrefix);
    }
    CHECK_FALSE(with_prefix("/a/b/").has_value());
    CHECK_FALSE(with_prefix("/" + std::string(kMaxPathPrefixBytes - 1, 'a')).has_value());
    CHECK(with_prefix("/" + std::string(kMaxPathPrefixBytes, 'a')) == Err::BadPathPrefix);
}

TEST_CASE("connection: the key header may be X-Api-Key but no other reserved name",
          "[outbound_connection][security]") {
    for (const char* good : {"X-Api-Key", "x-api-key", "X-API-KEY", "X-Service-Key"}) {
        INFO(good);
        CHECK_FALSE(with_key_header(good).has_value());
    }
    for (const char* bad :
         {"", "X_Api_Key", "Authorization", "Cookie", "Proxy", "Proxy-Authorization",
          "X-Forwarded-Host", "Host", "Content-Type", "Via", "Bad Name", "a:b", "x\r\ny"}) {
        INFO(bad);
        CHECK(with_key_header(bad) == Err::BadAuthHeader);
    }
    CHECK(with_key_header(std::string(257, 'a')) == Err::BadAuthHeader);
    CHECK_FALSE(with_key_header(std::string(256, 'a')).has_value());
    for (const auto auth : {AuthScheme::None, AuthScheme::Basic, AuthScheme::BearerStatic,
                            AuthScheme::OAuth2ClientCredentials}) {
        auto s = spec_for(auth);
        s.api_key_header = "X-Service-Key";
        CHECK(check(s) == Err::BadAuthHeader);
    }
    auto s = base();
    s.auth = static_cast<AuthScheme>(9);
    CHECK(check(s) == Err::BadAuthHeader);

    // The same name is still refused in a definition.
    CHECK(connection_header_allowed("X-Api-Key"));
    RequestDefinition def;
    def.id = "d";
    def.headers = {HeaderTemplate{"X-Api-Key", {Constant{"1"}}}};
    const auto fault = validate_definition(def);
    REQUIRE(fault.has_value());
    CHECK(fault->code == DefinitionFaultCode::ReservedHeader);
}

TEST_CASE("connection: the key header must not be a header of an allowed definition",
          "[outbound_connection][security]") {
    CHECK(with_key_header("x-tenant", {{"example_api", "get_record"}}) == Err::AuthHeaderClash);
    CHECK(with_key_header("IDEMPOTENCY-KEY", {{"example_api", "create_record"}}) ==
          Err::AuthHeaderClash);
    CHECK(with_key_header("X-Tenant", {{"example_api", "ping"}, {"other_api", "get_record"}}) ==
          Err::AuthHeaderClash);
    // Only the allowed definitions count.
    CHECK_FALSE(with_key_header("X-Tenant", {{"example_api", "ping"}}).has_value());
    CHECK_FALSE(with_key_header("Idempotency-Key", {{"example_api", "get_record"}}).has_value());
    // Other schemes carry no key header.
    auto s = spec_for(AuthScheme::BearerStatic);
    CHECK_FALSE(check(s).has_value());
}

TEST_CASE("connection: every allowed definition is in the catalogue, once",
          "[outbound_connection]") {
    auto s = base();
    s.allowed = {};
    CHECK_FALSE(check(s).has_value());
    s.allowed = {{"example_api", "nope"}};
    CHECK(check(s) == Err::UnknownDefinition);
    s.allowed = {{"nope", "ping"}};
    CHECK(check(s) == Err::UnknownDefinition);
    s.allowed = {{"example_api", "ping"}, {"example_api", "ping"}};
    CHECK(check(s) == Err::DuplicateDefinition);
    s.allowed = {{"example_api", "ping"}, {"other_api", "ping"}};
    CHECK_FALSE(check(s).has_value());
    s.allowed = yuzu::test::bulk_refs(kMaxAllowedDefinitions);
    CHECK_FALSE(check(s).has_value());
    s.allowed = yuzu::test::bulk_refs(kMaxAllowedDefinitions + 1);
    CHECK(check(s) == Err::TooManyDefinitions);
}

TEST_CASE("connection: the credential rules of each scheme", "[outbound_connection][security]") {
    CHECK_FALSE(validate_credential(AuthScheme::None, std::nullopt).has_value());
    CHECK(cred(AuthScheme::None, "", "s") == Err::CredentialNotWanted);
    CHECK(cred(AuthScheme::None, "", "") == Err::CredentialNotWanted);
    for (const auto auth :
         {AuthScheme::Basic, AuthScheme::BearerStatic, AuthScheme::ApiKeyHeader}) {
        INFO(name(auth));
        CHECK(validate_credential(auth, std::nullopt) == Err::CredentialRequired);
        CHECK(cred(auth, "", "") == Err::BadCredential);
        CHECK(cred(auth, "", std::string(kMaxCredentialSecretBytes + 1, 'a')) ==
              Err::BadCredential);
    }
    CHECK_FALSE(cred(AuthScheme::Basic, "", "s").has_value());
    CHECK_FALSE(cred(AuthScheme::Basic, "u", "p w:\x01").has_value());
    CHECK(cred(AuthScheme::Basic, "u:x", "s") == Err::BadCredential);
    CHECK_FALSE(
        cred(AuthScheme::Basic, std::string(kMaxCredentialUserBytes, 'u'), "s").has_value());
    CHECK(cred(AuthScheme::Basic, std::string(kMaxCredentialUserBytes + 1, 'u'), "s") ==
          Err::BadCredential);
    for (const auto auth : {AuthScheme::BearerStatic, AuthScheme::ApiKeyHeader}) {
        CHECK_FALSE(cred(auth, "", "tok-EN.123~").has_value());
        CHECK(cred(auth, "u", "tok") == Err::BadCredential);
        for (const std::string& bad : std::vector<std::string>{
                 " ", "a b", "a\r\n", std::string("a\0", 2), "a\x7F", "\x80"}) {
            CHECK(cred(auth, "", bad) == Err::BadCredential);
        }
    }
    CHECK(validate_credential(static_cast<AuthScheme>(9), std::nullopt) == Err::BadCredential);
}

TEST_CASE("connection: no credential may make a header value longer than kMaxHeaderValueBytes",
          "[outbound_connection][security]") {
    static_assert(kMaxHeaderValueBytes == 4096);
    const auto a = [](std::size_t n) {
        return std::string(n, 'a');
    };
    // Bearer: "Bearer " and the secret. 4096 bytes, then 4097.
    CHECK_FALSE(cred(AuthScheme::BearerStatic, "", a(4089)).has_value());
    CHECK(cred(AuthScheme::BearerStatic, "", a(4090)) == Err::BadCredential);
    // API key: the secret itself.
    CHECK_FALSE(cred(AuthScheme::ApiKeyHeader, "", a(4096)).has_value());
    CHECK(cred(AuthScheme::ApiKeyHeader, "", a(4097)) == Err::BadCredential);
    // Basic: "Basic " and the base64 of user ':' secret, so the length steps in fours: 3066 bytes
    // of user:secret make 4094, 3067 make 4098.
    CHECK_FALSE(cred(AuthScheme::Basic, "", a(3065)).has_value());
    CHECK(cred(AuthScheme::Basic, "", a(3066)) == Err::BadCredential);
    CHECK_FALSE(cred(AuthScheme::Basic, a(100), a(2965)).has_value());
    CHECK(cred(AuthScheme::Basic, a(100), a(2966)) == Err::BadCredential);
}

TEST_CASE("connection: host_port and destination policy", "[outbound_connection]") {
    Connection c;
    c.spec = base();
    CHECK(c.host_port() == "records.example.com:443");
    c.spec.host = "2606:4700::1111";
    c.spec.port = 8443;
    CHECK(c.host_port() == "[2606:4700::1111]:8443");
    CHECK(c.destination_policy().tier() ==
          yuzu::server::DestinationPolicy::AddressTier::PublicOnly);

    // The adapter takes what host_port() makes.
    for (const char* host : {"records.example.com", "2606:4700::1111"}) {
        c.spec.host = host;
        RenderedRequest rendered;
        rendered.path_and_query = "/a";
        const auto sent = to_prepared_request(std::move(rendered), "https", c.host_port(),
                                              c.destination_policy());
        REQUIRE(sent.has_value());
        CHECK(sent->request.url == "https://" + c.host_port() + "/a");
    }
}

TEST_CASE("connection: every error has its own name", "[outbound_connection]") {
    CHECK(connection_error_name(Err::BadTls) == "bad_tls");
    CHECK(connection_error_name(Err::TlsRequired) == "tls_required");
    CHECK(connection_error_name(Err::BadClientKey) == "bad_client_key");
    CHECK(connection_error_name(Err::ClientKeyUnavailable) == "client_key_unavailable");
    CHECK(connection_error_name(Err::ClientCertificateExpired) == "client_certificate_expired");
    std::set<std::string_view> names;
    for (unsigned i = 0; i < static_cast<unsigned>(Err::kCount); ++i)
        names.insert(connection_error_name(static_cast<Err>(i)));
    CHECK(names.size() == static_cast<std::size_t>(Err::kCount));
    CHECK_FALSE(names.contains("unknown"));
    CHECK(connection_error_name(Err::kCount) == "unknown");
    CHECK(connection_error_name(Err::BadOAuth) == "bad_oauth");
}

TEST_CASE("connection: allows is exact on pack and id, and an empty list allows nothing",
          "[outbound_connection]") {
    Connection c;
    c.spec = base();
    c.spec.allowed = {{"example_api", "create_record"}};
    CHECK(c.allows("example_api", "create_record"));
    CHECK_FALSE(c.allows("example_api", "ping"));
    CHECK_FALSE(c.allows("other_api", "create_record"));
    CHECK_FALSE(c.allows("example_api", ""));
    c.spec.allowed.clear();
    CHECK_FALSE(c.allows("example_api", "create_record"));
}

// ── oauth2_client_credentials ─────────────────────────────────────────────

TEST_CASE("connection: oauth settings belong to oauth2_client_credentials and to nothing else",
          "[outbound_connection][security]") {
    // The scheme without settings is refused, as is any other scheme with settings.
    auto none = oauth_spec();
    none.oauth = {};
    CHECK(check(none) == Err::BadOAuth);
    for (const auto auth : {AuthScheme::None, AuthScheme::Basic, AuthScheme::BearerStatic,
                            AuthScheme::ApiKeyHeader}) {
        INFO(name(auth));
        auto s = spec_for(auth);
        s.oauth = yuzu::test::oauth_settings();
        CHECK(check(s) == Err::BadOAuth);
        // Any one member set is enough to be refused.
        s.oauth = {};
        s.oauth.scope = "read";
        CHECK(check(s) == Err::BadOAuth);
        s.oauth = {};
        s.oauth.client_auth = OAuthClientAuth::Form;
        CHECK(check(s) == Err::BadOAuth);
        s.oauth = {};
        s.oauth.extra = {{"audience", "a"}};
        CHECK(check(s) == Err::BadOAuth);
    }
    CHECK_FALSE(check(oauth_spec()).has_value());
}

TEST_CASE("connection: the token host follows the rules of the host",
          "[outbound_connection][security]") {
    for (const std::string& bad : std::vector<std::string>{
             "Login.example.com", "login.example.com.", "a..b", "user@example.com",
             "example.com:443", "[2001:4860::1]", "a b", "a/b", std::string(254, 'a')}) {
        INFO(bad);
        CHECK(with_oauth([&](OAuthSettings& o) { o.token_host = bad; }) == Err::BadHost);
    }
    // A host with a settings block but no token host.
    CHECK(with_oauth([](OAuthSettings& o) { o.token_host = ""; }) == Err::BadHost);
    for (const char* bad : {"127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "fd00::1",
                            "::ffff:10.0.0.5", "2852039166", "0xa9fea9fe", "127.1"}) {
        INFO(bad);
        CHECK(with_oauth([&](OAuthSettings& o) { o.token_host = bad; }) == Err::DestinationRefused);
    }
    for (const char* good : {"93.184.216.34", "2606:4700::1111", "tokens.example.com"}) {
        INFO(good);
        CHECK_FALSE(with_oauth([&](OAuthSettings& o) { o.token_host = good; }).has_value());
    }
    // The token host is independent of the host: each is judged on its own.
    auto s = oauth_spec();
    s.host = "records.example.com";
    s.oauth.token_host = "10.0.0.5";
    CHECK(check(s) == Err::DestinationRefused);
    s = oauth_spec();
    s.host = "10.0.0.5";
    CHECK(check(s) == Err::DestinationRefused);
    CHECK(with_oauth([](OAuthSettings& o) { o.token_port = 0; }) == Err::BadPort);
    CHECK_FALSE(with_oauth([](OAuthSettings& o) { o.token_port = 65535; }).has_value());
    CHECK_FALSE(with_oauth([](OAuthSettings& o) { o.token_port = 1; }).has_value());
}

TEST_CASE("connection: the token path is a canonical path", "[outbound_connection][security]") {
    for (const char* bad : {"", "oauth/token", "/a//b", "/a/../b", "/a/.", "/a?b=1", "/a#b", "/a b",
                            "/a%2Fb", "/a%2e", "//", "/a\\b"}) {
        INFO(bad);
        CHECK(with_oauth([&](OAuthSettings& o) { o.token_path = bad; }) == Err::BadOAuth);
    }
    for (const std::string& bad : {std::string{"/a\r"}, std::string{"/a\nb"},
                                   std::string{"/a\0b", 4}, std::string{"/\xc3\xa9"}}) {
        CHECK(with_oauth([&](OAuthSettings& o) { o.token_path = bad; }) == Err::BadOAuth);
    }
    for (const char* good : {"/", "/oauth_token.do", "/oauth2/v1/token", "/a/b/"}) {
        INFO(good);
        CHECK_FALSE(with_oauth([&](OAuthSettings& o) { o.token_path = good; }).has_value());
    }
    CHECK_FALSE(with_oauth([](OAuthSettings& o) {
                    o.token_path = "/" + std::string(kMaxTokenPathBytes - 1, 'a');
                }).has_value());
    CHECK(with_oauth([](OAuthSettings& o) {
              o.token_path = "/" + std::string(kMaxTokenPathBytes, 'a');
          }) == Err::BadOAuth);
    // The token path is independent of the path prefix.
    auto s = oauth_spec();
    s.path_prefix = "/records";
    s.oauth.token_path = "/oauth/token";
    CHECK_FALSE(check(s).has_value());
}

TEST_CASE("connection: client authentication has two styles and no other",
          "[outbound_connection]") {
    CHECK(name(OAuthClientAuth::Basic) == "basic");
    CHECK(name(OAuthClientAuth::Form) == "form");
    CHECK(name(static_cast<OAuthClientAuth>(7)) == "unknown");
    CHECK(oauth_client_auth_from_name("basic") == OAuthClientAuth::Basic);
    CHECK(oauth_client_auth_from_name("form") == OAuthClientAuth::Form);
    for (const char* bad : {"", "Basic", "FORM", "private_key_jwt", "none", "basic "}) {
        INFO(bad);
        CHECK_FALSE(oauth_client_auth_from_name(bad).has_value());
    }
    CHECK_FALSE(
        with_oauth([](OAuthSettings& o) { o.client_auth = OAuthClientAuth::Form; }).has_value());
    CHECK(with_oauth([](OAuthSettings& o) { o.client_auth = static_cast<OAuthClientAuth>(7); }) ==
          Err::BadOAuth);
}

TEST_CASE("connection: the scope is space-separated scope tokens", "[outbound_connection]") {
    for (const char* good : {"", "read", "read write", "a b c", "https://api.example.com/.default",
                             "urn:vendor:scope-1 x_y.z"}) {
        INFO(good);
        CHECK_FALSE(with_oauth([&](OAuthSettings& o) { o.scope = good; }).has_value());
    }
    for (const std::string& bad :
         std::vector<std::string>{" read", "read ", "read  write", "a\"b", "a\\b", "a\tb", "a\nb",
                                  "a\x7F", "caf\xC3\xA9", std::string("a\0b", 3)}) {
        INFO(bad.size() << " bytes");
        CHECK(with_oauth([&](OAuthSettings& o) { o.scope = bad; }) == Err::BadOAuth);
    }
    CHECK_FALSE(with_oauth([](OAuthSettings& o) {
                    o.scope = std::string(kMaxOAuthScopeBytes, 'a');
                }).has_value());
    CHECK(with_oauth([](OAuthSettings& o) {
              o.scope = std::string(kMaxOAuthScopeBytes + 1, 'a');
          }) == Err::BadOAuth);
}

TEST_CASE("connection: extra form fields are constants with a safe name",
          "[outbound_connection][security]") {
    const auto extra = [](std::vector<OAuthField> fields) {
        return with_oauth([&](OAuthSettings& o) { o.extra = std::move(fields); });
    };
    CHECK_FALSE(extra({}).has_value());
    CHECK_FALSE(
        extra({{"audience", "https://api.example.com"}, {"resource", "r 1"}, {"a.b_c-d", ""}})
            .has_value());
    // Names: 1 to 64 bytes of A-Za-z0-9._-.
    for (const char* bad : {"", "a b", "a=b", "a&b", "a%41", "caf\xC3\xA9", "a:b", "a\n"}) {
        INFO(bad);
        CHECK(extra({{bad, "v"}}) == Err::BadOAuth);
    }
    CHECK_FALSE(extra({{std::string(kMaxOAuthFieldNameBytes, 'a'), "v"}}).has_value());
    CHECK(extra({{std::string(kMaxOAuthFieldNameBytes + 1, 'a'), "v"}}) == Err::BadOAuth);
    // Reserved names, in any letter case.
    for (const char* bad :
         {"grant_type", "client_id", "client_secret", "scope", "refresh_token", "code", "username",
          "password", "assertion", "client_assertion", "client_assertion_type", "redirect_uri",
          "Grant_Type", "SCOPE", "Client_Id"}) {
        INFO(bad);
        CHECK(extra({{bad, "v"}}) == Err::BadOAuth);
    }
    // Names that look like they carry a credential, in any letter case.
    for (const char* bad : {"my_secret", "x-password", "id_token", "Authorization", "bearer",
                            "api_key", "API_KEY", "apikey", "ApiKey1", "TOKEN"}) {
        INFO(bad);
        CHECK(extra({{bad, "v"}}) == Err::BadOAuth);
    }
    // A name that only resembles a reserved one is fine.
    CHECK_FALSE(extra({{"scopes", "v"}, {"codes", "v"}, {"client", "v"}}).has_value());
    // Values: 0 to 256 bytes, each a space or visible ASCII.
    for (const std::string& bad :
         std::vector<std::string>{"a\tb", "a\nb", "a\x7F", "caf\xC3\xA9", std::string("a\0b", 3)}) {
        INFO(bad.size() << " bytes");
        CHECK(extra({{"audience", bad}}) == Err::BadOAuth);
    }
    CHECK_FALSE(extra({{"audience", std::string(kMaxOAuthFieldValueBytes, 'a')}}).has_value());
    CHECK(extra({{"audience", std::string(kMaxOAuthFieldValueBytes + 1, 'a')}}) == Err::BadOAuth);
    // At most kMaxOAuthExtraFields fields, with no name twice (letter case ignored).
    std::vector<OAuthField> many;
    for (std::size_t i = 0; i < kMaxOAuthExtraFields; ++i)
        many.push_back({"f" + std::to_string(i), "v"});
    CHECK_FALSE(extra(many).has_value());
    many.push_back({"over", "v"});
    CHECK(extra(many) == Err::BadOAuth);
    CHECK(extra({{"audience", "a"}, {"audience", "b"}}) == Err::BadOAuth);
    CHECK(extra({{"audience", "a"}, {"Audience", "b"}}) == Err::BadOAuth);
}

TEST_CASE("connection: the credential of oauth2_client_credentials is a client id and a secret",
          "[outbound_connection][security]") {
    const auto s = oauth_spec();
    CHECK_FALSE(cred_for(s, "client-1", "s3cret.value~").has_value());
    CHECK(validate_credential(s, std::nullopt) == Err::CredentialRequired);
    CHECK(validate_credential(s.auth, std::nullopt) == Err::CredentialRequired);
    CHECK(cred_for(s, "", "secret") == Err::BadCredential);         // the client id is required
    CHECK(cred_for(s, "client-1", "") == Err::BadCredential);       // so is the secret
    CHECK(cred_for(s, "client:1", "secret") == Err::BadCredential); // no ':' in a client id
    CHECK(cred_for(s, "client 1", "secret") == Err::BadCredential);
    CHECK(cred_for(s, "client-1", "sec ret") == Err::BadCredential);
    CHECK(cred_for(s, "client-1", std::string("sec\0ret", 7)) == Err::BadCredential);
    CHECK(cred_for(s, "client-1", "sec\x7F") == Err::BadCredential);
    CHECK(cred_for(s, "caf\xC3\xA9", "secret") == Err::BadCredential);
    CHECK_FALSE(cred_for(s, std::string(kMaxCredentialUserBytes, 'u'), "s").has_value());
    CHECK(cred_for(s, std::string(kMaxCredentialUserBytes + 1, 'u'), "s") == Err::BadCredential);
    CHECK(cred_for(s, "u", std::string(kMaxCredentialSecretBytes + 1, 's')) == Err::BadCredential);
    // The scheme-only overload applies the same rules that do not need the settings.
    CHECK_FALSE(cred(AuthScheme::OAuth2ClientCredentials, "client-1", "sec/ret+value").has_value());
    CHECK(cred(AuthScheme::OAuth2ClientCredentials, "", "secret") == Err::BadCredential);
    CHECK(cred(AuthScheme::OAuth2ClientCredentials, "a:b", "secret") == Err::BadCredential);
    // Any other scheme is judged as before.
    CHECK(cred_for(spec_for(AuthScheme::BearerStatic), "u", "tok") == Err::BadCredential);
    CHECK_FALSE(cred_for(spec_for(AuthScheme::BearerStatic), "", "tok").has_value());
    CHECK(validate_credential(spec_for(AuthScheme::None), std::nullopt) == std::nullopt);
}

TEST_CASE("connection: client authentication `basic` takes unreserved characters only",
          "[outbound_connection][security]") {
    auto basic = oauth_spec();
    basic.oauth.client_auth = OAuthClientAuth::Basic;
    auto form = oauth_spec();
    form.oauth.client_auth = OAuthClientAuth::Form;
    // The same id and secret are fine under `form` and refused under `basic`, byte by byte.
    for (const char* odd : {"a+b", "a/b", "a=b", "a&b", "a%41", "a!b", "a@b", "a\"b"}) {
        INFO(odd);
        CHECK_FALSE(cred_for(form, "client", odd).has_value());
        CHECK(cred_for(basic, "client", odd) == Err::BadCredential);
        CHECK_FALSE(cred_for(form, odd, "secret").has_value());
        CHECK(cred_for(basic, odd, "secret") == Err::BadCredential);
    }
    // A space is not visible ASCII: refused under both styles.
    CHECK(cred_for(form, "client", "a b") == Err::BadCredential);
    CHECK(cred_for(basic, "client", "a b") == Err::BadCredential);
    CHECK_FALSE(cred_for(basic, "Az09-._~", "Az09-._~secret").has_value());
    // The Authorization header the token request makes is held to kMaxHeaderValueBytes: "Basic "
    // and the base64 of id ':' secret. 3066 bytes of id:secret make 4094, 3067 make 4098.
    const auto a = [](std::size_t n) {
        return std::string(n, 'a');
    };
    CHECK_FALSE(cred_for(basic, "c", a(3064)).has_value());
    CHECK(cred_for(basic, "c", a(3065)) == Err::BadCredential);
    // `form` has no such header: only the secret's own limit applies.
    CHECK_FALSE(cred_for(form, "c", a(3065)).has_value());
    CHECK_FALSE(cred_for(form, "c", a(kMaxCredentialSecretBytes)).has_value());
}

TEST_CASE("connection: an extra field value may not hold the client secret",
          "[outbound_connection][security]") {
    auto s = oauth_spec();
    s.oauth.extra = {{"audience", "pre-s3cret-value-post"}};
    CHECK(cred_for(s, "client", "s3cret-value") == Err::BadOAuth);
    s.oauth.extra = {{"audience", "s3cret-value"}};
    CHECK(cred_for(s, "client", "s3cret-value") == Err::BadOAuth);
    // The comparison starts at kOAuthSecretEchoMinBytes: a shorter secret would match by chance.
    s.oauth.extra = {{"audience", "abcdefg"}};
    CHECK_FALSE(cred_for(s, "client", "abcdefg").has_value());
    s.oauth.extra = {{"audience", "abcdefgh"}};
    CHECK(cred_for(s, "client", "abcdefgh") == Err::BadOAuth);
    // A different value is fine, and no credential means nothing to compare.
    s.oauth.extra = {{"audience", "https://api.example.com"}};
    CHECK_FALSE(cred_for(s, "client", "s3cret-value").has_value());
    CHECK(validate_credential(s, std::nullopt) == Err::CredentialRequired);
}

TEST_CASE("connection: the scope may not hold the client secret",
          "[outbound_connection][security]") {
    auto s = oauth_spec();
    // The scope is stored and returned in the clear, so a secret in it is refused like one in an
    // extra field value: whole, or as a part of a longer scope token or of one of several.
    s.oauth.scope = "s3cret-value";
    CHECK(cred_for(s, "client", "s3cret-value") == Err::BadOAuth);
    s.oauth.scope = "read pre-s3cret-value-post write";
    CHECK(cred_for(s, "client", "s3cret-value") == Err::BadOAuth);
    s.oauth.scope = "read s3cret-value";
    CHECK(cred_for(s, "client", "s3cret-value") == Err::BadOAuth);
    // The comparison starts at kOAuthSecretEchoMinBytes, as for an extra field value: 7 bytes pass
    // and 8 bytes are refused.
    s.oauth.scope = "abcdefg";
    CHECK_FALSE(cred_for(s, "client", "abcdefg").has_value());
    s.oauth.scope = "abcdefgh";
    CHECK(cred_for(s, "client", "abcdefgh") == Err::BadOAuth);
    // The same under client authentication `form`.
    s.oauth.client_auth = OAuthClientAuth::Form;
    CHECK(cred_for(s, "client", "abcdefgh") == Err::BadOAuth);
    CHECK_FALSE(cred_for(s, "client", "abcdefg").has_value());
    // A different scope is fine, an empty scope too, and no credential means nothing to compare.
    s.oauth.scope = "read write";
    CHECK_FALSE(cred_for(s, "client", "s3cret-value").has_value());
    s.oauth.scope = "";
    CHECK_FALSE(cred_for(s, "client", "s3cret-value").has_value());
    s.oauth.scope = "s3cret-value";
    CHECK(validate_credential(s, std::nullopt) == Err::CredentialRequired);
    // The overload that takes a scheme alone has no scope to compare.
    CHECK_FALSE(validate_credential(AuthScheme::OAuth2ClientCredentials,
                                    CredentialInput{as_bytes("client"), as_bytes("s3cret-value")})
                    .has_value());
    // The scope and an extra field are each compared.
    s.oauth.scope = "read";
    s.oauth.extra = {{"audience", "s3cret-value"}};
    CHECK(cred_for(s, "client", "s3cret-value") == Err::BadOAuth);
    s.oauth.scope = "s3cret-value";
    s.oauth.extra = {{"audience", "https://api.example.com"}};
    CHECK(cred_for(s, "client", "s3cret-value") == Err::BadOAuth);
}

TEST_CASE("connection: the token path may not hold the client secret",
          "[outbound_connection][security]") {
    auto s = oauth_spec();
    // The path is stored and returned in the clear: whole, or as a part of a longer path.
    s.oauth.token_path = "/s3cret-value";
    CHECK(cred_for(s, "client", "s3cret-value") == Err::BadOAuth);
    s.oauth.token_path = "/oauth/pre-s3cret-value-post/token";
    CHECK(cred_for(s, "client", "s3cret-value") == Err::BadOAuth);
    s.oauth.token_path = "/tenant/s3cret-value";
    CHECK(cred_for(s, "client", "s3cret-value") == Err::BadOAuth);
    // 8 bytes are refused and 7 bytes are not, as for the scope and an extra field value.
    s.oauth.token_path = "/abcdefg";
    CHECK_FALSE(cred_for(s, "client", "abcdefg").has_value());
    s.oauth.token_path = "/abcdefgh";
    CHECK(cred_for(s, "client", "abcdefgh") == Err::BadOAuth);
    s.oauth.client_auth = OAuthClientAuth::Form;
    CHECK(cred_for(s, "client", "abcdefgh") == Err::BadOAuth);
    CHECK_FALSE(cred_for(s, "client", "abcdefg").has_value());
    // Ordinary token paths are accepted with an ordinary secret.
    for (const char* path : {"/oauth2/token", "/oauth_token.do", "/oauth/token",
                             "/0a1b2c3d-1111-2222-3333-444455556666/oauth2/v2.0/token"}) {
        INFO(path);
        s.oauth.token_path = path;
        CHECK_FALSE(cred_for(s, "client-secret-1", "s3cret-value").has_value());
    }
    // Only the secret is compared: a path that carries the client id is accepted.
    s.oauth.token_path = "/tenant-0a1b2c3d/oauth2/token";
    CHECK_FALSE(cred_for(s, "tenant-0a1b2c3d", "s3cret-value").has_value());
    s.oauth.token_path = "/client-identifier/token";
    CHECK_FALSE(cred_for(s, "client-identifier", "s3cret-value").has_value());
    // No credential means nothing to compare.
    s.oauth.token_path = "/s3cret-value";
    CHECK(validate_credential(s, std::nullopt) == Err::CredentialRequired);
}

TEST_CASE("connection: the extra fields have one canonical stored form", "[outbound_connection]") {
    CHECK(oauth_extra_encode({}).empty());
    CHECK(oauth_extra_encode({{"a", "b"}}) == "a=b");
    CHECK(oauth_extra_encode({{"audience", "https://api.example.com/x y"}, {"r", ""}}) ==
          "audience=https%3A%2F%2Fapi.example.com%2Fx%20y&r=");
    CHECK(oauth_extra_encode({{"a.b_c-d", "~"}}) == "a.b_c-d=~");
    CHECK(oauth_extra_encode({{"a", "&=%+"}}) == "a=%26%3D%25%2B");

    const std::vector<std::vector<OAuthField>> samples{
        {},
        {{"a", "b"}},
        {{"audience", "https://api.example.com/x y"}, {"r", ""}},
        {{"a", "&=%+ "}, {"b", "&b=c"}, {"c", std::string(kMaxOAuthFieldValueBytes, '~')}},
    };
    for (const auto& fields : samples) {
        const auto fragment = oauth_extra_encode(fields);
        INFO(fragment);
        const auto back = oauth_extra_decode(fragment);
        REQUIRE(back.has_value());
        CHECK(*back == fields);
    }
    CHECK(oauth_extra_decode("")->empty());
    for (const char* bad : {"a", "=b", "a=b&", "&a=b", "a=b&&c=d", "a=%4", "a=%zz", "a=b c",
                            "a=b+c", "a=\xC3\xA9", "a=%", "%41=b&"}) {
        INFO(bad);
        CHECK_FALSE(oauth_extra_decode(bad).has_value());
    }
    // A pair with an empty value is a pair; the first `=` splits it.
    CHECK(oauth_extra_decode("a=")->size() == 1);
    const auto eq = oauth_extra_decode("a=b%3Dc");
    REQUIRE(eq.has_value());
    CHECK((*eq)[0].value == "b=c");
}

TEST_CASE("connection: the fingerprint changes with every field the credential is bound to",
          "[outbound_connection][security]") {
    Connection base_c;
    base_c.id = 7;
    base_c.revision = 3;
    base_c.spec = oauth_spec();
    const auto base_fp = oauth_fingerprint(base_c);
    CHECK(base_fp == oauth_fingerprint(base_c));
    CHECK_FALSE(base_fp.empty());
    // Fields that are not part of it do not change it.
    auto same = base_c;
    same.paused = true;
    same.updated_at = 99;
    same.spec.slug = "renamed";
    same.spec.allowed.clear();
    same.spec.oauth.scope = "read";
    same.spec.oauth.client_auth = OAuthClientAuth::Form;
    same.spec.oauth.extra = {{"audience", "a"}};
    CHECK(oauth_fingerprint(same) == base_fp);

    const auto differs = [&](const char* what, auto&& edit) {
        INFO(what);
        auto c = base_c;
        edit(c);
        CHECK(oauth_fingerprint(c) != base_fp);
    };
    differs("id", [](Connection& c) { c.id = 8; });
    differs("revision", [](Connection& c) { c.revision = 4; });
    differs("host", [](Connection& c) { c.spec.host = "other.example.com"; });
    differs("port", [](Connection& c) { c.spec.port = 444; });
    differs("path prefix", [](Connection& c) { c.spec.path_prefix = "/c"; });
    differs("token host", [](Connection& c) { c.spec.oauth.token_host = "other.example.com"; });
    differs("token port", [](Connection& c) { c.spec.oauth.token_port = 444; });
    differs("token path", [](Connection& c) { c.spec.oauth.token_path = "/other"; });
    differs("scheme", [](Connection& c) { c.spec.auth = AuthScheme::BearerStatic; });

    // Moving a byte from one field to its neighbour does not give the same string.
    auto left = base_c;
    left.spec.path_prefix = "/ab";
    left.spec.oauth.token_host = "c.example.com";
    auto right = base_c;
    right.spec.path_prefix = "/a";
    right.spec.oauth.token_host = "bc.example.com";
    CHECK(oauth_fingerprint(left) != oauth_fingerprint(right));
    auto digits_a = base_c;
    digits_a.id = 12;
    digits_a.revision = 3;
    auto digits_b = base_c;
    digits_b.id = 1;
    digits_b.revision = 23;
    CHECK(oauth_fingerprint(digits_a) != oauth_fingerprint(digits_b));
}

// ── TLS trust settings ─────────────────────────────────────────────────────

namespace {

// Throwaway test authorities and a leaf certificate that is no authority. They hold no secret.
constexpr const char* kPemA = R"pem(-----BEGIN CERTIFICATE-----
MIIBmTCCAT+gAwIBAgIUQeH4v/T83a1V4X7lkf7DI4uOEAIwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOeXV6dSB0ZXN0IGNhIGEwIBcNMjYxMjMwMTYzMzA4WhgPMjEy
NjEyMDYxNjMzMDhaMBkxFzAVBgNVBAMMDnl1enUgdGVzdCBjYSBhMFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAEJaxKVIvsg5Gn4b9ubTKCiqzwDGG232JwvQesef6Y
Rh4mhV6XWgHEERRQQHgDASBk51i4cUM1VpHXO/ZB8yvf9KNjMGEwHQYDVR0OBBYE
FIyN9P1jeZflY4nsFXPujlIYG9lmMB8GA1UdIwQYMBaAFIyN9P1jeZflY4nsFXPu
jlIYG9lmMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49
BAMCA0gAMEUCIQCunglsyYx0J+QVNjWnDCJbdFqk00XR//Lp7G5Jy3nO/QIgH+J3
OtbU8kLckZy6mgLUavzoSkFZVMq2TpBZsdUsDHY=
-----END CERTIFICATE-----
)pem";
constexpr const char* kPemB = R"pem(-----BEGIN CERTIFICATE-----
MIIBmTCCAT+gAwIBAgIUfrb/V9IJ3OtyWAVUFHp928ew8mEwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOeXV6dSB0ZXN0IGNhIGIwIBcNMjYxMjMwMTYzMzA4WhgPMjEy
NjEyMDYxNjMzMDhaMBkxFzAVBgNVBAMMDnl1enUgdGVzdCBjYSBiMFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAEyFu871j0d9berilvWYyLCDhH0AALTmaD55iyiBWm
4nfhgqxPltUBKSBQanPJPZsxORFrhGvzyEje8JK/CbwIlqNjMGEwHQYDVR0OBBYE
FNYugBcWuNy5IbFssrrOe/T7OZ16MB8GA1UdIwQYMBaAFNYugBcWuNy5IbFssrrO
e/T7OZ16MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49
BAMCA0gAMEUCIQDtzg/t9yRWvjezLi2ZYf+iSXCRX6W3JkgDbX1Zc6ZUdwIgQXk9
e/1IIzpQLw3eCrm342/xChac5IL59PiqvWanD0Y=
-----END CERTIFICATE-----
)pem";
constexpr const char* kPemLeaf = R"pem(-----BEGIN CERTIFICATE-----
MIIBizCCATCgAwIBAgIUE16I1KMNOlZs7a9ubr3jzdBGcxkwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQbGVhZi5leGFtcGxlLmNvbTAgFw0yNjEyMzAxNjMzMDhaGA8y
MTI2MTIwNjE2MzMwOFowGzEZMBcGA1UEAwwQbGVhZi5leGFtcGxlLmNvbTBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABFGUXhuUtS3KYsn8Hct6mc2T6EUCMOltUuWG
LF0kyo+Z4Tuv2Pn1Ns3b50LRYnEieFTaI0TUbhdB3QDzLT+m0YyjUDBOMB0GA1Ud
DgQWBBRzl/HO7HKcmzPhRTDqNfmvPaOq+TAfBgNVHSMEGDAWgBRzl/HO7HKcmzPh
RTDqNfmvPaOq+TAMBgNVHRMBAf8EAjAAMAoGCCqGSM49BAMCA0kAMEYCIQC9Jr7g
ZhtPREiJaFeJWN0f8jZyC1gKz0E3bsT08P2e3AIhALU8c1qr5cH6p57O6LRuvC/1
baC+7wbqc0volgEPcmoC
-----END CERTIFICATE-----
)pem";
// SHA-256 of the key of each certificate above, in the order of the bytes of the text.
constexpr const char* kPinA = "CT2N01CwGjf3/t9+b4mzsGHG11/LUiw2gnzalH/mJn8=";
constexpr const char* kPinB = "IeLxxFsU5e8CeDtKR+W34Q4Zw3FkCyGTmECW7gCaS5A=";
constexpr const char* kPinC = "O+8lnUxsVZ+FCTIGi+tIN7FYxWSU9GhMkAh9DSVBpiY=";

/// The canonical bundle of `pem`: the text the connection rules and the store hold.
std::string canonical_ca(std::string_view pem) {
    const auto bundle = canonical_ca_bundle(pem);
    REQUIRE(bundle.has_value());
    return *bundle;
}

/// `count` distinct pins in canonical order (`count` of 1 to 9).
std::vector<std::string> pins_of(std::size_t count) {
    std::vector<std::string> out;
    for (std::size_t i = 0; i < count; ++i)
        out.push_back(std::string(1, "ABCDEFGHI"[i]) + std::string(42, 'A') + "=");
    return out;
}

/// The canonical client chain of `pem`: the text the connection rules and the store hold.
std::string canonical_client(std::string_view pem) {
    const auto chain = canonical_client_chain(pem);
    REQUIRE(chain.has_value());
    return *chain;
}

/// A client certificate and the name of its key, nothing else.
TlsSettings tls_client(std::string key = "vendor-key") {
    TlsSettings tls;
    tls.client_cert_pem = canonical_client(kPemLeaf);
    tls.client_key = std::move(key);
    return tls;
}

TlsSettings tls_floor(TlsFloor floor) {
    TlsSettings tls;
    tls.min_version = floor;
    return tls;
}

TlsSettings tls_full() {
    TlsSettings tls;
    tls.ca_pem = canonical_ca(std::string{kPemA} + kPemB);
    tls.spki_pins = {kPinA, kPinB};
    tls.min_version = TlsFloor::Tls13;
    return tls;
}

/// The fault of `base()` with `tls` set.
std::optional<Err> with_tls(std::optional<TlsSettings> tls) {
    auto s = base();
    s.tls = std::move(tls);
    return check(s);
}

} // namespace

TEST_CASE("connection: TLS settings are optional and no scheme refuses them",
          "[outbound_connection]") {
    CHECK_FALSE(base().tls.has_value());
    CHECK_FALSE(check(base()).has_value());
    for (const auto auth : {AuthScheme::None, AuthScheme::Basic, AuthScheme::BearerStatic,
                            AuthScheme::ApiKeyHeader, AuthScheme::OAuth2ClientCredentials}) {
        INFO(name(auth));
        auto s = spec_for(auth);
        s.tls = tls_full();
        CHECK_FALSE(check(s).has_value());
    }
    CHECK_FALSE(with_tls(tls_floor(TlsFloor::Tls13)).has_value());
    TlsSettings ca_only;
    ca_only.ca_pem = canonical_ca(kPemA);
    CHECK_FALSE(with_tls(ca_only).has_value());
    TlsSettings pins_only;
    pins_only.spki_pins = {kPinA};
    CHECK_FALSE(with_tls(pins_only).has_value());
    TlsSettings pins_and_floor;
    pins_and_floor.spki_pins = {kPinA, kPinB, kPinC};
    pins_and_floor.min_version = TlsFloor::Tls13;
    CHECK_FALSE(with_tls(pins_and_floor).has_value());
    // The most pins.
    TlsSettings eight;
    eight.spki_pins = pins_of(kMaxSpkiPins);
    CHECK_FALSE(with_tls(eight).has_value());
}

TEST_CASE("connection: TLS settings that validate_tls refuses are BadTls",
          "[outbound_connection][security]") {
    const auto bad = [&](const char* what, TlsSettings tls) {
        INFO(what);
        CHECK(with_tls(std::move(tls)) == Err::BadTls);
    };
    bad("every member at its default", TlsSettings{});
    bad("the default floor and nothing else", tls_floor(TlsFloor::Tls12));
    TlsSettings tls;
    tls.ca_pem = "this is not a certificate";
    bad("a CA bundle that is no PEM", tls);
    tls.ca_pem = kPemLeaf;
    bad("a certificate that is no authority", tls);
    tls.ca_pem = canonical_ca(kPemA) + "\n";
    bad("a bundle that is not in its canonical form", tls);
    tls.ca_pem = std::string{kPemA} + "trailing text";
    bad("text after the certificate", tls);
    tls.ca_pem = "";
    tls.spki_pins = {"short"};
    bad("a pin that is not 32 bytes", tls);
    tls.spki_pins = {kPinA, kPinA};
    bad("a pin twice", tls);
    tls.spki_pins = {kPinB, kPinA};
    bad("pins out of canonical order", tls);
    tls.spki_pins = pins_of(kMaxSpkiPins + 1);
    bad("more pins than the limit", tls);
    tls.spki_pins = {std::string{kPinA}.substr(0, 43)};
    bad("a pin without its padding", tls);
}

TEST_CASE("connection: a client certificate with its key name is a TLS setting of its own",
          "[outbound_connection]") {
    CHECK_FALSE(with_tls(tls_client()).has_value());
    auto with_ca = tls_full();
    with_ca.client_cert_pem = canonical_client(kPemLeaf);
    with_ca.client_key = "vendor-key";
    CHECK_FALSE(with_tls(with_ca).has_value());
    for (const auto auth : {AuthScheme::None, AuthScheme::BearerStatic,
                            AuthScheme::OAuth2ClientCredentials}) {
        auto s = spec_for(auth);
        s.tls = tls_client();
        CHECK_FALSE(check(s).has_value());
    }
}

TEST_CASE("connection: a bad client certificate or key name is BadTls", "[outbound_connection]") {
    const auto bad = [&](const char* what, auto&& edit) {
        INFO(what);
        auto tls = tls_client();
        edit(tls);
        CHECK(with_tls(std::move(tls)) == Err::BadTls);
    };
    bad("a certificate and no key name", [](TlsSettings& t) { t.client_key.clear(); });
    bad("a key name and no certificate", [](TlsSettings& t) { t.client_cert_pem.clear(); });
    bad("a key name that is a path", [](TlsSettings& t) { t.client_key = "/etc/key"; });
    bad("a key name that climbs out", [](TlsSettings& t) { t.client_key = "../vendor-key"; });
    bad("a key name with a dot", [](TlsSettings& t) { t.client_key = "vendor.key"; });
    bad("a key name in capitals", [](TlsSettings& t) { t.client_key = "Vendor-Key"; });
    bad("a key name starting with a dash", [](TlsSettings& t) { t.client_key = "-vendor"; });
    bad("a key name of 65 characters",
        [](TlsSettings& t) { t.client_key = std::string(kMaxClientKeyNameChars + 1, 'a'); });
    bad("a certificate that is no PEM",
        [](TlsSettings& t) { t.client_cert_pem = "not a certificate"; });
    bad("a chain that is not in its canonical form",
        [](TlsSettings& t) { t.client_cert_pem += "\n"; });
    bad("text after the chain", [](TlsSettings& t) { t.client_cert_pem += "trailing text"; });
    bad("a chain with a second certificate that did not sign the first",
        [](TlsSettings& t) { t.client_cert_pem += kPemB; });
    bad("a chain over the byte limit", [](TlsSettings& t) {
        t.client_cert_pem = std::string(kMaxClientChainBytes + 1, 'A');
    });
    // The longest name is still a name.
    auto longest = tls_client(std::string(kMaxClientKeyNameChars, 'a'));
    CHECK_FALSE(with_tls(longest).has_value());
}

TEST_CASE("connection: validate_stored_connection reads a client chain by its form and keeps every "
          "other rule",
          "[outbound_connection]") {
    const auto stored = [](const ConnectionSpec& s) {
        return validate_stored_connection(s, catalogue());
    };
    auto broken_chain = tls_client();
    broken_chain.client_cert_pem += canonical_ca(kPemB); // a second certificate that did not sign the first
    auto s = base();
    s.tls = broken_chain;
    // A write refuses the chain; a stored row with it is a connection.
    CHECK(check(s) == Err::BadTls);
    CHECK_FALSE(stored(s).has_value());

    // A good connection passes both.
    s.tls = tls_client();
    CHECK_FALSE(check(s).has_value());
    CHECK_FALSE(stored(s).has_value());

    // Every other rule of the connection and of its TLS settings refuses in both.
    s.tls = broken_chain;
    s.host = "Bad.example.com";
    CHECK(check(s) == Err::BadHost);
    CHECK(stored(s) == Err::BadHost);
    s.host = base().host;
    s.quota_group = "Bad";
    CHECK(stored(s) == Err::BadQuotaGroup);
    s.quota_group = "";
    s.allowed = {{"example_api", "no_such_definition"}};
    CHECK(stored(s) == Err::UnknownDefinition);
    s.allowed = base().allowed;
    for (auto edit : {+[](TlsSettings& t) { t.client_cert_pem += "\n"; },
                      +[](TlsSettings& t) { t.client_key = "Vendor-Key"; },
                      +[](TlsSettings& t) { t.client_key.clear(); },
                      +[](TlsSettings& t) { t.client_cert_pem = "not a certificate"; }}) {
        auto tls = broken_chain;
        edit(tls);
        s.tls = tls;
        CHECK(stored(s) == Err::BadTls);
    }
    s.tls = TlsSettings{};
    CHECK(stored(s) == Err::BadTls);
}

TEST_CASE("connection: a bad TLS setting is judged after the quota group and before the allowed "
          "list",
          "[outbound_connection]") {
    auto s = base();
    s.tls = TlsSettings{};
    s.quota_group = "Bad";
    CHECK(check(s) == Err::BadQuotaGroup);
    s.quota_group = "";
    s.allowed = {{"example_api", "no_such_definition"}};
    CHECK(check(s) == Err::BadTls);
    s.tls = tls_full();
    CHECK(check(s) == Err::UnknownDefinition);
}

TEST_CASE("connection: the token endpoint takes the connection's TLS settings only when it is "
          "the connection's own host and port",
          "[outbound_connection][security]") {
    auto s = oauth_spec();
    CHECK_FALSE(token_endpoint_tls(s).has_value()); // no settings: none
    s.tls = tls_full();
    SECTION("the same host and port: every setting") {
        s.oauth.token_host = s.host;
        s.oauth.token_port = s.port;
        CHECK(token_endpoint_tls(s) == s.tls);
        s.tls = tls_floor(TlsFloor::Tls12);
        CHECK(token_endpoint_tls(s) == s.tls);
    }
    SECTION("another host: the floor only") {
        s.oauth.token_port = s.port;
        REQUIRE(token_endpoint_tls(s).has_value());
        CHECK(token_endpoint_tls(s)->ca_pem.empty());
        CHECK(token_endpoint_tls(s)->spki_pins.empty());
        CHECK(token_endpoint_tls(s)->min_version == TlsFloor::Tls13);
        CHECK(token_endpoint_tls(s) == tls_floor(TlsFloor::Tls13));
    }
    SECTION("another port: the floor only") {
        s.oauth.token_host = s.host;
        s.oauth.token_port = static_cast<std::uint16_t>(s.port + 1);
        CHECK(token_endpoint_tls(s) == tls_floor(TlsFloor::Tls13));
    }
    SECTION("another host and port: the floor only") {
        CHECK(token_endpoint_tls(s) == tls_floor(TlsFloor::Tls13));
    }
    SECTION("the client certificate goes to the connection's own host and port only") {
        s.tls = tls_full();
        s.tls->client_cert_pem = canonical_client(kPemLeaf);
        s.tls->client_key = "vendor-key";
        s.oauth.token_host = s.host;
        s.oauth.token_port = s.port;
        REQUIRE(token_endpoint_tls(s).has_value());
        CHECK(token_endpoint_tls(s)->client_cert_pem == s.tls->client_cert_pem);
        CHECK(token_endpoint_tls(s)->client_key == "vendor-key");
        CHECK(token_endpoint_tls(s) == s.tls);
        // Another port of the same host.
        s.oauth.token_port = static_cast<std::uint16_t>(s.port + 1);
        CHECK(token_endpoint_tls(s) == tls_floor(TlsFloor::Tls13));
        REQUIRE(token_endpoint_tls(s).has_value());
        CHECK_FALSE(token_endpoint_tls(s)->has_client_certificate());
        // Another host on the same port.
        s.oauth.token_port = s.port;
        s.oauth.token_host = "login.example.com";
        CHECK(token_endpoint_tls(s) == tls_floor(TlsFloor::Tls13));
        REQUIRE(token_endpoint_tls(s).has_value());
        CHECK_FALSE(token_endpoint_tls(s)->has_client_certificate());
    }
    SECTION("a client certificate and the default floor, on another host: no settings at all") {
        s.tls = tls_client();
        CHECK_FALSE(token_endpoint_tls(s).has_value());
        s.oauth.token_host = s.host;
        s.oauth.token_port = s.port;
        CHECK(token_endpoint_tls(s) == s.tls);
    }
    SECTION("the floor at its default is no setting at all") {
        s.tls->min_version = TlsFloor::Tls12;
        CHECK_FALSE(token_endpoint_tls(s).has_value());
        s.oauth.token_host = s.host;
        s.oauth.token_port = s.port;
        CHECK(token_endpoint_tls(s) == s.tls);
    }
}

TEST_CASE("connection: the fingerprint changes with every TLS setting",
          "[outbound_connection][security]") {
    Connection base_c;
    base_c.id = 7;
    base_c.revision = 3;
    base_c.spec = oauth_spec();
    const auto without = oauth_fingerprint(base_c);
    auto with = base_c;
    with.spec.tls = tls_full();
    const auto full = oauth_fingerprint(with);
    CHECK(full != without);
    CHECK(full == oauth_fingerprint(with));

    const auto differs = [&](const char* what, auto&& edit) {
        INFO(what);
        auto c = with;
        edit(*c.spec.tls);
        CHECK(oauth_fingerprint(c) != full);
    };
    differs("the CA bundle", [](TlsSettings& t) { t.ca_pem = canonical_ca(kPemA); });
    differs("the CA bundle, another one", [](TlsSettings& t) { t.ca_pem = canonical_ca(kPemB); });
    differs("the CA bundle removed", [](TlsSettings& t) { t.ca_pem.clear(); });
    differs("a pin removed", [](TlsSettings& t) { t.spki_pins = {kPinA}; });
    differs("a pin added", [](TlsSettings& t) { t.spki_pins = {kPinA, kPinB, kPinC}; });
    differs("a pin changed", [](TlsSettings& t) { t.spki_pins = {kPinA, kPinC}; });
    differs("the pins removed", [](TlsSettings& t) { t.spki_pins.clear(); });
    differs("the floor", [](TlsSettings& t) { t.min_version = TlsFloor::Tls12; });
    // The client members are in the fingerprint: a change of either is a change of the snapshot.
    auto with_client = with;
    with_client.spec.tls->client_cert_pem = canonical_client(kPemLeaf);
    with_client.spec.tls->client_key = "vendor-key";
    const auto client = oauth_fingerprint(with_client);
    CHECK(client != full);
    CHECK(client == oauth_fingerprint(with_client));
    const auto client_differs = [&](const char* what, auto&& edit) {
        INFO(what);
        auto c = with_client;
        edit(*c.spec.tls);
        CHECK(oauth_fingerprint(c) != client);
    };
    client_differs("the certificate", [](TlsSettings& t) { t.client_cert_pem = "other"; });
    client_differs("the certificate removed", [](TlsSettings& t) { t.client_cert_pem.clear(); });
    client_differs("the key name", [](TlsSettings& t) { t.client_key = "other-key"; });
    client_differs("the key name removed", [](TlsSettings& t) { t.client_key.clear(); });
    {
        // A byte moved between the certificate and the key name is not the same string.
        auto a = with_client;
        auto b = with_client;
        a.spec.tls->client_cert_pem = "ab";
        a.spec.tls->client_key = "c";
        b.spec.tls->client_cert_pem = "a";
        b.spec.tls->client_key = "bc";
        CHECK(oauth_fingerprint(a) != oauth_fingerprint(b));
    }

    // Settings and no settings, and settings at their defaults, are three different snapshots.
    auto defaults = base_c;
    defaults.spec.tls = TlsSettings{};
    CHECK(oauth_fingerprint(defaults) != without);
    CHECK(oauth_fingerprint(defaults) != full);
    auto floor_only = base_c;
    floor_only.spec.tls = tls_floor(TlsFloor::Tls13);
    CHECK(oauth_fingerprint(floor_only) != without);
    CHECK(oauth_fingerprint(floor_only) != oauth_fingerprint(defaults));

    // Moving a byte from one field to its neighbour does not give the same string, for the new
    // fields too (the fingerprint judges equality, not validity, so the texts are plain).
    const auto fp = [&](std::string ca, std::vector<std::string> pins) {
        auto c = base_c;
        c.spec.tls = TlsSettings{std::move(ca), std::move(pins), TlsFloor::Tls12};
        return oauth_fingerprint(c);
    };
    CHECK(fp("ab", {"c"}) != fp("a", {"bc"}));
    CHECK(fp("x", {"y"}) != fp("", {"xy"}));
    CHECK(fp("", {"ab", "c"}) != fp("", {"a", "bc"}));
    CHECK(fp("", {"a", "b"}) != fp("", {"ab"}));
    CHECK(fp("", {"1", "a"}) != fp("", {"a", "1"}));
}
