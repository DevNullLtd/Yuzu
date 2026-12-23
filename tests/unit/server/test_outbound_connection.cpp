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

} // namespace

TEST_CASE("connection: a valid spec of each scheme is accepted", "[outbound_connection]") {
    for (const auto auth : {AuthScheme::None, AuthScheme::Basic, AuthScheme::BearerStatic,
                            AuthScheme::ApiKeyHeader}) {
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
    CHECK_FALSE(with_host(std::string(253, 'a')).has_value());
    CHECK_FALSE(with_host("localhost").has_value()); // a name: judged when it is resolved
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
    for (const auto auth : {AuthScheme::None, AuthScheme::Basic, AuthScheme::BearerStatic}) {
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
    std::set<std::string_view> names;
    for (unsigned i = 0; i < static_cast<unsigned>(Err::kCount); ++i)
        names.insert(connection_error_name(static_cast<Err>(i)));
    CHECK(names.size() == static_cast<std::size_t>(Err::kCount));
    CHECK_FALSE(names.contains("unknown"));
    CHECK(connection_error_name(Err::kCount) == "unknown");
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
