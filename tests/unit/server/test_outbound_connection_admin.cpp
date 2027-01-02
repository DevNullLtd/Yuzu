/**
 * test_outbound_connection_admin.cpp -- PR 1.4: the shared pieces of outbound connection
 * administration (outbound_connection_admin.hpp): body reading, refusal mapping, views, the
 * destination check through the lookup seam, and audit detail. No database.
 */
#include "outbound_connection_admin.hpp"

#include "fake_vendor/fake_vendor.hpp" // a real certificate authority and a leaf
#include "outbound_connection_support.hpp"
#include "outbound_credential_trial.hpp" // TrialResult
#include "outbound_request_support.hpp"  // make_client_material
#include "outbound_tls.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

using namespace yuzu::server::outbound;
using yuzu::test::spec_for;
namespace fv = yuzu::test::fake_vendor;
namespace net = yuzu::server::net;

namespace {

const DefinitionCatalogue& catalogue() {
    static const DefinitionCatalogue kCatalogue = yuzu::test::connection_catalogue();
    return kCatalogue;
}

std::string text_of(const yuzu::server::SecureBuffer& b) {
    return std::string{reinterpret_cast<const char*>(b.data()), b.size()};
}

/// A create body with every field.
nlohmann::json full_body() {
    return nlohmann::json::parse(R"j({
      "slug":"records","host":"records.example.com","port":8443,"path_prefix":"/a/b",
      "auth_scheme":"basic",
      "allowed_definitions":[{"pack":"example_api","definition_id":"get_record"}],
      "credential":{"user":"svc-user","secret":"hunter2-secret"}})j");
}

/// A lookup that answers `addresses` with `status` and counts its calls.
net::LookupFn fake_lookup(net::ResolveStatus status, std::vector<std::string> addresses,
                          std::shared_ptr<std::atomic<int>> calls) {
    return [status, addresses, calls](const std::string&) {
        ++*calls;
        return net::ResolveResult{status, addresses};
    };
}

/// A create body for an oauth2_client_credentials connection: the connection's own host, the
/// token endpoint's path and style, nothing else.
nlohmann::json oauth_body() {
    return nlohmann::json::parse(R"j({
      "slug":"tokens","host":"records.example.com","auth_scheme":"oauth2_client_credentials",
      "oauth":{"token_path":"/oauth/token","client_auth":"basic"},
      "credential":{"user":"client-id-1","secret":"client-secret-value"}})j");
}

/// An oauth2_client_credentials spec with every oauth field set.
ConnectionSpec oauth_spec(OAuthClientAuth client_auth = OAuthClientAuth::Form) {
    auto spec = spec_for(AuthScheme::None, "tokens");
    spec.auth = AuthScheme::OAuth2ClientCredentials;
    spec.oauth.token_host = "auth.example.com";
    spec.oauth.token_port = 8443;
    spec.oauth.token_path = "/oauth/token-path-marker";
    spec.oauth.client_auth = client_auth;
    spec.oauth.scope = "scope-marker read";
    spec.oauth.extra = {{"audience", "extra-value-marker"}, {"resource", "r 2"}};
    return spec;
}

/// The canonical form of the test authority's certificate: what a body's `ca_pem` becomes.
std::string canonical_ca() {
    const auto bundle = canonical_ca_bundle(fv::shared_test_pki().ca_pem);
    REQUIRE(bundle.has_value());
    return *bundle;
}

/// Eight valid pins (the Base64 text of the SHA-256 of a fixed label), in the order they sort in.
const std::vector<std::string>& sorted_pins() {
    static const std::vector<std::string> kPins{"1wIqvuIJSf7rsW1LTfLX8jbTLE4WASkBMsehAfuGBT4=",
                                                "5mw8kLRA7ehzkxJDEeJV/byMn6iHelQagW8vPOv4BRU=",
                                                "VWAycU+jea+q4DO/u7nA7CwXT14PBJ3P2d/47euGAYk=",
                                                "Zc1VyRHcqoSzQIjKTv3Nxua0VB5h7G1rKXuF9PBcMsY=",
                                                "eBO9XpUAgT3xzm9JRmC7sPpUEDiap3g1D9/D+Cmcjw0=",
                                                "ghVzYq5F7MChRvwdeNlGB5iCKSrBCd4A+cWG6AKuE3w=",
                                                "ipu5wOovN5SS/TunLKtWncysVYP5wbmn4HPl8sZboEg=",
                                                "wKxzWf623c7ABxBAdaTS91n3rt2GdyUZPrGayTH04kI="};
    return kPins;
}

/// The same pins, out of order.
nlohmann::json shuffled_pins() {
    const auto& p = sorted_pins();
    return nlohmann::json::array({p[7], p[2], p[0], p[5], p[1], p[6], p[3], p[4]});
}

/// A create body with the `tls` object `tls`.
nlohmann::json body_with_tls(nlohmann::json tls) {
    auto b = full_body();
    b["tls"] = std::move(tls);
    return b;
}

/// TLS settings that narrow trust: the test authority, two pins and the floor 1.3.
TlsSettings tls_settings() {
    TlsSettings s;
    s.ca_pem = canonical_ca();
    s.spki_pins = {sorted_pins()[0], sorted_pins()[1]};
    s.min_version = TlsFloor::Tls13;
    return s;
}

Connection stored() {
    Connection c;
    c.id = 7;
    c.spec = spec_for(AuthScheme::ApiKeyHeader);
    c.spec.quota_group = "vendor_a";
    c.paused = true;
    c.revision = 3;
    c.created_at = 100;
    c.updated_at = 200;
    return c;
}

} // namespace

TEST_CASE("connection body: a create body is read whole", "[outbound_connection_admin]") {
    const auto req = parse_connection_body(full_body().dump(), BodyMode::Create);
    REQUIRE(req.has_value());
    CHECK(req->spec.slug == "records");
    CHECK(req->spec.host == "records.example.com");
    CHECK(req->spec.port == 8443);
    CHECK(req->spec.path_prefix == "/a/b");
    CHECK(req->spec.auth == AuthScheme::Basic);
    CHECK(req->spec.api_key_header.empty());
    REQUIRE(req->spec.allowed.size() == 1);
    CHECK(req->spec.allowed[0] == DefinitionRef{"example_api", "get_record"});
    REQUIRE(req->credential.has_value());
    CHECK(text_of(req->credential->user) == "svc-user");
    CHECK(text_of(req->credential->secret) == "hunter2-secret");
}

TEST_CASE("connection body: the quota group is read, defaults to empty and must be a string",
          "[outbound_connection_admin]") {
    auto body = full_body();
    body["quota_group"] = "vendor_a";
    const auto create = parse_connection_body(body.dump(), BodyMode::Create);
    REQUIRE(create.has_value());
    CHECK(create->spec.quota_group == "vendor_a");

    body["revision"] = 4;
    const auto replace = parse_connection_body(body.dump(), BodyMode::Replace);
    REQUIRE(replace.has_value());
    CHECK(replace->spec.quota_group == "vendor_a");

    // Absent means empty, on create and on replace: a replace without the key clears the group.
    auto bare = full_body();
    const auto none = parse_connection_body(bare.dump(), BodyMode::Create);
    REQUIRE(none.has_value());
    CHECK(none->spec.quota_group.empty());
    bare["revision"] = 4;
    const auto cleared = parse_connection_body(bare.dump(), BodyMode::Replace);
    REQUIRE(cleared.has_value());
    CHECK(cleared->spec.quota_group.empty());

    // The text itself is judged by validate_connection (BadQuotaGroup), not by the reader.
    body["quota_group"] = "Not A Group";
    const auto raw = parse_connection_body(body.dump(), BodyMode::Replace);
    REQUIRE(raw.has_value());
    CHECK(raw->spec.quota_group == "Not A Group");

    for (const nlohmann::json& bad :
         {nlohmann::json(5), nlohmann::json(nullptr), nlohmann::json(true),
          nlohmann::json::array({"a"}), nlohmann::json::object()}) {
        INFO(bad.dump());
        auto b = full_body();
        b["quota_group"] = bad;
        const auto req = parse_connection_body(b.dump(), BodyMode::Create);
        REQUIRE_FALSE(req.has_value());
        CHECK(req.error().message.find("quota_group") != std::string_view::npos);
    }
}

TEST_CASE("connection body: create defaults the port, prefix and allowed list",
          "[outbound_connection_admin]") {
    const auto req = parse_connection_body(
        R"j({"slug":"a","host":"h.example.com","auth_scheme":"none"})j", BodyMode::Create);
    REQUIRE(req.has_value());
    CHECK(req->spec.port == 443);
    CHECK(req->spec.path_prefix.empty());
    CHECK(req->spec.allowed.empty());
    CHECK_FALSE(req->credential.has_value());
}

TEST_CASE("connection body: replace requires every destination field and the revision",
          "[outbound_connection_admin]") {
    auto body = full_body();
    body["revision"] = 4;
    body.erase("credential");
    const auto ok = parse_connection_body(body.dump(), BodyMode::Replace);
    REQUIRE(ok.has_value());
    CHECK(ok->revision == 4);
    CHECK_FALSE(ok->credential.has_value());
    for (const char* key : {"slug", "host", "port", "path_prefix", "auth_scheme",
                            "allowed_definitions", "revision"}) {
        auto missing = body;
        missing.erase(key);
        INFO(key);
        CHECK_FALSE(parse_connection_body(missing.dump(), BodyMode::Replace).has_value());
    }
}

TEST_CASE("connection body: unknown keys, wrong types and bad JSON are refused without echo",
          "[outbound_connection_admin]") {
    std::vector<std::string> bodies{"", "[]", "not json",
                                    R"j({"slug":"a","slug":"b","host":"h","auth_scheme":"none"})j"};
    const auto with = [&](const char* key, nlohmann::json value) {
        auto b = full_body();
        b[key] = std::move(value);
        bodies.push_back(b.dump());
    };
    with("scheme", "https");
    with("paused", true);
    with("revision", 1); // not a create field
    with("zzz-marker", "zzz-marker");
    with("slug", 5);
    with("host", nullptr);
    with("port", "443");
    with("port", 443.5);
    with("port", 0);
    with("port", 65536);
    with("port", -1);
    with("path_prefix", 1);
    with("auth_scheme", "digest");
    with("api_key_header", 1);
    with("allowed_definitions", "x");
    with("allowed_definitions", nlohmann::json::array({"a"}));
    with("allowed_definitions", nlohmann::json::array({{{"pack", "p"}}}));
    with("allowed_definitions",
         nlohmann::json::array({{{"pack", "p"}, {"definition_id", "d"}, {"x", 1}}}));
    with("credential", "zzz-marker");
    with("credential", nlohmann::json{{"user", "u"}});
    with("credential", nlohmann::json{{"secret", 1}});
    with("credential", nlohmann::json{{"secret", "s"}, {"other", "o"}});
    for (const auto& body : bodies) {
        INFO(body);
        const auto req = parse_connection_body(body, BodyMode::Create);
        REQUIRE_FALSE(req.has_value());
        CHECK_FALSE(req.error().message.empty());
        CHECK(req.error().message.find("zzz-marker") == std::string_view::npos);
        CHECK(req.error().message.find("hunter2") == std::string_view::npos);
    }
}

TEST_CASE("connection body: a body over the cap is refused", "[outbound_connection_admin]") {
    auto body = full_body();
    body["path_prefix"] = "/" + std::string(kConnectionBodyMaxBytes, 'a');
    CHECK_FALSE(parse_connection_body(body.dump(), BodyMode::Create).has_value());
}

TEST_CASE("refusal_of: every store error has a status, fixed text and an audit class",
          "[outbound_connection_admin]") {
    using E = ConnectionError;
    for (int i = 0; i < static_cast<int>(E::kCount); ++i) {
        const auto error = static_cast<E>(i);
        INFO(connection_error_name(error));
        const auto r = refusal_of(error);
        CHECK_FALSE(r.message.empty());
        int status = 400;
        bool retry = false;
        bool caller = true;
        switch (error) {
        case E::SlugTaken:
        case E::TooManyConnections:
        case E::TlsRequired:
        case E::Changed:
        case E::NextMissing:
        case E::TestNotSupported:
            status = 409;
            break;
        case E::TestTooSoon:
            status = 429; // a caller fault: the same connection was tested within the minute
            break;
        case E::TestBusy:
            status = 503; // the server's own limit, not a fault of the caller
            retry = true;
            caller = false;
            break;
        case E::NextUnusable:
        case E::CurrentUnusable:
        case E::ClientKeyUnavailable:
        case E::ClientCertificateExpired:
            status = 409;
            caller = false; // the stored value failed, not the caller: audited as a failure
            break;
        case E::NotFound:
            status = 404;
            break;
        case E::StoreUnavailable:
        case E::CredentialUnavailable:
        case E::CredentialMismatch:
        case E::CredentialMissing:
        case E::DbError:
            status = 503;
            retry = true;
            caller = false;
            break;
        default:
            break;
        }
        CHECK(r.status == status);
        CHECK(r.retryable == retry);
        CHECK(r.caller_fault == caller);
    }
    CHECK(refusal_of(E::DbError).remediation == "read the connection to see its current state");
    const auto group = refusal_of(E::BadQuotaGroup);
    CHECK(group.status == 400);
    CHECK(group.message.find("quota_group") != std::string_view::npos);
}

TEST_CASE("judge_host: a literal is judged with no lookup", "[outbound_connection_admin]") {
    auto calls = std::make_shared<std::atomic<int>>(0);
    const auto lookup = fake_lookup(net::ResolveStatus::kOk, {"10.0.0.1"}, calls);
    const auto pool = std::make_shared<net::ResolverPool>(kHostLookupPoolSize);
    auto spec = spec_for(AuthScheme::None);
    spec.host = "93.184.216.34";
    CHECK(judge_host(spec, lookup, pool, nullptr) == HostVerdict::Allowed);
    spec.host = "10.1.2.3";
    CHECK(judge_host(spec, lookup, pool, nullptr) == HostVerdict::Refused);
    spec.host = "2606:4700::1111";
    CHECK(judge_host(spec, lookup, pool, nullptr) == HostVerdict::Allowed);
    spec.host = "::1";
    CHECK(judge_host(spec, lookup, pool, nullptr) == HostVerdict::Refused);
    CHECK(calls->load() == 0);
}

TEST_CASE("judge_host: a name is refused unless every answer is public",
          "[outbound_connection_admin]") {
    const auto verdict = [](net::ResolveStatus status, std::vector<std::string> addresses) {
        auto calls = std::make_shared<std::atomic<int>>(0);
        const auto pool = std::make_shared<net::ResolverPool>(kHostLookupPoolSize);
        const auto out =
            judge_host(spec_for(AuthScheme::None), fake_lookup(status, std::move(addresses), calls),
                       pool, nullptr);
        CHECK(calls->load() == 1);
        return out;
    };
    using S = net::ResolveStatus;
    CHECK(verdict(S::kOk, {"93.184.216.34"}) == HostVerdict::Allowed);
    CHECK(verdict(S::kOk, {"93.184.216.34", "10.0.0.1"}) == HostVerdict::Refused);
    CHECK(verdict(S::kOk, {"127.0.0.1"}) == HostVerdict::Refused);
    CHECK(verdict(S::kOk, {"169.254.169.254"}) == HostVerdict::Refused);
    CHECK(verdict(S::kOk, {"not-an-address"}) == HostVerdict::Unresolved);
    CHECK(verdict(S::kOk, {}) == HostVerdict::Unresolved);
    CHECK(verdict(S::kNotFound, {}) == HostVerdict::Unresolved);
    CHECK(verdict(S::kTimeout, {}) == HostVerdict::Unresolved);
}

TEST_CASE("judge_host: a full lookup pool answers busy and looks nothing up",
          "[outbound_connection_admin]") {
    auto calls = std::make_shared<std::atomic<int>>(0);
    const auto pool = std::make_shared<net::ResolverPool>(0);
    CHECK(judge_host(spec_for(AuthScheme::None),
                     fake_lookup(net::ResolveStatus::kOk, {"93.184.216.34"}, calls), pool,
                     nullptr) == HostVerdict::Busy);
    CHECK(calls->load() == 0);
}

TEST_CASE("connection_view: the fields of a read, availability included",
          "[outbound_connection_admin]") {
    auto c = stored();
    c.spec.allowed.push_back({"gone_pack", "gone"});
    const auto view = connection_view(c, catalogue());
    const nlohmann::json expected = {
        {"id", 7},
        {"slug", "records"},
        {"host", "records.example.com"},
        {"port", 443},
        {"path_prefix", "/a/b"},
        {"auth_scheme", "api_key_header"},
        {"api_key_header", "X-Service-Key"},
        {"quota_group", "vendor_a"},
        {"tls", nullptr},
        {"has_credential", true},
        {"paused", true},
        {"revision", 3},
        {"has_next_credential", false},
        {"next_staged_at", nullptr},
        {"next_revision", 0},
        {"allowed_definitions",
         nlohmann::json::array(
             {{{"pack", "example_api"}, {"definition_id", "create_record"}, {"available", true}},
              {{"pack", "example_api"}, {"definition_id", "get_record"}, {"available", true}},
              {{"pack", "gone_pack"}, {"definition_id", "gone"}, {"available", false}}})},
        {"created_at", 100},
        {"updated_at", 200}};
    CHECK(view == expected);
    c.spec.auth = AuthScheme::None;
    CHECK(connection_view(c, catalogue())["has_credential"] == false);
    c.spec.quota_group.clear();
    CHECK(connection_view(c, catalogue())["quota_group"] == "");
    CHECK(connection_projection(c)["quota_group"] == "");
}

TEST_CASE("connection_view: a staged credential shows its time and counter, never a value",
          "[outbound_connection_admin]") {
    auto c = stored();
    c.next_staged_at = 1234;
    c.next_revision = 5;
    const auto view = connection_view(c, catalogue());
    CHECK(view.at("has_next_credential") == true);
    CHECK(view.at("next_staged_at") == 1234);
    CHECK(view.at("next_revision") == 5);
    // After a discard or a promote the counter stays and the time is gone.
    c.next_staged_at.reset();
    const auto cleared = connection_view(c, catalogue());
    CHECK(cleared.at("has_next_credential") == false);
    CHECK(cleared.at("next_staged_at").is_null());
    CHECK(cleared.at("next_revision") == 5);
    // The MCP projection does not carry the staged state.
    const auto projection = connection_projection(c);
    CHECK_FALSE(projection.contains("has_next_credential"));
    CHECK_FALSE(projection.contains("next_staged_at"));
    CHECK_FALSE(projection.contains("next_revision"));
}

TEST_CASE("credential body: a stage reads both numbers and the credential into wiping buffers",
          "[outbound_connection_admin]") {
    const auto req = parse_credential_body(
        R"j({"revision":3,"next_revision":0,"credential":{"user":"svc-user","secret":"next-secret"}})j",
        CredentialOp::Stage);
    REQUIRE(req.has_value());
    CHECK(req->revision == 3);
    CHECK(req->next_revision == 0);
    REQUIRE(req->credential.has_value());
    CHECK(text_of(req->credential->user) == "svc-user");
    CHECK(text_of(req->credential->secret) == "next-secret");

    const auto no_user = parse_credential_body(
        R"j({"revision":1,"next_revision":9,"credential":{"secret":"s"}})j", CredentialOp::Stage);
    REQUIRE(no_user.has_value());
    CHECK(no_user->next_revision == 9);
    CHECK(no_user->credential->user.size() == 0);
}

TEST_CASE("credential body: a promote and a discard read only their numbers",
          "[outbound_connection_admin]") {
    const auto promote =
        parse_credential_body(R"j({"revision":4,"next_revision":2})j", CredentialOp::Promote);
    REQUIRE(promote.has_value());
    CHECK(promote->revision == 4);
    CHECK(promote->next_revision == 2);
    CHECK_FALSE(promote->credential.has_value());

    const auto discard = parse_credential_body(R"j({"next_revision":0})j", CredentialOp::Discard);
    REQUIRE(discard.has_value());
    CHECK(discard->next_revision == 0);
    CHECK_FALSE(discard->credential.has_value());
}

TEST_CASE("credential body: a test reads the two numbers and nothing else",
          "[outbound_connection_admin]") {
    const auto test =
        parse_credential_body(R"j({"revision":4,"next_revision":2})j", CredentialOp::Test);
    REQUIRE(test.has_value());
    CHECK(test->revision == 4);
    CHECK(test->next_revision == 2);
    CHECK_FALSE(test->credential.has_value());
    // The same keys as a promote, no others: a credential or an unknown key is refused.
    for (const char* body :
         {R"j({"revision":4})j", R"j({"next_revision":2})j", R"j({})j",
          R"j({"revision":0,"next_revision":2})j", R"j({"revision":4,"next_revision":-1})j",
          R"j({"revision":4,"next_revision":2,"credential":{"secret":"s"}})j",
          R"j({"revision":4,"next_revision":2,"x":1})j",
          R"j({"revision":4,"revision":4,"next_revision":2})j"}) {
        INFO(body);
        const auto refused = parse_credential_body(body, CredentialOp::Test);
        REQUIRE_FALSE(refused.has_value());
        CHECK_FALSE(refused.error().message.empty());
    }
}

TEST_CASE("credential body: the keys of each operation are exact and the numbers are integers",
          "[outbound_connection_admin]") {
    struct Case {
        CredentialOp op;
        const char* body;
    };
    const Case refused[] = {
        // not one object, bad JSON, a repeated key
        {CredentialOp::Promote, ""},
        {CredentialOp::Promote, "[]"},
        {CredentialOp::Promote, "not json"},
        {CredentialOp::Promote, R"j({"revision":1,"revision":2,"next_revision":0})j"},
        // a key that belongs to another operation, or to none
        {CredentialOp::Promote,
         R"j({"revision":1,"next_revision":0,"credential":{"secret":"s"}})j"},
        {CredentialOp::Discard, R"j({"revision":1,"next_revision":0})j"},
        {CredentialOp::Discard, R"j({"next_revision":0,"credential":{"secret":"s"}})j"},
        {CredentialOp::Stage,
         R"j({"revision":1,"next_revision":0,"credential":{"secret":"s"},"x":1})j"},
        // a missing key
        {CredentialOp::Stage, R"j({"next_revision":0,"credential":{"secret":"s"}})j"},
        {CredentialOp::Stage, R"j({"revision":1,"credential":{"secret":"s"}})j"},
        {CredentialOp::Stage, R"j({"revision":1,"next_revision":0})j"},
        {CredentialOp::Promote, R"j({"revision":1})j"},
        {CredentialOp::Promote, R"j({"next_revision":0})j"},
        {CredentialOp::Discard, R"j({})j"},
        // revision starts at 1; next_revision at 0; both are whole numbers
        {CredentialOp::Promote, R"j({"revision":0,"next_revision":0})j"},
        {CredentialOp::Promote, R"j({"revision":-1,"next_revision":0})j"},
        {CredentialOp::Promote, R"j({"revision":1,"next_revision":-1})j"},
        {CredentialOp::Discard, R"j({"next_revision":-1})j"},
        {CredentialOp::Discard, R"j({"next_revision":1.5})j"},
        {CredentialOp::Discard, R"j({"next_revision":"0"})j"},
        {CredentialOp::Discard, R"j({"next_revision":null})j"},
        {CredentialOp::Discard, R"j({"next_revision":true})j"},
        {CredentialOp::Discard, R"j({"next_revision":18446744073709551615})j"},
        {CredentialOp::Promote, R"j({"revision":1.0,"next_revision":0})j"},
        // a credential of the wrong shape
        {CredentialOp::Stage, R"j({"revision":1,"next_revision":0,"credential":"zzz-marker"})j"},
        {CredentialOp::Stage, R"j({"revision":1,"next_revision":0,"credential":{"user":"u"}})j"},
        {CredentialOp::Stage, R"j({"revision":1,"next_revision":0,"credential":{"secret":1}})j"},
        {CredentialOp::Stage,
         R"j({"revision":1,"next_revision":0,"credential":{"secret":"s","user":1}})j"},
        {CredentialOp::Stage,
         R"j({"revision":1,"next_revision":0,"credential":{"secret":"s","other":"o"}})j"},
    };
    for (const auto& c : refused) {
        INFO(c.body);
        const auto req = parse_credential_body(c.body, c.op);
        REQUIRE_FALSE(req.has_value());
        CHECK_FALSE(req.error().message.empty());
        CHECK(req.error().message.find("zzz-marker") == std::string_view::npos);
    }
    // The largest number that fits is accepted for both.
    CHECK(parse_credential_body(
              R"j({"revision":9223372036854775807,"next_revision":9223372036854775807})j",
              CredentialOp::Promote)
              .has_value());
    CHECK_FALSE(
        parse_credential_body(R"j({"next_revision":9223372036854775808})j", CredentialOp::Discard)
            .has_value());
}

TEST_CASE("credential body: a body over the cap is refused", "[outbound_connection_admin]") {
    const std::string body = R"j({"revision":1,"next_revision":0,"credential":{"secret":")j" +
                             std::string(kConnectionBodyMaxBytes, 'a') + R"j("}})j";
    CHECK_FALSE(parse_credential_body(body, CredentialOp::Stage).has_value());
}

TEST_CASE("refusal_of: a missing or unusable staged credential is a fixed 409",
          "[outbound_connection_admin]") {
    const auto missing = refusal_of(ConnectionError::NextMissing);
    CHECK(missing.status == 409);
    CHECK(missing.message == "no staged credential");
    CHECK(missing.caller_fault);
    CHECK_FALSE(missing.retryable);
    const auto unusable = refusal_of(ConnectionError::NextUnusable);
    CHECK(unusable.status == 409);
    CHECK(unusable.message == "the staged credential cannot be used; stage it again");
    CHECK_FALSE(unusable.caller_fault);
    CHECK_FALSE(unusable.retryable);
    // One answer for every cause: the message names no cause.
    CHECK(unusable.message != missing.message);
    CHECK(unusable.remediation ==
          "if the encryption key was rotated on another server, make sure this server's keys "
          "directory holds the new key file, restart this server, then try again; otherwise "
          "check the connection's host, token endpoint, CA bundle and key pins against a "
          "trusted source before sending the credential again, then stage it again or discard "
          "it");
}

TEST_CASE("refusal_of: an unusable current credential is a fixed 409 that stages nothing",
          "[outbound_connection_admin]") {
    const auto r = refusal_of(ConnectionError::CurrentUnusable);
    CHECK(r.status == 409);
    CHECK(r.message == "the current credential cannot be used for the destination this "
                       "connection names; nothing was staged");
    CHECK(r.remediation ==
          "if the encryption key was rotated on another server, make sure this server's keys "
          "directory holds the new key file, restart this server and stage again; otherwise "
          "check the connection's host, token endpoint, CA bundle and key pins against a trusted "
          "source before sending the credential again, then replace the connection with its "
          "credential");
    CHECK_FALSE(r.caller_fault);
    CHECK_FALSE(r.retryable);
    CHECK(connection_error_name(ConnectionError::CurrentUnusable) == "current_unusable");
    // One answer for the three causes: the message names none of them, and it is not the answer
    // for the staged credential.
    CHECK(r.message != refusal_of(ConnectionError::NextUnusable).message);
    // The three codes of the credential read never leave a write as they are: each stays a
    // retryable 503 here, and the store turns them into CurrentUnusable before a write answers.
    for (const auto error :
         {ConnectionError::CredentialUnavailable, ConnectionError::CredentialMismatch,
          ConnectionError::CredentialMissing}) {
        INFO(connection_error_name(error));
        CHECK(refusal_of(error).status == 503);
        CHECK(refusal_of(error).retryable);
    }
}

TEST_CASE("refusal_of: the three answers of a credential test are fixed and named",
          "[outbound_connection_admin]") {
    const auto unsupported = refusal_of(ConnectionError::TestNotSupported);
    CHECK(unsupported.status == 409);
    CHECK(unsupported.message ==
          "the connection's auth_scheme has no token endpoint to test a credential against");
    CHECK(unsupported.caller_fault);
    CHECK_FALSE(unsupported.retryable);
    const auto soon = refusal_of(ConnectionError::TestTooSoon);
    CHECK(soon.status == 429);
    CHECK(soon.message == "a credential test of this connection ran within the last minute or is "
                          "running");
    CHECK(soon.caller_fault);
    // The hint is the denial's own time, which only the route has: the refusal carries none.
    CHECK_FALSE(soon.retryable);
    const auto busy = refusal_of(ConnectionError::TestBusy);
    CHECK(busy.status == 503);
    CHECK(busy.message == "the server is already running as many credential tests as it allows");
    CHECK_FALSE(busy.caller_fault);
    CHECK(busy.retryable);
    CHECK(connection_error_name(ConnectionError::TestNotSupported) == "test_not_supported");
    CHECK(connection_error_name(ConnectionError::TestTooSoon) == "test_too_soon");
    CHECK(connection_error_name(ConnectionError::TestBusy) == "test_busy");
    CHECK(unsupported.message != soon.message);
    CHECK(soon.message != busy.message);
}

TEST_CASE("credential test: the outcome row is the attempted row plus the two fixed names",
          "[outbound_connection_admin]") {
    const auto spec = spec_for(AuthScheme::Basic, "records");
    const auto attempted = credential_audit_detail("cid-1", spec, 3, 2);
    CHECK(credential_test_detail(attempted, TrialResult{"ok", "2xx"}) ==
          attempted + " test_result=ok status_class=2xx");
    // The result and the class are told apart, so a swap shows.
    CHECK(credential_test_detail(attempted, TrialResult{"unavailable", "none"}) ==
          attempted + " test_result=unavailable status_class=none");
    CHECK(credential_test_detail(attempted, TrialResult{"refused", "4xx"}) ==
          attempted + " test_result=refused status_class=4xx");
}

TEST_CASE("credential test: the reply names the tested numbers, the result and the class only",
          "[outbound_connection_admin]") {
    const auto view =
        credential_test_view(7, CredentialNumbers{4, 9}, TrialResult{"invalid_response", "3xx"});
    CHECK(view == nlohmann::json{{"id", 7},
                                 {"revision", 4},
                                 {"next_revision", 9},
                                 {"result", "invalid_response"},
                                 {"status_class", "3xx"}});
    // Both numbers are told apart, and both texts are strings.
    CHECK(view.at("revision") != view.at("next_revision"));
    CHECK(view.at("result").is_string());
    CHECK(view.at("status_class").is_string());
}

TEST_CASE("audit detail: a credential row names the connection and the numbers, never a value",
          "[outbound_connection_admin]") {
    auto spec = spec_for(AuthScheme::Basic, "records");
    CHECK(credential_audit_detail("cid-1", spec, 3, 2) ==
          "cid=cid-1 slug=records auth=basic revision=3 next_revision=2");
    CHECK(credential_audit_detail("cid-1", spec, std::nullopt, 0) ==
          "cid=cid-1 slug=records auth=basic next_revision=0");
    spec.slug = "a b=c";
    const auto hostile = credential_audit_detail("cid-1", spec, 1, 1);
    CHECK(hostile.find("slug=a b=c") == std::string::npos);
    CHECK(std::string{kStagedDroppedNote} == " staged_credential=dropped");
}

TEST_CASE("audit detail: a success row is the attempted row plus the numbers the call committed",
          "[outbound_connection_admin]") {
    const auto spec = spec_for(AuthScheme::Basic, "records");
    const auto attempted = credential_audit_detail("cid-1", spec, 3, 2);
    CHECK(credential_success_detail(attempted, CredentialNumbers{3, 3}) ==
          attempted + " new_revision=3 new_next_revision=3");
    // The two numbers differ, so a swap shows.
    CHECK(credential_success_detail(attempted, CredentialNumbers{4, 9}) ==
          attempted + " new_revision=4 new_next_revision=9");
}

TEST_CASE("connection_projection: no path, header name or has_credential",
          "[outbound_connection_admin]") {
    auto c = stored();
    const auto p = connection_projection(c);
    const nlohmann::json expected = {
        {"id", 7},
        {"slug", "records"},
        {"paused", true},
        {"auth_scheme", "api_key_header"},
        {"origin", "https://records.example.com:443"},
        {"quota_group", "vendor_a"},
        {"tls", nullptr},
        {"allowed_definitions",
         nlohmann::json::array({{{"pack", "example_api"}, {"definition_id", "create_record"}},
                                {{"pack", "example_api"}, {"definition_id", "get_record"}}})}};
    CHECK(p == expected);
    c.spec.host = "2606:4700::1111";
    CHECK(connection_projection(c)["origin"] == "https://[2606:4700::1111]:443");
}

TEST_CASE("audit detail: origin fingerprint and definition changes, never the path prefix",
          "[outbound_connection_admin]") {
    auto before = spec_for(AuthScheme::Basic);
    auto after = before;
    after.path_prefix = "/secret-prefix-marker";
    after.allowed = {{"example_api", "get_record"}, {"other_api", "ping"}};
    const auto detail = connection_audit_detail("cid-1", after, CredentialChange::Set, &before);
    INFO(detail);
    CHECK(detail.find("cid=cid-1") != std::string::npos);
    CHECK(detail.find("slug=records") != std::string::npos);
    CHECK(detail.find("url=https://records.example.com:443") != std::string::npos);
    CHECK(detail.find("url_fp=") != std::string::npos);
    CHECK(detail.find("auth=basic") != std::string::npos);
    CHECK(detail.find("credential=set") != std::string::npos);
    CHECK(detail.find("definitions=2") != std::string::npos);
    CHECK(detail.find(" quota_group= ") != std::string::npos); // empty: no group
    CHECK(detail.find("added=other_api:ping") != std::string::npos);
    CHECK(detail.find("removed=example_api:create_record") != std::string::npos);
    CHECK(detail.find("secret-prefix-marker") == std::string::npos);
    CHECK(connection_audit_detail("c", after, CredentialChange::Kept).find("credential=kept") !=
          std::string::npos);
    CHECK(connection_audit_detail("c", after, CredentialChange::None).find("credential=none") !=
          std::string::npos);
}

TEST_CASE("audit detail: a quota group is named, one token, and a change of group shows",
          "[outbound_connection_admin]") {
    auto before = spec_for(AuthScheme::Basic);
    before.quota_group = "vendor_a";
    auto after = before;
    after.quota_group = "vendor_b";
    const auto detail = connection_audit_detail("c", after, CredentialChange::None, &before);
    CHECK(detail.find(" quota_group=vendor_b ") != std::string::npos);
    CHECK(detail.find("vendor_a") == std::string::npos);
    // A value that never passed validation (a refused write) cannot split or forge a field.
    after.quota_group = "x y=z\nresult=success";
    const auto hostile = connection_audit_detail("c", after, CredentialChange::None, &before);
    CHECK(hostile.find('\n') == std::string::npos);
    CHECK(hostile.find("result=success") == std::string::npos);
    CHECK(hostile.find("quota_group=x_y_z") != std::string::npos);
}

TEST_CASE("audit detail: a long definition change is bounded", "[outbound_connection_admin]") {
    ConnectionSpec before = spec_for(AuthScheme::None);
    before.allowed.clear();
    auto after = before;
    after.allowed = yuzu::test::bulk_refs(256);
    const auto detail = connection_audit_detail("c", after, CredentialChange::None, &before);
    CHECK(detail.size() < 1024);
    CHECK(detail.find("definitions=256") != std::string::npos);
    CHECK(detail.find("more") != std::string::npos);
}

TEST_CASE("audit detail: a refusal keeps a hostile slug on one bounded token",
          "[outbound_connection_admin]") {
    const auto detail =
        refusal_audit_detail("c", "bad_slug", "x y\nresult=success " + std::string(500, 'z'));
    CHECK(detail.find('\n') == std::string::npos);
    CHECK(detail.find("result=success ") == std::string::npos);
    CHECK(detail.size() < 200);
    CHECK(detail.find("reason=bad_slug") != std::string::npos);
}

// ---- PR 3.1: oauth2_client_credentials ----

TEST_CASE("connection body: an oauth body defaults the token host and port to the connection's",
          "[outbound_connection_admin]") {
    const auto req = parse_connection_body(oauth_body().dump(), BodyMode::Create);
    REQUIRE(req.has_value());
    CHECK(req->spec.auth == AuthScheme::OAuth2ClientCredentials);
    CHECK(req->spec.oauth.token_host == "records.example.com");
    CHECK(req->spec.oauth.token_port == 443);
    CHECK(req->spec.oauth.token_path == "/oauth/token");
    CHECK(req->spec.oauth.client_auth == OAuthClientAuth::Basic);
    CHECK(req->spec.oauth.scope.empty());
    CHECK(req->spec.oauth.extra.empty());
    REQUIRE(req->credential.has_value());
    CHECK(text_of(req->credential->user) == "client-id-1");
    CHECK(text_of(req->credential->secret) == "client-secret-value");
}

TEST_CASE("connection body: an oauth body states every field, a replace too",
          "[outbound_connection_admin]") {
    auto body = oauth_body();
    body["oauth"] = {
        {"token_host", "auth.example.net"},
        {"token_port", 8443},
        {"token_path", "/t"},
        {"client_auth", "form"},
        {"scope", "read write"},
        {"extra_fields", nlohmann::json::array({{{"name", "audience"}, {"value", "a"}},
                                                {{"name", "resource"}, {"value", ""}}})}};
    const auto create = parse_connection_body(body.dump(), BodyMode::Create);
    REQUIRE(create.has_value());
    const auto& oauth = create->spec.oauth;
    CHECK(oauth.token_host == "auth.example.net");
    CHECK(oauth.token_port == 8443);
    CHECK(oauth.token_path == "/t");
    CHECK(oauth.client_auth == OAuthClientAuth::Form);
    CHECK(oauth.scope == "read write");
    REQUIRE(oauth.extra.size() == 2);
    CHECK(oauth.extra[0] == OAuthField{"audience", "a"});
    CHECK(oauth.extra[1] == OAuthField{"resource", ""});

    body["port"] = 443;
    body["path_prefix"] = "";
    body["allowed_definitions"] = nlohmann::json::array();
    body["revision"] = 2;
    body.erase("credential");
    const auto replace = parse_connection_body(body.dump(), BodyMode::Replace);
    REQUIRE(replace.has_value());
    CHECK(replace->spec.oauth == oauth);
    CHECK_FALSE(replace->credential.has_value());
}

TEST_CASE("connection body: oauth is required for its scheme and refused for every other",
          "[outbound_connection_admin]") {
    auto without = oauth_body();
    without.erase("oauth");
    const auto missing = parse_connection_body(without.dump(), BodyMode::Create);
    REQUIRE_FALSE(missing.has_value());
    CHECK_FALSE(missing.error().message.empty());

    for (const char* scheme : {"none", "basic", "bearer_static", "api_key_header"}) {
        auto body = full_body();
        body["auth_scheme"] = scheme;
        body["oauth"] = oauth_body()["oauth"];
        INFO(scheme);
        CHECK_FALSE(parse_connection_body(body.dump(), BodyMode::Create).has_value());
    }
    // Present and empty is still present.
    auto empty = full_body();
    empty["oauth"] = nlohmann::json::object();
    CHECK_FALSE(parse_connection_body(empty.dump(), BodyMode::Create).has_value());
}

TEST_CASE("connection body: an oauth object with a wrong shape is refused without echo",
          "[outbound_connection_admin]") {
    std::vector<std::string> bodies;
    const auto with = [&](nlohmann::json oauth) {
        auto body = oauth_body();
        body["oauth"] = std::move(oauth);
        bodies.push_back(body.dump());
    };
    const auto base = [] {
        return oauth_body()["oauth"];
    };
    const auto set = [&](const char* key, nlohmann::json value) {
        auto oauth = base();
        oauth[key] = std::move(value);
        with(std::move(oauth));
    };
    const auto drop = [&](const char* key) {
        auto oauth = base();
        oauth.erase(key);
        with(std::move(oauth));
    };
    with("zzz-marker");
    with(nlohmann::json::array());
    set("zzz-marker", "zzz-marker");
    set("token_host", 5);
    set("token_port", "443");
    set("token_port", 0);
    set("token_port", 65536);
    set("token_port", 443.5);
    set("token_path", 5);
    set("client_auth", "digest");
    set("client_auth", "Basic");
    set("client_auth", 1);
    set("scope", 5);
    set("extra_fields", "zzz-marker");
    set("extra_fields", nlohmann::json::array({"zzz-marker"}));
    set("extra_fields", nlohmann::json::array({{{"name", "a"}}}));
    set("extra_fields", nlohmann::json::array({{{"name", "a"}, {"value", 1}}}));
    set("extra_fields", nlohmann::json::array({{{"name", "a"}, {"value", "b"}, {"x", 1}}}));
    {
        nlohmann::json nine = nlohmann::json::array();
        for (int i = 0; i < 9; ++i)
            nine.push_back({{"name", "n" + std::to_string(i)}, {"value", "v"}});
        set("extra_fields", std::move(nine));
    }
    drop("token_path");
    drop("client_auth");
    for (const auto& body : bodies) {
        INFO(body);
        const auto req = parse_connection_body(body, BodyMode::Create);
        REQUIRE_FALSE(req.has_value());
        CHECK_FALSE(req.error().message.empty());
        CHECK(req.error().message.find("zzz-marker") == std::string_view::npos);
        CHECK(req.error().message.find("client-secret-value") == std::string_view::npos);
    }
    // Eight extra fields are the limit, and the parser keeps them in order.
    nlohmann::json eight = nlohmann::json::array();
    for (int i = 0; i < 8; ++i)
        eight.push_back({{"name", "n" + std::to_string(i)}, {"value", "v"}});
    auto oauth = base();
    oauth["extra_fields"] = eight;
    auto body = oauth_body();
    body["oauth"] = oauth;
    const auto ok = parse_connection_body(body.dump(), BodyMode::Create);
    REQUIRE(ok.has_value());
    REQUIRE(ok->spec.oauth.extra.size() == 8);
    CHECK(ok->spec.oauth.extra[7].name == "n7");
}

TEST_CASE("connection body: the scheme list in the refusal names oauth2_client_credentials",
          "[outbound_connection_admin]") {
    auto body = full_body();
    body["auth_scheme"] = "digest";
    const auto req = parse_connection_body(body.dump(), BodyMode::Create);
    REQUIRE_FALSE(req.has_value());
    CHECK(req.error().message.find("oauth2_client_credentials") != std::string_view::npos);
}

TEST_CASE("refusal_of: bad oauth is a 400 caller fault with fixed text",
          "[outbound_connection_admin]") {
    const auto r = refusal_of(ConnectionError::BadOAuth);
    CHECK(r.status == 400);
    CHECK(r.caller_fault);
    CHECK_FALSE(r.retryable);
    CHECK(r.message == "oauth settings are not valid for this auth_scheme");
    CHECK(refusal_of(ConnectionError::BadCredential).message != r.message);
}

TEST_CASE("judge_token_host: the token host is judged, not the connection host",
          "[outbound_connection_admin]") {
    auto calls = std::make_shared<std::atomic<int>>(0);
    const auto lookup = fake_lookup(net::ResolveStatus::kOk, {"10.0.0.1"}, calls);
    const auto pool = std::make_shared<net::ResolverPool>(kHostLookupPoolSize);
    auto spec = oauth_spec();
    // A public literal as the connection host and a private literal as the token host.
    spec.host = "93.184.216.34";
    spec.oauth.token_host = "10.1.2.3";
    CHECK(judge_host(spec, lookup, pool, nullptr) == HostVerdict::Allowed);
    CHECK(judge_token_host(spec, lookup, pool, nullptr) == HostVerdict::Refused);
    spec.oauth.token_host = "2606:4700::1111";
    CHECK(judge_token_host(spec, lookup, pool, nullptr) == HostVerdict::Allowed);
    spec.oauth.token_host = "::1";
    CHECK(judge_token_host(spec, lookup, pool, nullptr) == HostVerdict::Refused);
    CHECK(calls->load() == 0); // literals need no lookup
}

TEST_CASE("judge_token_host: a name is refused unless every answer is public, and looked up once",
          "[outbound_connection_admin]") {
    const auto verdict = [](net::ResolveStatus status, std::vector<std::string> addresses) {
        auto calls = std::make_shared<std::atomic<int>>(0);
        const auto pool = std::make_shared<net::ResolverPool>(kHostLookupPoolSize);
        const auto out = judge_token_host(
            oauth_spec(), fake_lookup(status, std::move(addresses), calls), pool, nullptr);
        CHECK(calls->load() == 1);
        return out;
    };
    using S = net::ResolveStatus;
    CHECK(verdict(S::kOk, {"93.184.216.34"}) == HostVerdict::Allowed);
    CHECK(verdict(S::kOk, {"93.184.216.34", "10.0.0.1"}) == HostVerdict::Refused);
    CHECK(verdict(S::kOk, {"169.254.169.254"}) == HostVerdict::Refused);
    CHECK(verdict(S::kNotFound, {}) == HostVerdict::Unresolved);
    CHECK(verdict(S::kTimeout, {}) == HostVerdict::Unresolved);
    auto calls = std::make_shared<std::atomic<int>>(0);
    CHECK(judge_token_host(oauth_spec(),
                           fake_lookup(net::ResolveStatus::kOk, {"93.184.216.34"}, calls),
                           std::make_shared<net::ResolverPool>(0), nullptr) == HostVerdict::Busy);
    CHECK(calls->load() == 0);
}

TEST_CASE("oauth_credential_must_be_resent: only a move to basic client authentication",
          "[outbound_connection_admin]") {
    const auto form = oauth_spec(OAuthClientAuth::Form);
    const auto basic = oauth_spec(OAuthClientAuth::Basic);
    CHECK(oauth_credential_must_be_resent(form, basic));
    CHECK_FALSE(oauth_credential_must_be_resent(basic, basic));
    CHECK_FALSE(oauth_credential_must_be_resent(form, form));
    CHECK_FALSE(oauth_credential_must_be_resent(basic, form));
    // Another scheme on either side: the store's own destination rule decides, not this one.
    const auto other = spec_for(AuthScheme::Basic);
    CHECK_FALSE(oauth_credential_must_be_resent(other, basic));
    CHECK_FALSE(oauth_credential_must_be_resent(form, other));
    CHECK_FALSE(oauth_credential_must_be_resent(other, other));
}

TEST_CASE("connection_view: an oauth connection shows its token endpoint and never the client",
          "[outbound_connection_admin]") {
    auto c = stored();
    c.spec = oauth_spec();
    const auto view = connection_view(c, catalogue());
    CHECK(view.at("auth_scheme") == "oauth2_client_credentials");
    CHECK(view.at("has_credential") == true);
    const nlohmann::json expected = {
        {"token_host", "auth.example.com"},
        {"token_port", 8443},
        {"token_path", "/oauth/token-path-marker"},
        {"client_auth", "form"},
        {"scope", "scope-marker read"},
        {"extra_fields",
         nlohmann::json::array({{{"name", "audience"}, {"value", "extra-value-marker"}},
                                {{"name", "resource"}, {"value", "r 2"}}})}};
    CHECK(view.at("oauth") == expected);
    for (const auto* key : {"user", "client_id", "secret", "client_secret", "token"})
        CHECK_FALSE(view.contains(key));
    c.spec.oauth.client_auth = OAuthClientAuth::Basic;
    CHECK(connection_view(c, catalogue())["oauth"]["client_auth"] == "basic");
    // Any other scheme carries no oauth key at all.
    auto other = stored();
    CHECK_FALSE(connection_view(other, catalogue()).contains("oauth"));
}

TEST_CASE("connection_projection: an oauth connection shows the scheme name and no token endpoint",
          "[outbound_connection_admin]") {
    auto c = stored();
    c.spec = oauth_spec();
    const auto p = connection_projection(c);
    CHECK(p.at("auth_scheme") == "oauth2_client_credentials");
    CHECK(p.at("origin") == "https://records.example.com:443");
    // id, slug, paused, auth_scheme, origin, quota_group, tls, allowed_definitions
    CHECK(p.size() == 8);
    const auto text = p.dump();
    // The slug of oauth_spec() is "tokens", which is shown on purpose; a bare "token" needle would
    // match it, so the token-endpoint key names are searched as "token_".
    for (const std::string needle : {"auth.example.com", "token-path-marker", "scope-marker",
                                     "extra-value-marker", "token_", "client_auth", "form"})
        CHECK(text.find(needle) == std::string::npos);
}

TEST_CASE("audit detail: the credential word of a write is set, kept, removed or none",
          "[outbound_connection_admin]") {
    const auto spec = spec_for(AuthScheme::Basic, "records");
    const auto word = [&](CredentialChange change) {
        const auto detail = connection_audit_detail("cid-1", spec, change);
        const auto at = detail.find(" credential=");
        REQUIRE(at != std::string::npos);
        const auto start = at + std::string_view{" credential="}.size();
        return detail.substr(start, detail.find(' ', start) - start);
    };
    CHECK(word(CredentialChange::Set) == "set");
    CHECK(word(CredentialChange::Kept) == "kept");
    CHECK(word(CredentialChange::Removed) == "removed");
    CHECK(word(CredentialChange::None) == "none");
}

TEST_CASE("audit detail: an oauth connection names the token origin and style, nothing else",
          "[outbound_connection_admin]") {
    const auto spec = oauth_spec();
    const auto detail = connection_audit_detail("cid-1", spec, CredentialChange::Set);
    INFO(detail);
    CHECK(detail.find("auth=oauth2_client_credentials") != std::string::npos);
    CHECK(detail.find("token_url=https://auth.example.com:8443") != std::string::npos);
    CHECK(detail.find("token_url_fp=") != std::string::npos);
    CHECK(detail.find("client_auth=form") != std::string::npos);
    CHECK(detail.find("credential=set") != std::string::npos);
    for (const std::string needle :
         {"token-path-marker", "scope-marker", "extra-value-marker", "r 2", "audience"})
        CHECK(detail.find(needle) == std::string::npos);

    // The fingerprint covers the path, so a moved path changes the row though the path is absent.
    auto moved = spec;
    moved.oauth.token_path = "/other";
    const auto moved_detail = connection_audit_detail("cid-1", moved, CredentialChange::Set);
    CHECK(moved_detail.find("token_url_fp=") != std::string::npos);
    CHECK(moved_detail != detail);
    CHECK(moved_detail.find("/other") == std::string::npos);

    moved = spec;
    moved.oauth.token_host = "2606:4700::1111";
    CHECK(connection_audit_detail("c", moved, CredentialChange::Set)
              .find("token_url=https://[2606:4700::1111]:8443") != std::string::npos);

    // Another scheme names no token endpoint.
    const auto other =
        connection_audit_detail("c", spec_for(AuthScheme::Basic), CredentialChange::Set);
    CHECK(other.find("token_url") == std::string::npos);
    CHECK(other.find("client_auth") == std::string::npos);
}

// ---- TLS trust settings ----
namespace {

/// An object with the one member `key`.
nlohmann::json member(const char* key, nlohmann::json value) {
    auto object = nlohmann::json::object();
    object[key] = std::move(value);
    return object;
}

/// The words of an audit detail after `key`, up to the next space.
std::string words_after(const std::string& detail, std::string_view key) {
    const auto at = detail.find(key);
    REQUIRE(at != std::string::npos);
    const auto start = at + key.size();
    return detail.substr(start, detail.find(' ', start) - start);
}

} // namespace

TEST_CASE("connection body: a tls object is read with the bundle and the pins canonical",
          "[outbound_connection_admin][outbound_tls]") {
    // The bundle has white space around its block and the pins are out of order: what is read is
    // the canonical form of both.
    const auto pem = "\n  " + fv::shared_test_pki().ca_pem + "\n\n";
    nlohmann::json tls = nlohmann::json::object();
    tls["ca_pem"] = pem;
    tls["spki_pins"] = shuffled_pins();
    tls["min_version"] = "1.3";
    const auto create = parse_connection_body(body_with_tls(tls).dump(), BodyMode::Create);
    REQUIRE(create.has_value());
    CHECK(create->tls_stated);
    REQUIRE(create->spec.tls.has_value());
    CHECK(create->spec.tls->ca_pem == canonical_ca());
    CHECK(create->spec.tls->spki_pins == sorted_pins());
    CHECK(create->spec.tls->min_version == TlsFloor::Tls13);
    CHECK_FALSE(validate_tls(*create->spec.tls).has_value());

    auto replace_body = body_with_tls(tls);
    replace_body["revision"] = 4;
    const auto replace = parse_connection_body(replace_body.dump(), BodyMode::Replace);
    REQUIRE(replace.has_value());
    CHECK(replace->tls_stated);
    CHECK(replace->spec.tls == create->spec.tls);
}

TEST_CASE("connection body: tls left out is not stated, null is stated and means none",
          "[outbound_connection_admin][outbound_tls]") {
    auto left_out = full_body();
    const auto none = parse_connection_body(left_out.dump(), BodyMode::Create);
    REQUIRE(none.has_value());
    CHECK_FALSE(none->tls_stated);
    CHECK_FALSE(none->spec.tls.has_value());

    left_out["revision"] = 2;
    const auto replace_none = parse_connection_body(left_out.dump(), BodyMode::Replace);
    REQUIRE(replace_none.has_value());
    CHECK_FALSE(replace_none->tls_stated);
    CHECK_FALSE(replace_none->spec.tls.has_value());

    auto stated = body_with_tls(nlohmann::json(nullptr));
    const auto create = parse_connection_body(stated.dump(), BodyMode::Create);
    REQUIRE(create.has_value());
    CHECK(create->tls_stated);
    CHECK_FALSE(create->spec.tls.has_value());
    stated["revision"] = 2;
    const auto replace = parse_connection_body(stated.dump(), BodyMode::Replace);
    REQUIRE(replace.has_value());
    CHECK(replace->tls_stated);
    CHECK_FALSE(replace->spec.tls.has_value());
}

TEST_CASE("connection body: each member of tls is optional and a bare object reads as defaults",
          "[outbound_connection_admin][outbound_tls]") {
    const auto read = [](const nlohmann::json& tls) {
        auto parsed = parse_connection_body(body_with_tls(tls).dump(), BodyMode::Create);
        REQUIRE(parsed.has_value());
        REQUIRE(parsed->spec.tls.has_value());
        return *parsed->spec.tls;
    };
    const auto floor_only = read(member("min_version", "1.3"));
    CHECK(floor_only.ca_pem.empty());
    CHECK(floor_only.spki_pins.empty());
    CHECK(floor_only.min_version == TlsFloor::Tls13);
    CHECK_FALSE(floor_only.narrows_trust());

    const auto pins_only = read(member("spki_pins", shuffled_pins()));
    CHECK(pins_only.ca_pem.empty());
    CHECK(pins_only.spki_pins == sorted_pins());
    CHECK(pins_only.min_version == TlsFloor::Tls12);

    const auto ca_only = read(member("ca_pem", fv::shared_test_pki().ca_pem));
    CHECK(ca_only.ca_pem == canonical_ca());
    CHECK(ca_only.spki_pins.empty());
    CHECK(ca_only.min_version == TlsFloor::Tls12);

    // Every member at its default is read as written; validate_tls is what refuses it.
    const std::vector<nlohmann::json> bare_objects{nlohmann::json::object(), member("ca_pem", ""),
                                                   member("spki_pins", nlohmann::json::array()),
                                                   member("min_version", "1.2")};
    for (const auto& tls : bare_objects) {
        INFO(tls.dump());
        const auto bare = read(tls);
        CHECK(bare == TlsSettings{});
        CHECK(validate_tls(bare) == TlsFault::Empty);
    }
}

namespace {

/// The canonical client chain of a freshly made client certificate.
std::string canonical_client() {
    const auto chain = canonical_client_chain(yuzu::test::make_client_material().cert_pem);
    REQUIRE(chain.has_value());
    return *chain;
}

/// A self-signed EC P-256 certificate that is allowed for server use only: the text checks refuse it
/// as a client certificate.
std::string server_only_certificate() {
    using namespace yuzu::test::client_fixture_detail;
    const Owned<EVP_PKEY> key{EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256")};
    const Owned<X509> x{X509_new()};
    REQUIRE((key && x));
    constexpr long kDay = 86400;
    X509_set_version(x.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x.get()), 2);
    X509_gmtime_adj(X509_getm_notBefore(x.get()), -kDay);
    X509_gmtime_adj(X509_getm_notAfter(x.get()), 365 * kDay);
    X509_set_pubkey(x.get(), key.get());
    X509_NAME* name = X509_get_subject_name(x.get());
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("yuzu-test-server"), -1, -1, 0);
    X509_set_issuer_name(x.get(), name);
    const Owned<X509_EXTENSION> eku{X509V3_EXT_conf_nid(nullptr, nullptr, NID_ext_key_usage, "serverAuth")};
    REQUIRE(eku);
    REQUIRE(X509_add_ext(x.get(), eku.get(), -1) == 1);
    REQUIRE(X509_sign(x.get(), key.get(), EVP_sha256()) > 0);
    const Owned<BIO> bio{BIO_new(BIO_s_mem())};
    REQUIRE((bio && PEM_write_bio_X509(bio.get(), x.get()) == 1));
    return bio_text(bio.get());
}

/// TLS settings that name a client certificate and the key `vendor-a`, nothing else.
TlsSettings client_settings(const std::string& key = "vendor-a") {
    TlsSettings s;
    s.client_cert_pem = canonical_client();
    s.client_key = key;
    return s;
}

} // namespace

TEST_CASE("connection body: a client certificate and its key name are read, both or neither",
          "[outbound_connection_admin][outbound_tls][outbound_client_cert]") {
    const auto material = yuzu::test::make_client_material();
    const auto canonical = canonical_client_chain(material.cert_pem);
    REQUIRE(canonical.has_value());

    // White space around the block is accepted; what is kept is the canonical text.
    nlohmann::json tls = nlohmann::json::object();
    tls["client_cert_pem"] = "\n  " + material.cert_pem + "\n\n";
    tls["client_key"] = "vendor-a";
    for (const auto mode : {BodyMode::Create, BodyMode::Replace}) {
        auto body = body_with_tls(tls);
        if (mode == BodyMode::Replace)
            body["revision"] = 4;
        const auto read = parse_connection_body(body.dump(), mode);
        REQUIRE(read.has_value());
        REQUIRE(read->spec.tls.has_value());
        CHECK(read->spec.tls->client_cert_pem == *canonical);
        CHECK(read->spec.tls->client_key == "vendor-a");
        CHECK(read->spec.tls->has_client_certificate());
        CHECK_FALSE(validate_tls(*read->spec.tls).has_value());
        // The client certificate does not narrow trust: it decides who we are, not who gets it.
        CHECK_FALSE(read->spec.tls->narrows_trust());
    }

    // Both empty is no client certificate; a floor beside it is still a settings object.
    auto empty = member("min_version", "1.3");
    empty["client_cert_pem"] = "";
    empty["client_key"] = "";
    const auto none = parse_connection_body(body_with_tls(empty).dump(), BodyMode::Create);
    REQUIRE(none.has_value());
    REQUIRE(none->spec.tls.has_value());
    CHECK_FALSE(none->spec.tls->has_client_certificate());
    CHECK(none->spec.tls->client_cert_pem.empty());
    CHECK(none->spec.tls->client_key.empty());
}

TEST_CASE("connection body: a bad client certificate or key name is refused with fixed text",
          "[outbound_connection_admin][outbound_tls][outbound_client_cert]") {
    const auto material = yuzu::test::make_client_material();
    const std::string key_marker = "zzz-client-key-marker";
    const std::string key_block =
        "-----BEGIN PRIVATE KEY-----\n" + key_marker + "\n-----END PRIVATE KEY-----\n";
    constexpr std::string_view kNotCerts = "tls.client_cert_pem must hold only PEM certificates";
    constexpr std::string_view kName =
        "tls.client_key must be a name of 1 to 64 characters from a-z, 0-9, - and _, starting "
        "with a letter or a digit";
    constexpr std::string_view kPair =
        "tls.client_cert_pem and tls.client_key must be sent together";
    std::string five;
    for (int i = 0; i < 5; ++i)
        five += material.cert_pem;

    struct Case {
        nlohmann::json tls;
        std::string_view message;
    };
    std::vector<Case> cases;
    const auto add = [&](nlohmann::json tls, std::string_view message) {
        cases.push_back(Case{std::move(tls), message});
    };
    const auto pair = [&](nlohmann::json cert, nlohmann::json key) {
        auto object = nlohmann::json::object();
        object["client_cert_pem"] = std::move(cert);
        object["client_key"] = std::move(key);
        return object;
    };
    add(pair(5, "vendor-a"), "tls.client_cert_pem must be a string");
    add(pair(nlohmann::json(nullptr), "vendor-a"), "tls.client_cert_pem must be a string");
    add(pair(material.cert_pem, 5), "tls.client_key must be a string");
    add(pair(material.cert_pem, nlohmann::json(nullptr)), "tls.client_key must be a string");
    // A private key pasted where the certificate goes, alone or after a certificate.
    add(pair(key_block, "vendor-a"), kNotCerts);
    add(pair(material.cert_pem + key_block, "vendor-a"), kNotCerts);
    add(pair("zzz-client-key-marker is not a certificate", "vendor-a"), kNotCerts);
    add(pair(std::string(kMaxClientChainBytes + 1, 'a'), "vendor-a"),
        "tls.client_cert_pem is limited to 12288 bytes");
    add(pair(five, "vendor-a"), "tls.client_cert_pem is limited to 4 certificates");
    // A certificate not allowed for client use, and a chain whose second certificate did not issue
    // the first.
    add(pair(server_only_certificate(), "vendor-a"),
        "tls.client_cert_pem: the first certificate must be allowed for client use and hold an RSA "
        "key of 2048 bits or more, an EC key on P-256, P-384 or P-521, or an Ed25519 key; "
        "no certificate that is not self-signed may be signed with SHA-1 or MD5");
    add(pair(material.cert_pem + material.cert_pem, "vendor-a"),
        "tls.client_cert_pem must hold the certificate first, then each certificate authority that "
        "issued the one before it");
    // A private key, a path or a bad name where the key name goes.
    add(pair(material.cert_pem, key_block), kName);
    add(pair(material.cert_pem, "../" + key_marker), kName);
    add(pair(material.cert_pem, "/etc/" + key_marker), kName);
    add(pair(material.cert_pem, "Vendor-A"), kName);
    add(pair(material.cert_pem, "-vendor"), kName);
    add(pair(material.cert_pem, "vendor.key"), kName);
    add(pair(material.cert_pem, std::string(kMaxClientKeyNameChars + 1, 'a')), kName);
    // One without the other.
    add(pair(material.cert_pem, ""), kPair);
    add(pair("", "vendor-a"), kPair);
    add(member("client_cert_pem", material.cert_pem), kPair);
    add(member("client_key", "vendor-a"), kPair);

    for (std::size_t i = 0; i < cases.size(); ++i) {
        INFO("case " << i);
        for (const auto mode : {BodyMode::Create, BodyMode::Replace}) {
            auto body = body_with_tls(cases[i].tls);
            if (mode == BodyMode::Replace)
                body["revision"] = 4;
            const auto req = parse_connection_body(body.dump(), mode);
            REQUIRE_FALSE(req.has_value());
            CHECK(req.error().message == cases[i].message);
            CHECK(req.error().message.find(key_marker) == std::string_view::npos);
            CHECK(req.error().message.find("BEGIN") == std::string_view::npos);
        }
    }
}

TEST_CASE("client identity faults have fixed text that says which, and names no path",
          "[outbound_connection_admin][outbound_tls][outbound_client_cert]") {
    const auto expired = client_identity_fault_text(ClientIdentityFault::CertificateExpired);
    const auto key = client_identity_fault_text(ClientIdentityFault::KeyUnavailable);
    CHECK(expired != key);
    CHECK(expired.find("out of date") != std::string_view::npos);
    CHECK(key.find("key cannot be used") != std::string_view::npos);
    for (const auto text : {expired, key}) {
        CHECK(text.find('/') == std::string_view::npos);
        CHECK(text.find(".key") == std::string_view::npos);
    }
}

TEST_CASE("refusal_of: the client key errors are named, and each has its answer",
          "[outbound_connection_admin][outbound_tls][outbound_client_cert]") {
    CHECK(connection_error_name(ConnectionError::BadClientKey) == "bad_client_key");
    CHECK(connection_error_name(ConnectionError::ClientKeyUnavailable) ==
          "client_key_unavailable");
    CHECK(connection_error_name(ConnectionError::ClientCertificateExpired) ==
          "client_certificate_expired");

    const auto bad = refusal_of(ConnectionError::BadClientKey);
    CHECK(bad.status == 400);
    CHECK(bad.caller_fault);
    CHECK_FALSE(bad.retryable);

    for (const auto error :
         {ConnectionError::ClientKeyUnavailable, ConnectionError::ClientCertificateExpired}) {
        INFO(connection_error_name(error));
        const auto r = refusal_of(error);
        CHECK(r.status == 409);
        CHECK_FALSE(r.retryable);
        CHECK_FALSE(r.caller_fault);
        CHECK_FALSE(r.message.empty());
        CHECK_FALSE(r.remediation.empty());
        CHECK(r.remediation.find('/') == std::string_view::npos);
    }
    CHECK(refusal_of(ConnectionError::ClientKeyUnavailable).message !=
          refusal_of(ConnectionError::ClientCertificateExpired).message);
}

TEST_CASE("connection_view: the client certificate is shown whole, its key by name only",
          "[outbound_connection_admin][outbound_tls][outbound_client_cert]") {
    auto c = stored();
    c.spec.tls = tls_settings();
    const auto none = connection_view(c, catalogue()).at("tls");
    CHECK(none.at("client_cert_pem") == "");
    CHECK(none.at("client_certificate").is_null());
    CHECK(none.at("client_key") == "");

    auto client = client_settings();
    c.spec.tls = client;
    const nlohmann::json view = connection_view(c, catalogue()).at("tls");
    const auto info = describe_client_certificate(client.client_cert_pem);
    REQUIRE(info.has_value());
    CHECK(view.at("client_cert_pem") == client.client_cert_pem);
    CHECK(view.at("client_key") == "vendor-a");
    REQUIRE(view.at("client_certificate").is_object());
    CHECK(view.at("client_certificate").size() == 3);
    CHECK(view.at("client_certificate").at("sha256") == info->sha256);
    CHECK(view.at("client_certificate").at("sha256").get<std::string>().size() == 64);
    CHECK(view.at("client_certificate").at("not_before") == info->not_before);
    CHECK(view.at("client_certificate").at("not_after") == info->not_after);
    CHECK(info->not_after > info->not_before);
}

TEST_CASE("connection_projection: a client certificate is a flag and an end time only",
          "[outbound_connection_admin][outbound_tls][outbound_client_cert]") {
    auto c = stored();
    c.spec.tls = tls_settings();
    nlohmann::json p = connection_projection(c).at("tls");
    CHECK(p.at("client_certificate") == false);
    CHECK(p.at("client_certificate_not_after").is_null());

    auto client = client_settings("vendor-key-marker");
    c.spec.tls = client;
    const auto info = describe_client_certificate(client.client_cert_pem);
    REQUIRE(info.has_value());
    const auto projection = connection_projection(c);
    p = projection.at("tls");
    CHECK(p.at("client_certificate") == true);
    CHECK(p.at("client_certificate_not_after") == info->not_after);
    CHECK(p.at("client_certificate_not_after").is_number_integer());
    CHECK(p.size() == 5);
    const auto text = projection.dump();
    CHECK(text.find("BEGIN") == std::string::npos);
    CHECK(text.find("vendor-key-marker") == std::string::npos);
    CHECK(text.find(info->sha256) == std::string::npos);
}

TEST_CASE("audit detail: a client certificate is named by the start of its digest, its key and its end",
          "[outbound_connection_admin][outbound_tls][outbound_client_cert]") {
    auto spec = spec_for(AuthScheme::Basic);
    spec.tls = tls_settings();
    CHECK(connection_audit_detail("c", spec, CredentialChange::None).find("client_cert") ==
          std::string::npos);

    spec.tls = client_settings();
    const auto info = describe_client_certificate(spec.tls->client_cert_pem);
    REQUIRE(info.has_value());
    const auto detail = connection_audit_detail("c", spec, CredentialChange::Set);
    INFO(detail);
    const std::string words = ",client_cert:" + info->sha256.substr(0, 16) +
                              ",client_key:vendor-a,client_cert_not_after:" +
                              std::to_string(info->not_after) + " ";
    CHECK(detail.find(words) != std::string::npos);
    CHECK(detail.find(info->sha256.substr(0, 17)) == std::string::npos);
    CHECK(detail.find("BEGIN") == std::string::npos);
    CHECK(detail.find(words) < detail.find(" credential="));

    // A replace that changes only the key's name shows the words before and after.
    auto before = spec;
    before.tls = client_settings("vendor-b");
    const auto changed = connection_audit_detail("c", spec, CredentialChange::Kept, &before);
    CHECK(words_after(changed, " tls=") != words_after(changed, " tls_before="));
    CHECK(words_after(changed, " tls_before=").find("client_key:vendor-b") != std::string::npos);
}

TEST_CASE("connection body: a bad tls object is refused with fixed text and no echo",
          "[outbound_connection_admin][outbound_tls]") {
    const auto& pki = fv::shared_test_pki();
    const std::string one = canonical_ca();
    REQUIRE(one.size() * 13 <= kMaxCaBundleBytes); // so thirteen of them fail on their number
    std::string thirteen;
    for (int i = 0; i < 13; ++i)
        thirteen += one;
    const std::string key_block =
        "-----BEGIN PRIVATE KEY-----\nzzz-key-marker\n-----END PRIVATE KEY-----\n";
    constexpr std::string_view kShape =
        "tls must be null or an object with optional ca_pem, spki_pins, min_version, "
        "client_cert_pem and client_key";
    constexpr std::string_view kNotCerts = "tls.ca_pem must hold only PEM certificates";
    constexpr std::string_view kPinShape = "tls.spki_pins must be a list of strings";
    constexpr std::string_view kPinForm =
        "tls.spki_pins entries must each be the Base64 text of a SHA-256 value (44 characters)";
    constexpr std::string_view kVersion = "tls.min_version must be 1.2 or 1.3";
    const auto& pins = sorted_pins();
    auto nine = nlohmann::json::array();
    for (const auto& pin : pins)
        nine.push_back(pin);
    nine.push_back("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    auto in_array = [](nlohmann::json value) {
        auto list = nlohmann::json::array();
        list.push_back(std::move(value));
        return list;
    };

    struct Case {
        nlohmann::json tls;
        std::string_view message;
    };
    std::vector<Case> cases;
    const auto add = [&](nlohmann::json tls, std::string_view message) {
        cases.push_back(Case{std::move(tls), message});
    };
    add(nlohmann::json("https"), kShape);
    add(nlohmann::json::array(), kShape);
    add(nlohmann::json(5), kShape);
    add(member("zzz-key-marker", 1), kShape);
    add(member("ca_pem", 5), "tls.ca_pem must be a string");
    add(member("ca_pem", nlohmann::json(nullptr)), "tls.ca_pem must be a string");
    add(member("ca_pem", "zzz-key-marker is not a certificate"), kNotCerts);
    add(member("ca_pem", key_block), kNotCerts);
    add(member("ca_pem", one + key_block), kNotCerts);
    add(member("ca_pem", "x" + one), kNotCerts);
    add(member("ca_pem", pki.leaf_cert_pem),
        "tls.ca_pem holds a certificate that is not a certificate authority");
    add(member("ca_pem", thirteen), "tls.ca_pem is limited to 12 certificates");
    add(member("ca_pem", std::string(kMaxCaBundleBytes + 1, 'a')),
        "tls.ca_pem is limited to 24576 bytes");
    add(member("spki_pins", "zzz-key-marker"), kPinShape);
    add(member("spki_pins", in_array(5)), kPinShape);
    add(member("spki_pins", in_array(nlohmann::json(nullptr))), kPinShape);
    add(member("spki_pins", in_array("")), kPinForm);
    add(member("spki_pins", in_array("zzz-key-marker")), kPinForm);
    add(member("spki_pins", nlohmann::json::array({pins[0], pins[0]})),
        "tls.spki_pins names a pin twice");
    add(member("spki_pins", nine), "tls.spki_pins is limited to 8 entries");
    add(member("min_version", "1.1"), kVersion);
    add(member("min_version", "1.0"), kVersion);
    add(member("min_version", "TLS1.3"), kVersion);
    add(member("min_version", ""), kVersion);
    add(member("min_version", 1.3), kVersion);
    add(member("min_version", nlohmann::json(nullptr)), kVersion);

    for (std::size_t i = 0; i < cases.size(); ++i) {
        INFO("case " << i);
        for (const auto mode : {BodyMode::Create, BodyMode::Replace}) {
            auto body = body_with_tls(cases[i].tls);
            if (mode == BodyMode::Replace)
                body["revision"] = 4;
            const auto req = parse_connection_body(body.dump(), mode);
            REQUIRE_FALSE(req.has_value());
            CHECK(req.error().message == cases[i].message);
            CHECK(req.error().message.find("zzz-key-marker") == std::string_view::npos);
            CHECK(req.error().message.find("BEGIN") == std::string_view::npos);
        }
    }
}

TEST_CASE("refusal_of: bad tls is a 400 and a missing tls is a 409 that says what to send",
          "[outbound_connection_admin][outbound_tls]") {
    CHECK(connection_error_name(ConnectionError::BadTls) == "bad_tls");
    CHECK(connection_error_name(ConnectionError::TlsRequired) == "tls_required");
    const auto bad = refusal_of(ConnectionError::BadTls);
    CHECK(bad.status == 400);
    CHECK(bad.caller_fault);
    CHECK_FALSE(bad.retryable);
    CHECK(bad.message.find("tls") != std::string_view::npos);

    const auto required = refusal_of(ConnectionError::TlsRequired);
    CHECK(required.status == 409);
    CHECK(required.caller_fault);
    CHECK_FALSE(required.retryable);
    CHECK(required.message.find("TLS settings") != std::string_view::npos);
    CHECK(required.remediation.find("send tls") != std::string_view::npos);
    CHECK(required.remediation.find("null") != std::string_view::npos);
    CHECK(refusal_of(ConnectionError::Changed).message != required.message);
}

TEST_CASE("connection_view: tls is null without settings and complete with them",
          "[outbound_connection_admin][outbound_tls]") {
    auto c = stored();
    REQUIRE(connection_view(c, catalogue()).contains("tls"));
    CHECK(connection_view(c, catalogue()).at("tls").is_null());

    c.spec.tls = tls_settings();
    const nlohmann::json view = connection_view(c, catalogue()).at("tls");
    REQUIRE(view.is_object());
    CHECK(view.size() == 7);
    CHECK(view.at("ca_pem") == canonical_ca());
    CHECK(view.at("spki_pins") == nlohmann::json({sorted_pins()[0], sorted_pins()[1]}));
    CHECK(view.at("min_version") == "1.3");
    const auto described = describe_ca_bundle(canonical_ca());
    REQUIRE(described.size() == 1);
    REQUIRE(view.at("ca_certificates").size() == 1);
    const auto& cert = view.at("ca_certificates")[0];
    CHECK(cert.size() == 2);
    CHECK(cert.at("sha256") == described[0].sha256);
    CHECK(cert.at("sha256").get<std::string>().size() == 64);
    CHECK(cert.at("not_after") == described[0].not_after);
    CHECK(described[0].not_after > 0);

    // A floor on its own: no bundle, no certificate entries, no pins.
    c.spec.tls = TlsSettings{};
    c.spec.tls->min_version = TlsFloor::Tls13;
    nlohmann::json floor_only = nlohmann::json::object();
    floor_only["ca_pem"] = "";
    floor_only["ca_certificates"] = nlohmann::json::array();
    floor_only["spki_pins"] = nlohmann::json::array();
    floor_only["min_version"] = "1.3";
    floor_only["client_cert_pem"] = "";
    floor_only["client_certificate"] = nullptr;
    floor_only["client_key"] = "";
    CHECK(connection_view(c, catalogue()).at("tls") == floor_only);

    // Two certificates, two entries in the order of the bundle.
    c.spec.tls = TlsSettings{};
    const auto both =
        canonical_ca_bundle(fv::shared_test_pki().ca_pem + fv::shared_test_pki().untrusted_ca_pem);
    REQUIRE(both.has_value());
    c.spec.tls->ca_pem = *both;
    const nlohmann::json two = connection_view(c, catalogue()).at("tls").at("ca_certificates");
    REQUIRE(two.size() == 2);
    CHECK(two[0].at("sha256") != two[1].at("sha256"));

    // An oauth connection carries the settings next to its token endpoint.
    c.spec = oauth_spec();
    c.spec.tls = tls_settings();
    const auto oauth_view = connection_view(c, catalogue());
    CHECK(oauth_view.contains("oauth"));
    CHECK(oauth_view.at("tls").at("min_version") == "1.3");
}

TEST_CASE("connection_projection: tls shows a count and a flag, never a certificate or a pin",
          "[outbound_connection_admin][outbound_tls]") {
    auto c = stored();
    CHECK(connection_projection(c).at("tls").is_null());

    c.spec.tls = tls_settings();
    const auto p = connection_projection(c);
    nlohmann::json expected = nlohmann::json::object();
    expected["custom_ca"] = true;
    expected["spki_pins"] = 2;
    expected["min_version"] = "1.3";
    expected["client_certificate"] = false;
    expected["client_certificate_not_after"] = nullptr;
    CHECK(p.at("tls") == expected);
    CHECK(p.at("tls").at("spki_pins").is_number_unsigned());
    const auto text = p.dump();
    CHECK(text.find("BEGIN") == std::string::npos);
    CHECK(text.find("ca_pem") == std::string::npos);
    CHECK(text.find("sha256") == std::string::npos);
    for (const auto& pin : sorted_pins())
        CHECK(text.find(pin) == std::string::npos);

    // Pins without a bundle: no custom CA. A bundle without pins: none counted.
    c.spec.tls = TlsSettings{};
    c.spec.tls->spki_pins = sorted_pins();
    expected["custom_ca"] = false;
    expected["spki_pins"] = 8;
    expected["min_version"] = "1.2";
    CHECK(connection_projection(c).at("tls") == expected);
    c.spec.tls = TlsSettings{};
    c.spec.tls->ca_pem = canonical_ca();
    expected["custom_ca"] = true;
    expected["spki_pins"] = 0;
    CHECK(connection_projection(c).at("tls") == expected);
}

TEST_CASE("audit detail: tls is none, or counts, the floor and the start of the trust digest",
          "[outbound_connection_admin][outbound_tls]") {
    auto spec = spec_for(AuthScheme::Basic);
    CHECK(connection_audit_detail("c", spec, CredentialChange::None).find(" tls=none ") !=
          std::string::npos);

    spec.tls = tls_settings();
    const auto digest = tls_trust_digest(*spec.tls);
    REQUIRE(digest.has_value());
    const auto detail = connection_audit_detail("c", spec, CredentialChange::Set);
    INFO(detail);
    const std::string words = " tls=ca:1,pins:2,min:1.3,trust:" + digest->substr(0, 16) + " ";
    REQUIRE(detail.find(words) != std::string::npos);
    CHECK(detail.find(words) < detail.find(" credential="));
    CHECK(detail.find("tls_before") == std::string::npos);
    // Counts and a digest prefix only: no certificate text, pin or longer digest prefix.
    CHECK(detail.find("BEGIN") == std::string::npos);
    CHECK(detail.find(digest->substr(0, 17)) == std::string::npos);
    for (const auto& pin : sorted_pins())
        CHECK(detail.find(pin) == std::string::npos);

    // Two certificates are counted as two; pins alone name no certificate.
    const auto both =
        canonical_ca_bundle(fv::shared_test_pki().ca_pem + fv::shared_test_pki().untrusted_ca_pem);
    REQUIRE(both.has_value());
    spec.tls = TlsSettings{};
    spec.tls->ca_pem = *both;
    CHECK(connection_audit_detail("c", spec, CredentialChange::None)
              .find(" tls=ca:2,pins:0,min:1.2,trust:") != std::string::npos);
    spec.tls = TlsSettings{};
    spec.tls->spki_pins = sorted_pins();
    CHECK(connection_audit_detail("c", spec, CredentialChange::None)
              .find(" tls=ca:0,pins:8,min:1.2,trust:") != std::string::npos);
}

TEST_CASE("audit detail: a replace names the tls before only when it differs",
          "[outbound_connection_admin][outbound_tls]") {
    const auto counts_of = [](const std::string& words) {
        return words.substr(0, words.find("trust:"));
    };
    const auto trust_of = [](const std::string& words) {
        return words.substr(words.find("trust:"));
    };
    auto before = spec_for(AuthScheme::Basic);
    auto after = before;

    // Neither has settings: no before.
    CHECK(connection_audit_detail("c", after, CredentialChange::Kept, &before).find("tls_before") ==
          std::string::npos);

    // Settings added.
    after.tls = tls_settings();
    const auto added = connection_audit_detail("c", after, CredentialChange::Set, &before);
    CHECK(words_after(added, " tls_before=") == "none");
    CHECK(added.find(" tls=ca:1,pins:2,min:1.3,trust:") != std::string::npos);

    // Settings removed.
    const auto removed = connection_audit_detail("c", before, CredentialChange::Set, &after);
    CHECK(words_after(removed, " tls=") == "none");
    CHECK(words_after(removed, " tls_before=") == words_after(added, " tls="));

    // The same settings: no before.
    CHECK(connection_audit_detail("c", after, CredentialChange::Kept, &after).find("tls_before") ==
          std::string::npos);

    // One pin changed: the trust moves, the counts and the floor stay.
    auto pin_changed = after;
    pin_changed.tls->spki_pins[1] = sorted_pins()[2];
    const auto moved = connection_audit_detail("c", pin_changed, CredentialChange::Set, &after);
    const auto moved_now = words_after(moved, " tls=");
    const auto moved_then = words_after(moved, " tls_before=");
    CHECK(counts_of(moved_now) == counts_of(moved_then));
    CHECK(trust_of(moved_now) != trust_of(moved_then));

    // The floor alone: the trust digest does not move, the floor does.
    auto floor_changed = after;
    floor_changed.tls->min_version = TlsFloor::Tls12;
    const auto lowered =
        connection_audit_detail("c", floor_changed, CredentialChange::Kept, &after);
    const auto now = words_after(lowered, " tls=");
    const auto then = words_after(lowered, " tls_before=");
    CHECK(now.find("min:1.2") != std::string::npos);
    CHECK(then.find("min:1.3") != std::string::npos);
    CHECK(trust_of(now) == trust_of(then));
}


namespace {

using yuzu::server::AddressRules;
using yuzu::server::net::IpAddr;

/// Rules whose own-address reader answers `own` (nullopt = the set could not be determined) and
/// counts its reads.
std::shared_ptr<const AddressRules>
own_rules(std::optional<std::vector<std::string>> own, std::shared_ptr<std::atomic<int>> reads,
          std::vector<yuzu::server::oidc::egress::Nat64Prefix> prefixes = {}) {
    AddressRules r;
    r.nat64_prefixes = std::move(prefixes);
    r.own_addresses = [own = std::move(own), reads]() -> std::optional<std::set<IpAddr>> {
        reads->fetch_add(1);
        if (!own)
            return std::nullopt;
        std::set<IpAddr> out;
        for (const auto& text : *own)
            out.insert(*yuzu::server::net::parse_ip_addr(text));
        return out;
    };
    return std::make_shared<const AddressRules>(std::move(r));
}

} // namespace

TEST_CASE("judge_host: this server's own address is refused, however it is spelled",
          "[outbound_connection_admin][outbound_address_rules]") {
    const auto lookups = std::make_shared<std::atomic<int>>(0);
    const auto reads = std::make_shared<std::atomic<int>>(0);
    const auto pool = std::make_shared<net::ResolverPool>(kHostLookupPoolSize);
    const auto rules = own_rules({{"93.184.216.34"}}, reads);
    const auto lookup = fake_lookup(net::ResolveStatus::kOk, {"93.184.216.35"}, lookups);
    auto spec = spec_for(AuthScheme::None);

    // A literal: the IPv4 address, its IPv4-mapped and 6to4 spellings.
    for (const char* host : {"93.184.216.34", "::ffff:5db8:d822", "2002:5db8:d822::1"}) {
        CAPTURE(host);
        spec.host = host;
        reads->store(0);
        CHECK(judge_host(spec, lookup, pool, rules.get()) == HostVerdict::Refused);
        CHECK(reads->load() == 1);
    }
    CHECK(lookups->load() == 0);

    // Another public address passes, and so does no rules at all.
    spec.host = "93.184.216.99";
    CHECK(judge_host(spec, lookup, pool, rules.get()) == HostVerdict::Allowed);
    spec.host = "93.184.216.34";
    CHECK(judge_host(spec, lookup, pool, nullptr) == HostVerdict::Allowed);

    // A name: refused when ANY answer is the server's own, with one lookup and one read.
    spec = spec_for(AuthScheme::None);
    reads->store(0);
    const auto answers = [&](std::vector<std::string> a) {
        return judge_host(spec, fake_lookup(net::ResolveStatus::kOk, std::move(a), lookups), pool,
                          rules.get());
    };
    CHECK(answers({"93.184.216.35", "93.184.216.34"}) == HostVerdict::Refused);
    CHECK(answers({"2606:4700::1111", "93.184.216.34"}) == HostVerdict::Refused);
    CHECK(answers({"93.184.216.35", "2606:4700::1111"}) == HostVerdict::Allowed);
    CHECK(reads->load() == 3);
    CHECK(lookups->load() == 3);

    // An address refused by its class is refused before the set is read.
    reads->store(0);
    CHECK(answers({"93.184.216.34", "10.0.0.1"}) == HostVerdict::Refused);
    CHECK(reads->load() == 0);
}

TEST_CASE("judge_host: a declared prefix only adds refusals",
          "[outbound_connection_admin][outbound_address_rules]") {
    const auto prefix = yuzu::server::oidc::egress::parse_nat64_prefix("2606:4700::/96");
    REQUIRE(prefix.has_value());
    const auto reads = std::make_shared<std::atomic<int>>(0);
    const auto pool = std::make_shared<net::ResolverPool>(kHostLookupPoolSize);
    const auto none =
        fake_lookup(net::ResolveStatus::kOk, {}, std::make_shared<std::atomic<int>>(0));
    const auto declared = own_rules({{"93.184.216.34"}}, reads, {*prefix});
    const auto undeclared = own_rules({{"93.184.216.34"}}, reads);
    auto spec = spec_for(AuthScheme::None);

    // 10.0.0.1, 169.254.169.254, 127.0.0.1 and the server's own 93.184.216.34 under the prefix.
    for (const char* host : {"2606:4700::a00:1", "2606:4700::a9fe:a9fe", "2606:4700::7f00:1",
                             "2606:4700::5db8:d822"}) {
        CAPTURE(host);
        spec.host = host;
        CHECK(judge_host(spec, none, pool, declared.get()) == HostVerdict::Refused);
        // The prefix is not recognised when nobody declared it.
        CHECK(judge_host(spec, none, pool, undeclared.get()) == HostVerdict::Allowed);
    }
    // A public IPv4 address under the prefix, and an address outside it, still pass.
    spec.host = "2606:4700::5db8:d899";
    CHECK(judge_host(spec, none, pool, declared.get()) == HostVerdict::Allowed);
    spec.host = "2606:4700:1::1111";
    CHECK(judge_host(spec, none, pool, declared.get()) == HostVerdict::Allowed);
}

TEST_CASE("judge_host: an own-address set that cannot be read is OwnAddressesUnknown",
          "[outbound_connection_admin][outbound_address_rules]") {
    const auto reads = std::make_shared<std::atomic<int>>(0);
    const auto pool = std::make_shared<net::ResolverPool>(kHostLookupPoolSize);
    const auto lookup = fake_lookup(net::ResolveStatus::kOk, {"93.184.216.35"},
                                    std::make_shared<std::atomic<int>>(0));
    const auto spec = spec_for(AuthScheme::None);

    CHECK(judge_host(spec, lookup, pool, own_rules(std::nullopt, reads).get()) ==
          HostVerdict::OwnAddressesUnknown);
    const AddressRules no_reader;
    CHECK(judge_host(spec, lookup, pool, &no_reader) == HostVerdict::OwnAddressesUnknown);

    // The same for the token host; a refused class is still Refused, with the set unread.
    auto oauth = oauth_spec();
    oauth.host = "93.184.216.99";
    oauth.oauth.token_host = "93.184.216.98";
    const auto broken = own_rules(std::nullopt, reads);
    CHECK(judge_token_host(oauth, lookup, pool, broken.get()) == HostVerdict::OwnAddressesUnknown);
    reads->store(0);
    oauth.oauth.token_host = "10.1.2.3";
    CHECK(judge_token_host(oauth, lookup, pool, broken.get()) == HostVerdict::Refused);
    CHECK(reads->load() == 0);
}

TEST_CASE("judge_token_host: this server's own address is refused",
          "[outbound_connection_admin][outbound_address_rules]") {
    const auto reads = std::make_shared<std::atomic<int>>(0);
    const auto pool = std::make_shared<net::ResolverPool>(kHostLookupPoolSize);
    const auto lookups = std::make_shared<std::atomic<int>>(0);
    const auto rules = own_rules({{"93.184.216.34"}}, reads);
    auto oauth = oauth_spec();
    // The connection host is the server's own address; the token host is not.
    oauth.host = "93.184.216.34";
    oauth.oauth.token_host = "93.184.216.99";
    const auto lookup = fake_lookup(net::ResolveStatus::kOk, {"93.184.216.35"}, lookups);
    CHECK(judge_token_host(oauth, lookup, pool, rules.get()) == HostVerdict::Allowed);
    CHECK(judge_host(oauth, lookup, pool, rules.get()) == HostVerdict::Refused);
    // The token host as a name that resolves to an own address.
    oauth.host = "93.184.216.99";
    oauth.oauth.token_host = "auth.example.com";
    CHECK(judge_token_host(oauth, fake_lookup(net::ResolveStatus::kOk, {"93.184.216.34"}, lookups),
                           pool, rules.get()) == HostVerdict::Refused);
    CHECK(lookups->load() == 1);
}
