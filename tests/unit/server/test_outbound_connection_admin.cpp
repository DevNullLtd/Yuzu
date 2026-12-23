/**
 * test_outbound_connection_admin.cpp -- PR 1.4: the shared pieces of outbound connection
 * administration (outbound_connection_admin.hpp): body reading, refusal mapping, views, the
 * destination check through the lookup seam, and audit detail. No database.
 */
#include "outbound_connection_admin.hpp"

#include "outbound_connection_support.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <atomic>
#include <cstddef>
#include <memory>
#include <string>
#include <vector>

using namespace yuzu::server::outbound;
using yuzu::test::spec_for;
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
        case E::Changed:
            status = 409;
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
    CHECK(refusal_of(E::DbError).remediation.find("read the connection") != std::string_view::npos);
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
    CHECK(judge_host(spec, lookup, pool) == HostVerdict::Allowed);
    spec.host = "10.1.2.3";
    CHECK(judge_host(spec, lookup, pool) == HostVerdict::Refused);
    spec.host = "2606:4700::1111";
    CHECK(judge_host(spec, lookup, pool) == HostVerdict::Allowed);
    spec.host = "::1";
    CHECK(judge_host(spec, lookup, pool) == HostVerdict::Refused);
    CHECK(calls->load() == 0);
}

TEST_CASE("judge_host: a name is refused unless every answer is public",
          "[outbound_connection_admin]") {
    const auto verdict = [](net::ResolveStatus status, std::vector<std::string> addresses) {
        auto calls = std::make_shared<std::atomic<int>>(0);
        const auto pool = std::make_shared<net::ResolverPool>(kHostLookupPoolSize);
        const auto out = judge_host(spec_for(AuthScheme::None),
                                    fake_lookup(status, std::move(addresses), calls), pool);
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
                     fake_lookup(net::ResolveStatus::kOk, {"93.184.216.34"}, calls),
                     pool) == HostVerdict::Busy);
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
        {"has_credential", true},
        {"paused", true},
        {"revision", 3},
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
