#pragma once

// Neutral fixtures shared by the outbound connection tests (pure and Postgres).

#include "outbound_connection.hpp"
#include "outbound_pack.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::test {

namespace outbound = ::yuzu::server::outbound;

/// A pack with a read that declares the header X-Tenant, a keyed mutation whose carrier header is
/// Idempotency-Key, and a read with no header.
inline std::string connection_pack_json(std::string_view name) {
    return std::string{R"json({"pack_format":1,"registry_version":5,"name":")json"} +
           std::string{name} + R"json(","version":1,
  "evidence":{"receiver_dedup":{"source":"vendor_documentation","reference":"guide 4",
      "note":"One effect per key."}},
  "definitions":[
   {"id":"get_record","effect":"read","method":"get","path_segments":["api","records"],
    "headers":[{"name":"X-Tenant","value":["t"]}]},
   {"id":"create_record","effect":"mutation","method":"post","path_segments":["api","records"],
    "guarantee":{"class":"receiver_dedup","carrier":"header","header":"Idempotency-Key",
                 "scope":"account","same_key_diff":"refused","window_seconds":60}},
   {"id":"ping","effect":"read","method":"get"}]})json";
}

/// Packs `example_api` and `other_api`, plus `bulk_api` pairs `bulk_0` .. `bulk_4` of 64 reads.
inline outbound::DefinitionCatalogue connection_catalogue() {
    std::vector<outbound::Pack> packs;
    const auto add = [&](const std::string& json) {
        auto pack = outbound::parse_pack(json);
        if (!pack)
            throw std::runtime_error("fixture pack refused at " + pack.error().where);
        packs.push_back(std::move(*pack));
    };
    add(connection_pack_json("example_api"));
    add(connection_pack_json("other_api"));
    for (int p = 0; p < 5; ++p) {
        std::string json = R"json({"pack_format":1,"registry_version":5,"name":"bulk_)json" +
                           std::to_string(p) + R"json(","version":1,"definitions":[)json";
        for (int i = 0; i < 64; ++i)
            json += std::string{i ? "," : ""} + R"json({"id":"d)json" + std::to_string(i) +
                    R"json(","effect":"read","method":"get"})json";
        add(json + "]}");
    }
    return outbound::DefinitionCatalogue{std::move(packs)};
}

/// The first `n` definitions of the bulk packs.
inline std::vector<outbound::DefinitionRef> bulk_refs(std::size_t n) {
    std::vector<outbound::DefinitionRef> out;
    for (std::size_t i = 0; i < n; ++i)
        out.push_back({"bulk_" + std::to_string(i / 64), "d" + std::to_string(i % 64)});
    return out;
}

inline std::span<const std::uint8_t> as_bytes(std::string_view s) {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}

/// The token endpoint of a valid oauth2_client_credentials connection: client authentication
/// `basic`, no scope, no extra fields.
inline outbound::OAuthSettings oauth_settings() {
    outbound::OAuthSettings oauth;
    oauth.token_host = "login.example.com";
    oauth.token_port = 443;
    oauth.token_path = "/oauth/token";
    oauth.client_auth = outbound::OAuthClientAuth::Basic;
    return oauth;
}

/// A valid spec of each scheme; `none` for the default. oauth2_client_credentials carries
/// oauth_settings() and needs a client id as the credential user.
inline outbound::ConnectionSpec spec_for(outbound::AuthScheme auth, std::string slug = "records") {
    outbound::ConnectionSpec spec;
    spec.slug = std::move(slug);
    spec.host = "records.example.com";
    spec.path_prefix = "/a/b";
    spec.auth = auth;
    if (auth == outbound::AuthScheme::ApiKeyHeader)
        spec.api_key_header = "X-Service-Key";
    if (auth == outbound::AuthScheme::OAuth2ClientCredentials)
        spec.oauth = oauth_settings();
    spec.allowed = {{"example_api", "create_record"}, {"example_api", "get_record"}};
    return spec;
}

} // namespace yuzu::test
