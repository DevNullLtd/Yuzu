#pragma once

// Neutral fixtures shared by the outbound request tests (PR 1.5): one pack with a keyed mutation
// that takes a variable and a read that takes none, and a connection that allows both.

#include "outbound_connection.hpp"
#include "outbound_pack.hpp"
#include "outbound_request.hpp"

#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace yuzu::test {

namespace outbound = ::yuzu::server::outbound;

inline const char* request_pack_json() {
    return R"json({
  "pack_format": 1, "registry_version": 4, "name": "example_api", "version": 1,
  "evidence": {"receiver_dedup": {"source": "vendor_documentation",
      "reference": "Example API guide, section 4", "note": "One effect per key for 24 hours."}},
  "definitions": [
   {"id": "create_record", "effect": "mutation", "method": "post",
    "path_segments": ["api", "records"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": {"title": {"$var": "title"}},
    "guarantee": {"class": "receiver_dedup", "carrier": "header", "header": "Idempotency-Key",
                  "scope": "account", "same_key_diff": "refused", "window_seconds": 86400}},
   {"id": "ping", "effect": "read", "method": "get"}]
})json";
}

inline outbound::DefinitionCatalogue
request_catalogue(const std::string& json = request_pack_json()) {
    std::vector<outbound::Pack> packs;
    auto pack = outbound::parse_pack(json);
    if (!pack)
        throw std::runtime_error("fixture pack refused at " + pack.error().where);
    packs.push_back(std::move(*pack));
    return outbound::DefinitionCatalogue{std::move(packs)};
}

/// A connection that allows both definitions.
inline outbound::Connection request_connection(std::int64_t id = 7) {
    outbound::Connection c;
    c.id = id;
    c.spec.slug = "records";
    c.spec.host = "records.example.com";
    c.spec.path_prefix = "/a/b";
    c.spec.allowed = {{"example_api", "create_record"}, {"example_api", "ping"}};
    return c;
}

} // namespace yuzu::test
