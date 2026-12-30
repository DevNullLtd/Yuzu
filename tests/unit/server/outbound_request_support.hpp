#pragma once

// Neutral fixtures shared by the outbound request tests (PR 1.5): one pack with a keyed mutation
// that takes a variable and a read that takes none, and a connection that allows both.

#include "outbound_connection.hpp"
#include "outbound_pack.hpp"
#include "outbound_request.hpp"
#include "outbound_request_read_scope.hpp"
#include "outbound_request_types.hpp"

#include <catch2/catch_tostring.hpp>

#include <expected>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Catch {
/// A digest prints as hex, so a failed comparison is readable text and not raw bytes.
template <> struct StringMaker<::yuzu::server::outbound::Sha256Digest> {
    static std::string convert(const ::yuzu::server::outbound::Sha256Digest& digest) {
        return ::yuzu::server::outbound::to_hex(digest);
    }
};
} // namespace Catch

namespace yuzu::test {

namespace outbound = ::yuzu::server::outbound;

inline const char* request_pack_json() {
    return R"json({
  "pack_format": 1, "registry_version": 6, "name": "example_api", "version": 1,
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

/// The refusal of `result`, or kCount when it holds a value: a check on it fails, where
/// `result.error()` of a value would abort the test run.
template <class T>
inline outbound::RequestError error_of(const std::expected<T, outbound::RequestError>& result) {
    return result ? outbound::RequestError::kCount : result.error();
}

/// Cancels the request with the state and attempt number it holds now: it reads the head, then
/// cancels with what it read, as the resolution service does. For a test that only wants "cancel
/// this now". A test of the store's own refusals (BadId, an unknown id, a closed store) calls the
/// three-argument cancel directly. Any head_of error is the answer.
template <class Store>
inline std::expected<outbound::TransitionOutcome, outbound::RequestError>
cancel_now(Store& store, std::string_view id) {
    const auto head = store.head_of(id, outbound::RequestReadScope::all());
    if (!head)
        return std::unexpected(head.error());
    return store.cancel(id, head->state, head->attempt_no);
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
