#pragma once

/// @file outbound_request_types.hpp
/// The store-free row types of the outbound request store: page caps, the list filter, cursor and
/// page, and the caller-key hit. They live here so that the MCP tool files and the submit surfaces
/// can name them without reaching the store header. outbound_request_store.hpp includes this file.
/// `encode_list_cursor` and `parse_list_cursor` are defined in outbound_request_store.cpp.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "outbound_request.hpp"

namespace yuzu::server::outbound {

/// Most requests one list_by_state or expire_due call returns.
inline constexpr std::size_t kMaxRequestPage = 1000;
/// Most requests one `list` call returns (the REST and MCP page cap).
inline constexpr std::size_t kMaxListPage = 100;

/// What `list` may filter on. An unset field filters nothing.
struct ListFilter {
    std::optional<RequestState> state;
    std::optional<std::int64_t> connection_id;
};

/// Where the next page of `list` starts: the last row returned, by creation time in milliseconds
/// (the database's, truncated) and id. The order of `list` is newest first on (created_at_ms, id).
struct ListCursor {
    std::int64_t created_at_ms = 0;
    std::string id; ///< uuid text
};

/// One page of `list`. `next` is set only when more rows follow. Rows never hold variables.
struct ListPage {
    std::vector<RequestRecord> rows;
    std::optional<ListCursor> next;
};

/// `<created_at_ms>.<id>`: digits, a dot, a lower-case uuid. Opaque to callers.
[[nodiscard]] std::string encode_list_cursor(const ListCursor& cursor);
/// The strict inverse of encode_list_cursor; nullopt for anything else (no sign, no leading zero
/// except "0", no upper-case, no extra bytes). A caller answers a cursor it cannot parse as a bad
/// request, never as the first page.
[[nodiscard]] std::optional<ListCursor> parse_list_cursor(std::string_view text);

/// The first request stored under a caller key (see find_by_key).
struct KeyHit {
    std::string id;
    RequestState state = RequestState::Pending;
    std::string payload_digest_hex;
};

} // namespace yuzu::server::outbound
