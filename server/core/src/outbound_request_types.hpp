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

/// How many requests one connection holds in each queued state. Never carries a request, a
/// variable or a reference.
struct QueueDepth {
    std::int64_t pending = 0;
    std::int64_t sending = 0;
    std::int64_t retry_wait = 0;
    std::int64_t needs_resolution = 0;
    /// The part of `needs_resolution` whose check is open (its deadline is still ahead). It is
    /// counted in `needs_resolution` already, so `total()` does not add it again. A check that is
    /// being sent is `sending` and is not counted here, and a check past its deadline is held.
    std::int64_t checking = 0;
    [[nodiscard]] std::int64_t total() const noexcept {
        return pending + sending + retry_wait + needs_resolution;
    }
};

/// One connection's queued counts, as `count_by_connection` reads them. A connection with no
/// queued request has no row.
struct ConnectionQueueCounts {
    std::int64_t connection_id = 0;
    QueueDepth depth;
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

/// What one operator state change did (PR 1.9). `applied` is false when the guarded statement
/// matched no row (the request is not in the state, or has not the attempt number, the change
/// needs); `state_after` and `generation` then hold nothing meaningful and the caller reads the
/// request again to learn why. Never carries a variable, a reference or a note.
struct TransitionOutcome {
    bool applied = false;
    RequestState state_after = RequestState::Pending;
    std::int32_t generation = 1;
};

/// The columns an operator action needs to classify a request, read without parsing the rest of
/// the row, so a row the checked parser refuses can still be cancelled or abandoned.
struct RequestHead {
    RequestState state = RequestState::Pending;
    std::int32_t attempt_no = 0;
    std::int32_t generation = 1;
    std::optional<std::string> outcome_reason;
    bool audit_owed = false;      ///< the sender's outcome audit row for `attempt_no` is still owed
    bool check_open = false;      ///< a check of an unclear send is open (waiting or being sent)
    bool duplicate_found = false; ///< a check or a duplicate look found more than one record
};

/// One send attempt of a request, as evidence for an operator. Times are milliseconds since the
/// epoch, authored by the database. `result` and `settled_at_ms` are unset while the attempt has
/// no result (an ambiguous send whose claim was lost). Holds no vendor text, token or variable.
struct AttemptEvidence {
    std::int32_t attempt_no = 0;
    std::int64_t send_intent_at_ms = 0;
    std::optional<std::string> result;
    std::optional<std::int64_t> settled_at_ms;
    bool late_result = false; ///< the result arrived after the claim was lost
};

/// Requests held in `needs_resolution` for an operator now: how many, and how long the oldest has
/// waited by the database's clock (0 when none). A request whose check is open (its deadline is
/// still ahead) waits for the check, not for an operator: it is counted in `open_checks` and in
/// neither of the other two. A request whose check ran out (its deadline has passed and the sweep
/// has not ended it yet) is held, and waits from the deadline. Every request in the state is in
/// exactly one of the two groups. A check that is being sent is in state `sending` and is in none
/// of the three.
struct NeedsResolutionStats {
    std::int64_t count = 0;
    std::int64_t oldest_age_seconds = 0;
    std::int64_t open_checks = 0;
};

} // namespace yuzu::server::outbound
