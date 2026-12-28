#pragma once

/// @file outbound_connection_health.hpp
/// The per-connection health view of the outbound engine: one row per connection with its paused
/// flag, its queued counts by state, its circuit-breaker state and a single derived health word.
/// The REST read, the MCP read and the Integrations panel all take their figures from
/// `build_health` and `health_json`, so the three cannot disagree.
///
/// Pure: no store, no HTTP, no transport, no clock and no log. The caller reads the connections,
/// the queued counts and the breaker snapshot and hands them in. A connection holds no secret and
/// the view carries none: no credential field, no key reference, no path prefix.
///
/// Health rule, first match wins: `paused`; `circuit_open`; `circuit_half_open`;
/// `needs_resolution` (at least one request is held for an operator: a request in
/// `needs_resolution` whose check is open is waiting for the sender and does not count, so the
/// word reads `needs_resolution` only when the count of `needs_resolution` less the count of
/// `checking` is above zero); `unknown` when the breaker
/// state is not known on the answering replica; otherwise `ok`. A paused connection, and a held
/// request, come from stored data and are right on any replica. The breaker lives in the leader's
/// memory, so a replica that is not the leader says `unknown` rather than `ok`.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "outbound_circuit_breaker.hpp"
#include "outbound_connection.hpp"
#include "outbound_request_types.hpp"

namespace yuzu::server::outbound {

/// The derived word. The names are closed and lower case (`health_name`).
enum class Health : std::uint8_t {
    Ok,
    Paused,
    CircuitOpen,
    CircuitHalfOpen,
    NeedsResolution,
    Unknown
};

/// What the breaker says about one connection. `known` is false on a replica that is not the
/// leader; the other members then hold nothing meaningful.
struct CircuitView {
    bool known = false;
    CircuitState state = CircuitState::Closed;
    std::size_t failures = 0;
    std::chrono::seconds retry_in{0};
};

struct ConnectionHealth {
    std::int64_t id = 0;
    std::string slug;
    std::string origin; ///< `https://host:port`, no path
    /// The scheme's name only (`none`, `basic`, `bearer_static`, `api_key_header`): never a
    /// credential, a key reference or a header value.
    std::string auth_scheme;
    bool paused = false;
    std::string quota_group;
    QueueDepth queue;
    CircuitView circuit;
    Health health = Health::Unknown;
};

struct HealthReport {
    std::vector<ConnectionHealth> connections; ///< in the order the connections were given
    /// True when the breaker figures are the leader's. False: every `circuit` is unknown.
    bool circuit_known = false;
};

/// Builds the report. One row per connection, in input order. The counts of a connection id that
/// is not in `connections` are ignored; a connection with no count row has all four counts 0
/// (the store lists only connections that hold a queued request); several count rows of one
/// connection are added up (`checking` too). `circuit_known` false means the breaker figures are not the
/// replica's to give: `snapshot` is then not read. With it true, a connection absent from
/// `snapshot` has a closed circuit with no failures.
[[nodiscard]] HealthReport build_health(std::span<const Connection> connections,
                                        std::span<const ConnectionQueueCounts> counts,
                                        bool circuit_known,
                                        std::span<const CircuitSnapshotRow> snapshot);

/// The body the REST and MCP reads answer (the REST route wraps it in `data`):
/// `{connections: [{id, slug, origin, auth_scheme, paused, quota_group, queue: {pending, sending,
/// retry_wait, needs_resolution, total}, circuit: {state, failures, retry_in_seconds} | {state:
/// "unavailable"}, health}], total, circuit_known}`. The key set is closed; `needs_resolution`
/// counts every request in that state, the ones whose check is open included, and `checking` is not
/// a key of this body.
[[nodiscard]] nlohmann::json health_json(const HealthReport& report);

[[nodiscard]] constexpr std::string_view health_name(Health health) noexcept {
    switch (health) {
    case Health::Ok:
        return "ok";
    case Health::Paused:
        return "paused";
    case Health::CircuitOpen:
        return "circuit_open";
    case Health::CircuitHalfOpen:
        return "circuit_half_open";
    case Health::NeedsResolution:
        return "needs_resolution";
    case Health::Unknown:
        return "unknown";
    }
    return "unknown";
}

/// The shared read: the connections, their counts and the breaker, or why it could not be read.
/// A count that cannot be read fails the whole read; no connection shows a zero it did not read.
using HealthFn = std::function<std::expected<HealthReport, ConnectionError>()>;

} // namespace yuzu::server::outbound
