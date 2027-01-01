#include "outbound_connection_health.hpp"

#include <unordered_map>
#include <utility>

namespace yuzu::server::outbound {
namespace {

using json = nlohmann::json;

std::string_view circuit_state_name(CircuitState state) noexcept {
    switch (state) {
    case CircuitState::Closed:
        return "closed";
    case CircuitState::Open:
        return "open";
    case CircuitState::HalfOpen:
        return "half_open";
    }
    return "closed";
}

std::int64_t queue_total(const QueueDepth& q) noexcept {
    return q.pending + q.sending + q.retry_wait + q.needs_resolution;
}

Health derive(const ConnectionHealth& c, bool circuit_known) noexcept {
    if (c.paused) {
        return Health::Paused;
    }
    if (c.circuit.known && c.circuit.state == CircuitState::Open) {
        return Health::CircuitOpen;
    }
    if (c.circuit.known && c.circuit.state == CircuitState::HalfOpen) {
        return Health::CircuitHalfOpen;
    }
    // A request whose check is open waits for the sender, not for an operator: it does not make the
    // connection read as held. `checking` is a part of `needs_resolution`.
    if (c.queue.needs_resolution - c.queue.checking > 0) {
        return Health::NeedsResolution;
    }
    if (!circuit_known) {
        return Health::Unknown;
    }
    return Health::Ok;
}

} // namespace

HealthReport build_health(std::span<const Connection> connections,
                          std::span<const ConnectionQueueCounts> counts, bool circuit_known,
                          std::span<const CircuitSnapshotRow> snapshot) {
    std::unordered_map<std::int64_t, QueueDepth> depth;
    for (const auto& row : counts) {
        QueueDepth& d = depth[row.connection_id];
        d.pending += row.depth.pending;
        d.sending += row.depth.sending;
        d.retry_wait += row.depth.retry_wait;
        d.needs_resolution += row.depth.needs_resolution;
        d.checking += row.depth.checking;
    }
    std::unordered_map<std::int64_t, const CircuitSnapshotRow*> circuit;
    if (circuit_known) {
        for (const auto& row : snapshot) {
            circuit.try_emplace(row.connection_id, &row);
        }
    }

    HealthReport report;
    report.circuit_known = circuit_known;
    report.connections.reserve(connections.size());
    for (const Connection& c : connections) {
        ConnectionHealth h;
        h.id = c.id;
        h.slug = c.spec.slug;
        h.origin = "https://" + c.host_port();
        h.auth_scheme = std::string{name(c.spec.auth)};
        h.paused = c.paused;
        h.quota_group = c.spec.quota_group;
        if (const auto found = depth.find(c.id); found != depth.end()) {
            h.queue = found->second;
        }
        if (circuit_known) {
            h.circuit.known = true;
            if (const auto found = circuit.find(c.id); found != circuit.end()) {
                h.circuit.state = found->second->state;
                h.circuit.failures = found->second->failures;
                h.circuit.retry_in = found->second->retry_in;
            }
        }
        h.health = derive(h, circuit_known);
        report.connections.push_back(std::move(h));
    }
    return report;
}

json health_json(const HealthReport& report) {
    json list = json::array();
    for (const ConnectionHealth& c : report.connections) {
        json circuit;
        if (c.circuit.known) {
            circuit = json{{"state", std::string{circuit_state_name(c.circuit.state)}},
                           {"failures", c.circuit.failures},
                           {"retry_in_seconds", c.circuit.retry_in.count()}};
        } else {
            circuit = json{{"state", "unavailable"}};
        }
        list.push_back(json{{"id", c.id},
                            {"slug", c.slug},
                            {"origin", c.origin},
                            {"auth_scheme", c.auth_scheme},
                            {"paused", c.paused},
                            {"quota_group", c.quota_group},
                            {"queue", json{{"pending", c.queue.pending},
                                           {"sending", c.queue.sending},
                                           {"retry_wait", c.queue.retry_wait},
                                           {"needs_resolution", c.queue.needs_resolution},
                                           {"total", queue_total(c.queue)}}},
                            {"circuit", std::move(circuit)},
                            {"health", std::string{health_name(c.health)}}});
    }
    return json{{"connections", std::move(list)},
                {"total", report.connections.size()},
                {"circuit_known", report.circuit_known}};
}

} // namespace yuzu::server::outbound
