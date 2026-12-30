/**
 * test_outbound_connection_health.cpp -- PR 2.7 (outbound REST engine): the per-connection health
 * view (outbound_connection_health.hpp). Pure: connections, counts and a breaker snapshot are
 * built in memory. No database, no breaker instance, no clock.
 */
#include "outbound_connection_health.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

using namespace yuzu::server::outbound;
using namespace std::chrono_literals;

namespace {

Connection conn(std::int64_t id, std::string slug, bool paused = false, std::string group = {}) {
    Connection c;
    c.id = id;
    c.spec.slug = std::move(slug);
    c.spec.host = "api.example.com";
    c.spec.port = 443;
    c.spec.path_prefix = "/tenant/secretprefix";
    c.spec.auth = AuthScheme::ApiKeyHeader;
    c.spec.api_key_header = "X-Hidden-Key-Header";
    c.spec.quota_group = std::move(group);
    c.paused = paused;
    return c;
}

ConnectionQueueCounts counts(std::int64_t id, std::int64_t pending, std::int64_t sending,
                             std::int64_t retry_wait, std::int64_t held) {
    ConnectionQueueCounts row;
    row.connection_id = id;
    row.depth.pending = pending;
    row.depth.sending = sending;
    row.depth.retry_wait = retry_wait;
    row.depth.needs_resolution = held;
    return row;
}

CircuitSnapshotRow circuit_row(std::int64_t id, CircuitState state, std::size_t failures = 0,
                               std::chrono::seconds retry_in = 0s) {
    CircuitSnapshotRow row;
    row.connection_id = id;
    row.state = state;
    row.failures = failures;
    row.trips = state == CircuitState::Closed ? 0 : 1;
    row.retry_in = retry_in;
    return row;
}

/// The health of connection 1 for a given paused flag, held count and breaker row. `row` unset
/// means the breaker lists nothing for it.
Health health_of(bool paused, std::int64_t held, bool known,
                 std::optional<CircuitSnapshotRow> row = std::nullopt) {
    const std::vector<Connection> cs{conn(1, "one", paused)};
    const std::vector<ConnectionQueueCounts> qs{counts(1, 0, 0, 0, held)};
    std::vector<CircuitSnapshotRow> snap;
    if (row)
        snap.push_back(*row);
    const auto report = build_health(cs, qs, known, snap);
    REQUIRE(report.connections.size() == 1);
    return report.connections[0].health;
}

std::set<std::string> keys(const nlohmann::json& j) {
    std::set<std::string> out;
    for (auto it = j.begin(); it != j.end(); ++it)
        out.insert(it.key());
    return out;
}

} // namespace

static_assert(health_name(Health::Ok) == "ok");
static_assert(health_name(Health::Paused) == "paused");
static_assert(health_name(Health::CircuitOpen) == "circuit_open");
static_assert(health_name(Health::CircuitHalfOpen) == "circuit_half_open");
static_assert(health_name(Health::NeedsResolution) == "needs_resolution");
static_assert(health_name(Health::Unknown) == "unknown");
static_assert(
    std::is_same_v<HealthFn, std::function<std::expected<HealthReport, ConnectionError>()>>);

// ---- the health rule ---------------------------------------------------------------------------

TEST_CASE("health: paused beats every other state", "[outbound_health]") {
    const auto open = circuit_row(1, CircuitState::Open, 5, 20s);
    CHECK(health_of(true, 0, true) == Health::Paused);
    CHECK(health_of(true, 3, true, open) == Health::Paused);
    CHECK(health_of(true, 3, true, circuit_row(1, CircuitState::HalfOpen, 5)) == Health::Paused);
    // A pause is stored data: it is right on a replica that does not know the breaker.
    CHECK(health_of(true, 0, false) == Health::Paused);
    CHECK(health_of(true, 2, false, open) == Health::Paused);
}

TEST_CASE("health: an open circuit beats a held request, a half-open one does too",
          "[outbound_health]") {
    CHECK(health_of(false, 4, true, circuit_row(1, CircuitState::Open, 5, 9s)) ==
          Health::CircuitOpen);
    CHECK(health_of(false, 0, true, circuit_row(1, CircuitState::Open, 5, 9s)) ==
          Health::CircuitOpen);
    CHECK(health_of(false, 4, true, circuit_row(1, CircuitState::HalfOpen, 5)) ==
          Health::CircuitHalfOpen);
    CHECK(health_of(false, 0, true, circuit_row(1, CircuitState::HalfOpen, 5)) ==
          Health::CircuitHalfOpen);
}

TEST_CASE("health: a held request beats ok", "[outbound_health]") {
    CHECK(health_of(false, 1, true) == Health::NeedsResolution);
    CHECK(health_of(false, 1, true, circuit_row(1, CircuitState::Closed, 2)) ==
          Health::NeedsResolution);
    // Held requests are stored data too: right without the breaker.
    CHECK(health_of(false, 1, false) == Health::NeedsResolution);
}

TEST_CASE("health: requests whose check is open are not held, and a held one beside them is",
          "[outbound_health]") {
    const auto health_with = [](std::int64_t needs_resolution, std::int64_t checking, bool known) {
        const std::vector<Connection> cs{conn(1, "one")};
        auto row = counts(1, 0, 0, 0, needs_resolution);
        row.depth.checking = checking;
        const std::vector<ConnectionQueueCounts> qs{row};
        const auto report = build_health(cs, qs, known, {});
        REQUIRE(report.connections.size() == 1);
        return report.connections[0];
    };
    // Every request in needs_resolution waits for the sender's check: nothing is held.
    CHECK(health_with(3, 3, true).health == Health::Ok);
    CHECK(health_with(3, 3, false).health == Health::Unknown);
    // One of them waits for an operator.
    CHECK(health_with(3, 2, true).health == Health::NeedsResolution);
    CHECK(health_with(1, 0, true).health == Health::NeedsResolution);
    // The count of needs_resolution keeps every request in that state, checks included.
    const auto c = health_with(3, 2, true);
    CHECK(c.queue.needs_resolution == 3);
    CHECK(c.queue.checking == 2);
    // `checking` is a part of needs_resolution: the total does not count it again.
    CHECK(c.queue.total() == 3);
    // A pause and an open circuit still come first.
    const std::vector<Connection> paused{conn(1, "one", true)};
    auto row = counts(1, 0, 0, 0, 3);
    row.depth.checking = 3;
    CHECK(build_health(paused, std::vector<ConnectionQueueCounts>{row}, true, {})
              .connections[0]
              .health == Health::Paused);
}

TEST_CASE("health: the checking counts of several count rows of one connection are added up",
          "[outbound_health]") {
    const std::vector<Connection> cs{conn(1, "one")};
    auto a = counts(1, 0, 0, 0, 2);
    a.depth.checking = 1;
    auto b = counts(1, 0, 0, 0, 5);
    b.depth.checking = 4;
    const auto report = build_health(cs, std::vector<ConnectionQueueCounts>{a, b}, true, {});
    REQUIRE(report.connections.size() == 1);
    CHECK(report.connections[0].queue.needs_resolution == 7);
    CHECK(report.connections[0].queue.checking == 5);
}

TEST_CASE("health_json: the key set of the queue is the same with a check open",
          "[outbound_health]") {
    const std::vector<Connection> cs{conn(1, "one")};
    auto row = counts(1, 0, 0, 0, 3);
    row.depth.checking = 2;
    const auto j = health_json(build_health(cs, std::vector<ConnectionQueueCounts>{row}, true, {}));
    REQUIRE(j.contains("connections"));
    REQUIRE(j["connections"].size() == 1);
    const auto& queue = j["connections"][0]["queue"];
    CHECK(keys(queue) ==
          std::set<std::string>{"pending", "sending", "retry_wait", "needs_resolution", "total"});
    CHECK(queue["needs_resolution"] == 3);
    CHECK(queue["total"] == 3);
    CHECK(j["connections"][0]["health"] == "needs_resolution");
}

TEST_CASE("health: ok needs the breaker to be known", "[outbound_health]") {
    CHECK(health_of(false, 0, true) == Health::Ok);
    // A failure run short of the threshold is still ok.
    CHECK(health_of(false, 0, true, circuit_row(1, CircuitState::Closed, 4)) == Health::Ok);
    CHECK(health_of(false, 0, false) == Health::Unknown);
}

TEST_CASE("health: a breaker row is not read when the breaker is not known", "[outbound_health]") {
    // A caller that is not the leader must not be able to show a circuit it does not hold, even
    // if it hands in rows.
    const auto open = circuit_row(1, CircuitState::Open, 5, 20s);
    CHECK(health_of(false, 0, false, open) == Health::Unknown);
    const std::vector<Connection> cs{conn(1, "one")};
    const std::vector<CircuitSnapshotRow> snap{open};
    const auto report = build_health(cs, {}, false, snap);
    REQUIRE(report.connections.size() == 1);
    CHECK_FALSE(report.circuit_known);
    CHECK_FALSE(report.connections[0].circuit.known);
    CHECK(report.connections[0].circuit.failures == 0);
    CHECK(report.connections[0].circuit.retry_in == 0s);
}

// ---- the figures -------------------------------------------------------------------------------

TEST_CASE("health: a known breaker with no row is closed with no failures", "[outbound_health]") {
    const std::vector<Connection> cs{conn(1, "one")};
    const auto report = build_health(cs, {}, true, {});
    REQUIRE(report.connections.size() == 1);
    CHECK(report.circuit_known);
    const auto& c = report.connections[0];
    CHECK(c.circuit.known);
    CHECK(c.circuit.state == CircuitState::Closed);
    CHECK(c.circuit.failures == 0);
    CHECK(c.circuit.retry_in == 0s);
    CHECK(c.health == Health::Ok);
}

TEST_CASE("health: the breaker row is copied to its own connection only", "[outbound_health]") {
    const std::vector<Connection> cs{conn(1, "one"), conn(2, "two"), conn(3, "three")};
    const std::vector<CircuitSnapshotRow> snap{circuit_row(2, CircuitState::Open, 5, 17s),
                                               circuit_row(3, CircuitState::Closed, 3),
                                               circuit_row(99, CircuitState::Open, 5, 4s)};
    const auto report = build_health(cs, {}, true, snap);
    REQUIRE(report.connections.size() == 3);
    CHECK(report.connections[0].circuit.state == CircuitState::Closed);
    CHECK(report.connections[0].circuit.failures == 0);
    CHECK(report.connections[1].circuit.state == CircuitState::Open);
    CHECK(report.connections[1].circuit.failures == 5);
    CHECK(report.connections[1].circuit.retry_in == 17s);
    CHECK(report.connections[1].health == Health::CircuitOpen);
    CHECK(report.connections[2].circuit.state == CircuitState::Closed);
    CHECK(report.connections[2].circuit.failures == 3);
    CHECK(report.connections[2].health == Health::Ok);
}

TEST_CASE("health: the counts go to their own connection", "[outbound_health]") {
    const std::vector<Connection> cs{conn(1, "one"), conn(2, "two"), conn(3, "three")};
    const std::vector<ConnectionQueueCounts> qs{counts(2, 5, 4, 3, 2), counts(1, 1, 0, 0, 0)};
    const auto report = build_health(cs, qs, true, {});
    REQUIRE(report.connections.size() == 3);
    CHECK(report.connections[0].queue.pending == 1);
    CHECK(report.connections[0].queue.sending == 0);
    CHECK(report.connections[0].queue.total() == 1);
    CHECK(report.connections[1].queue.pending == 5);
    CHECK(report.connections[1].queue.sending == 4);
    CHECK(report.connections[1].queue.retry_wait == 3);
    CHECK(report.connections[1].queue.needs_resolution == 2);
    CHECK(report.connections[1].queue.total() == 14);
    // No count row: four zeros.
    CHECK(report.connections[2].queue.total() == 0);
}

TEST_CASE("health: a count for a connection that is not listed is ignored", "[outbound_health]") {
    const std::vector<Connection> cs{conn(1, "one")};
    const std::vector<ConnectionQueueCounts> qs{counts(7, 9, 9, 9, 9), counts(1, 2, 0, 0, 0)};
    const auto report = build_health(cs, qs, true, {});
    REQUIRE(report.connections.size() == 1);
    CHECK(report.connections[0].queue.pending == 2);
    CHECK(report.connections[0].queue.needs_resolution == 0);
    CHECK(report.connections[0].health == Health::Ok);
}

TEST_CASE("health: several count rows of one connection are added up", "[outbound_health]") {
    const std::vector<Connection> cs{conn(1, "one")};
    const std::vector<ConnectionQueueCounts> qs{counts(1, 1, 2, 3, 0), counts(1, 10, 20, 30, 4)};
    const auto report = build_health(cs, qs, true, {});
    REQUIRE(report.connections.size() == 1);
    CHECK(report.connections[0].queue.pending == 11);
    CHECK(report.connections[0].queue.sending == 22);
    CHECK(report.connections[0].queue.retry_wait == 33);
    CHECK(report.connections[0].queue.needs_resolution == 4);
}

TEST_CASE("health: one row per connection in the order given, with its stored fields",
          "[outbound_health]") {
    const std::vector<Connection> cs{conn(30, "zeta", false, "grp_a"), conn(10, "alpha", true),
                                     conn(20, "mid")};
    const auto report = build_health(cs, {}, true, {});
    REQUIRE(report.connections.size() == 3);
    CHECK(report.connections[0].id == 30);
    CHECK(report.connections[0].slug == "zeta");
    CHECK(report.connections[0].quota_group == "grp_a");
    CHECK_FALSE(report.connections[0].paused);
    CHECK(report.connections[1].id == 10);
    CHECK(report.connections[1].slug == "alpha");
    CHECK(report.connections[1].paused);
    CHECK(report.connections[1].quota_group.empty());
    CHECK(report.connections[2].id == 20);
}

TEST_CASE("health: no connections is an empty report that keeps the breaker flag",
          "[outbound_health]") {
    const std::vector<ConnectionQueueCounts> qs{counts(1, 1, 1, 1, 1)};
    const auto known = build_health({}, qs, true, {});
    CHECK(known.connections.empty());
    CHECK(known.circuit_known);
    const auto unknown = build_health({}, {}, false, {});
    CHECK(unknown.connections.empty());
    CHECK_FALSE(unknown.circuit_known);
}

TEST_CASE("health: the origin is the scheme, host and port and nothing else", "[outbound_health]") {
    Connection plain = conn(1, "one");
    Connection other_port = conn(2, "two");
    other_port.spec.port = 8443;
    Connection v6 = conn(3, "three");
    v6.spec.host = "2001:db8::1";
    const std::vector<Connection> cs{plain, other_port, v6};
    const auto report = build_health(cs, {}, true, {});
    REQUIRE(report.connections.size() == 3);
    CHECK(report.connections[0].origin == "https://api.example.com:443");
    CHECK(report.connections[1].origin == "https://api.example.com:8443");
    CHECK(report.connections[2].origin == "https://[2001:db8::1]:443");
    for (const auto& c : report.connections) {
        CHECK(c.origin.find("secretprefix") == std::string::npos);
        CHECK(c.origin.find("tenant") == std::string::npos);
    }
}

TEST_CASE("health: the auth scheme is its name and nothing of the credential",
          "[outbound_health]") {
    Connection none = conn(1, "one");
    none.spec.auth = AuthScheme::None;
    Connection basic = conn(2, "two");
    basic.spec.auth = AuthScheme::Basic;
    Connection bearer = conn(3, "three");
    bearer.spec.auth = AuthScheme::BearerStatic;
    Connection key = conn(4, "four");
    const std::vector<Connection> cs{none, basic, bearer, key};
    const auto report = build_health(cs, {}, true, {});
    REQUIRE(report.connections.size() == 4);
    CHECK(report.connections[0].auth_scheme == "none");
    CHECK(report.connections[1].auth_scheme == "basic");
    CHECK(report.connections[2].auth_scheme == "bearer_static");
    CHECK(report.connections[3].auth_scheme == "api_key_header");
    // The key header's own name is not the scheme name and is never carried.
    for (const auto& c : report.connections)
        CHECK(c.auth_scheme.find("X-Hidden-Key-Header") == std::string::npos);
}

TEST_CASE("health: the queue total is the sum of the four queued states", "[outbound_health]") {
    QueueDepth d;
    CHECK(d.total() == 0);
    d.pending = 1;
    d.sending = 20;
    d.retry_wait = 300;
    d.needs_resolution = 4000;
    CHECK(d.total() == 4321);
}

// ---- the JSON ----------------------------------------------------------------------------------

TEST_CASE("health_json: the key set is closed and carries no credential or path",
          "[outbound_health]") {
    const std::vector<Connection> cs{conn(1, "one", false, "grp_a")};
    const std::vector<ConnectionQueueCounts> qs{counts(1, 1, 2, 3, 4)};
    const std::vector<CircuitSnapshotRow> snap{circuit_row(1, CircuitState::Open, 5, 12s)};
    const auto j = health_json(build_health(cs, qs, true, snap));

    CHECK(keys(j) == std::set<std::string>{"circuit_known", "connections", "total"});
    CHECK(j["total"] == 1);
    CHECK(j["circuit_known"] == true);
    REQUIRE(j["connections"].is_array());
    REQUIRE(j["connections"].size() == 1);
    const auto& c = j["connections"][0];
    CHECK(keys(c) == std::set<std::string>{"auth_scheme", "circuit", "health", "id", "origin",
                                           "paused", "queue", "quota_group", "slug"});
    CHECK(c["id"] == 1);
    CHECK(c["slug"] == "one");
    CHECK(c["origin"] == "https://api.example.com:443");
    CHECK(c["auth_scheme"] == "api_key_header");
    CHECK(c["paused"] == false);
    CHECK(c["quota_group"] == "grp_a");
    CHECK(c["health"] == "circuit_open");
    CHECK(keys(c["queue"]) ==
          std::set<std::string>{"needs_resolution", "pending", "retry_wait", "sending", "total"});
    CHECK(c["queue"]["pending"] == 1);
    CHECK(c["queue"]["sending"] == 2);
    CHECK(c["queue"]["retry_wait"] == 3);
    CHECK(c["queue"]["needs_resolution"] == 4);
    CHECK(c["queue"]["total"] == 10);
    CHECK(keys(c["circuit"]) == std::set<std::string>{"failures", "retry_in_seconds", "state"});
    CHECK(c["circuit"]["state"] == "open");
    CHECK(c["circuit"]["failures"] == 5);
    CHECK(c["circuit"]["retry_in_seconds"] == 12);

    const std::string text = j.dump();
    CHECK(text.find("secretprefix") == std::string::npos);
    CHECK(text.find("X-Hidden-Key-Header") == std::string::npos);
    CHECK(text.find("credential") == std::string::npos);
}

TEST_CASE("health_json: the circuit state names are closed", "[outbound_health]") {
    const std::vector<Connection> cs{conn(1, "one"), conn(2, "two"), conn(3, "three")};
    const std::vector<CircuitSnapshotRow> snap{circuit_row(1, CircuitState::Closed, 2),
                                               circuit_row(2, CircuitState::Open, 5, 3s),
                                               circuit_row(3, CircuitState::HalfOpen, 5)};
    const auto j = health_json(build_health(cs, {}, true, snap));
    CHECK(j["connections"][0]["circuit"]["state"] == "closed");
    CHECK(j["connections"][0]["circuit"]["failures"] == 2);
    CHECK(j["connections"][1]["circuit"]["state"] == "open");
    CHECK(j["connections"][2]["circuit"]["state"] == "half_open");
    CHECK(j["connections"][2]["health"] == "circuit_half_open");
}

TEST_CASE("health_json: a breaker that is not known is unavailable, never closed",
          "[outbound_health]") {
    const std::vector<Connection> cs{conn(1, "one")};
    const std::vector<CircuitSnapshotRow> snap{circuit_row(1, CircuitState::Open, 5, 12s)};
    const auto j = health_json(build_health(cs, {}, false, snap));
    CHECK(j["circuit_known"] == false);
    const auto& c = j["connections"][0];
    CHECK(keys(c["circuit"]) == std::set<std::string>{"state"});
    CHECK(c["circuit"]["state"] == "unavailable");
    CHECK(c["health"] == "unknown");
}

TEST_CASE("health_json: a paused connection with a held request names the pause",
          "[outbound_health]") {
    const std::vector<Connection> cs{conn(1, "one", true)};
    const std::vector<ConnectionQueueCounts> qs{counts(1, 0, 0, 0, 2)};
    const auto j = health_json(build_health(cs, qs, true, {}));
    CHECK(j["connections"][0]["paused"] == true);
    CHECK(j["connections"][0]["health"] == "paused");
    CHECK(j["connections"][0]["queue"]["needs_resolution"] == 2);
}

TEST_CASE("health_json: no connections is an empty array, not null", "[outbound_health]") {
    const auto j = health_json(build_health({}, {}, true, {}));
    CHECK(j["connections"].is_array());
    CHECK(j["connections"].empty());
    CHECK(j["total"] == 0);
}
