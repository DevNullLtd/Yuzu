// test_guardian_directory_route.cpp - HA WS-5 (#5685): the route-directory decision behind the
// Guardian heartbeat reconcile's send (guardian_directory_route.hpp).
//
// Drives the decision against a REAL AgentRegistry and a REAL GatewayRouteStore on Postgres, so
// every guard is asserted on the store's actual row state, not on a stub. The outcomes pinned:
//   not_needed - the local session can deliver, or no store is wired;
//   routed     - the row is routable, names a cluster, and names THIS replica's session;
//   no_route   - no row, a tombstone, an expired lease, an unplaced row, or a row for ANOTHER
//                session (a push would reach a superseded registration's cluster);
//   unreadable - a degraded directory read (never read as "no route").

#include "guardian_directory_route.hpp"

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include "agent_registry.hpp"
#include "event_bus.hpp"
#include "gateway_route_store.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include <yuzu/metrics.hpp>

#include "../test_helpers.hpp"
#include "test_principal_lock_gate.hpp" // HeldLocks, Workers, wait_for_lock_waiter

#include <cstddef>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>

using yuzu::server::GatewayRouteStore;
using yuzu::server::GuardianDirectoryRoute;
using yuzu::server::resolve_guardian_directory_route;
using yuzu::server::detail::AgentRegistry;
using yuzu::server::detail::EventBus;
namespace pg = yuzu::server::pg;
namespace agent_pb = ::yuzu::agent::v1;

namespace {

yuzu::test::PgTestTemplate guardian_dir_route_tpl{"guardiandirroute", [](const std::string& dsn) {
    pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    GatewayRouteStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("guardian_directory_route template: store failed to migrate");
}};

class DirRoutePg {
public:
    DirRoutePg() {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        db_.emplace(guardian_dir_route_tpl);
        REQUIRE(db_->available());
        pool_.emplace(pg::PgPool::Options{.conninfo = db_->dsn(), .size = 3});
        REQUIRE(pool_->valid());
        store_ = std::make_unique<GatewayRouteStore>(*pool_);
        REQUIRE(store_->is_open());
    }
    GatewayRouteStore& store() { return *store_; }
    pg::PgPool& pool() { return *pool_; }
    void raw_exec(const char* sql) {
        pg::PgConn conn{PQconnectdb(db_->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult r{PQexec(conn.get(), sql)};
        REQUIRE(r.status() == PGRES_COMMAND_OK);
    }

private:
    std::optional<yuzu::test::PostgresTestDb> db_;
    std::optional<pg::PgPool> pool_;
    std::unique_ptr<GatewayRouteStore> store_;
};

agent_pb::AgentInfo info_for(const std::string& id) {
    agent_pb::AgentInfo info;
    info.set_agent_id(id);
    info.set_hostname("host.local");
    return info;
}

struct Rig {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry{bus, metrics};

    // A local session for `id` with session id `sid` and NO delivery path (the shape a
    // replay-adopted session has until its CONNECTED reaches this replica).
    void adopt(const std::string& id, const std::string& sid) {
        auto reg = registry.register_agent(info_for(id));
        REQUIRE(reg.has_value());
        registry.map_session(sid, id);
        REQUIRE(registry.needs_directory_consult(id));
    }
};

// Publish a routable row {session, cluster} for `id`.
void publish(GatewayRouteStore& store, const std::string& id, const std::string& sid,
             const std::string& cluster, int ttl_s = 60) {
    auto fresh = store.register_fresh(id, sid);
    REQUIRE(fresh.has_value());
    REQUIRE(fresh->won);
    auto ann = store.announce_connected(id, sid, cluster, "node-1", ttl_s);
    REQUIRE(ann.has_value());
    REQUIRE(ann->matched);
}

// Installs a never-dereferenced stream stand-in on `sess` (only null-checked by the registry) so
// `needs_directory_consult` reads false, and nulls it again on every exit path, so the registry
// never sees the stand-in after this object's storage is gone.
class StreamStandIn {
public:
    explicit StreamStandIn(const std::shared_ptr<yuzu::server::detail::AgentSession>& sess)
        : sess_(sess) {
        std::lock_guard lock(sess_->stream_mu);
        sess_->stream = reinterpret_cast<decltype(sess_->stream)>(&stand_in_);
    }
    ~StreamStandIn() {
        std::lock_guard lock(sess_->stream_mu);
        sess_->stream = nullptr;
    }
    StreamStandIn(const StreamStandIn&) = delete;
    StreamStandIn& operator=(const StreamStandIn&) = delete;

private:
    std::shared_ptr<yuzu::server::detail::AgentSession> sess_;
    alignas(std::max_align_t) char stand_in_ = 0;
};

} // namespace

TEST_CASE("guardian directory route: a routable row for THIS replica's session is routed to its cluster",
          "[server][guardian][ha][pg]") {
    DirRoutePg db;
    Rig rig;
    rig.adopt("agent-1", "sess-1");
    publish(db.store(), "agent-1", "sess-1", "cluster-a");
    const auto r = resolve_guardian_directory_route(rig.registry, &db.store(), "agent-1",
                                                    rig.registry.session_id_of("agent-1"));
    CHECK(r.kind == GuardianDirectoryRoute::Kind::routed);
    CHECK(r.cluster_id == "cluster-a");
}

TEST_CASE("guardian directory route: a row naming ANOTHER session is no_route, never the other session's cluster",
          "[server][guardian][ha][pg]") {
    DirRoutePg db;
    Rig rig;
    rig.adopt("agent-1", "sess-old");
    publish(db.store(), "agent-1", "sess-new", "cluster-b"); // the agent re-homed under a new session
    const auto r = resolve_guardian_directory_route(rig.registry, &db.store(), "agent-1",
                                                    rig.registry.session_id_of("agent-1"));
    CHECK(r.kind == GuardianDirectoryRoute::Kind::no_route);
    CHECK(r.cluster_id.empty());
}

TEST_CASE("guardian directory route: no row, an unplaced row and a tombstone are no_route",
          "[server][guardian][ha][pg]") {
    DirRoutePg db;
    Rig rig;
    rig.adopt("agent-none", "sess-n");
    CHECK(resolve_guardian_directory_route(rig.registry, &db.store(), "agent-none",
                                           rig.registry.session_id_of("agent-none"))
              .kind == GuardianDirectoryRoute::Kind::no_route);

    rig.adopt("agent-unplaced", "sess-u");
    REQUIRE(db.store().register_fresh("agent-unplaced", "sess-u").has_value()); // no CONNECTED yet
    CHECK(resolve_guardian_directory_route(rig.registry, &db.store(), "agent-unplaced",
                                           rig.registry.session_id_of("agent-unplaced"))
              .kind == GuardianDirectoryRoute::Kind::no_route);

    rig.adopt("agent-tomb", "sess-t");
    publish(db.store(), "agent-tomb", "sess-t", "cluster-a");
    db.raw_exec("UPDATE gateway_route_store.agent_routes SET session_id = NULL, lease_until = NULL "
                "WHERE agent_id = 'agent-tomb'");
    CHECK(resolve_guardian_directory_route(rig.registry, &db.store(), "agent-tomb",
                                           rig.registry.session_id_of("agent-tomb"))
              .kind == GuardianDirectoryRoute::Kind::no_route);
}

TEST_CASE("guardian directory route: an expired lease is no_route", "[server][guardian][ha][pg]") {
    DirRoutePg db;
    Rig rig;
    rig.adopt("agent-1", "sess-1");
    publish(db.store(), "agent-1", "sess-1", "cluster-a");
    db.raw_exec("UPDATE gateway_route_store.agent_routes SET lease_until = now() - interval '1 hour' "
                "WHERE agent_id = 'agent-1'");
    CHECK(resolve_guardian_directory_route(rig.registry, &db.store(), "agent-1",
                                           rig.registry.session_id_of("agent-1"))
              .kind == GuardianDirectoryRoute::Kind::no_route);
}

TEST_CASE("guardian directory route: a degraded directory read is unreadable, never no_route",
          "[server][guardian][ha][pg]") {
    DirRoutePg db;
    Rig rig;
    rig.adopt("agent-1", "sess-1");
    publish(db.store(), "agent-1", "sess-1", "cluster-a");
    db.raw_exec("ALTER TABLE gateway_route_store.agent_routes "
                "RENAME COLUMN gateway_node TO gateway_node_x");
    const auto r = resolve_guardian_directory_route(rig.registry, &db.store(), "agent-1",
                                                    rig.registry.session_id_of("agent-1"));
    CHECK(r.kind == GuardianDirectoryRoute::Kind::unreadable);
    CHECK(r.cluster_id.empty());
}

TEST_CASE("guardian directory route: a session that can deliver, or no store, never consults the directory",
          "[server][guardian][ha][pg]") {
    DirRoutePg db;
    Rig rig;
    rig.adopt("agent-1", "sess-1");
    publish(db.store(), "agent-1", "sess-1", "cluster-a");
    // No store wired: the registry send is the whole story.
    CHECK(resolve_guardian_directory_route(rig.registry, nullptr, "agent-1",
                                           rig.registry.session_id_of("agent-1"))
              .kind == GuardianDirectoryRoute::Kind::not_needed);
    // A live stream means the local session can deliver, even with a routable row present.
    auto sess = rig.registry.get_session("agent-1");
    REQUIRE(sess != nullptr);
    alignas(std::max_align_t) char stream_stand_in = 0; // never dereferenced: only null-checked
    {
        std::lock_guard lock(sess->stream_mu);
        sess->stream = reinterpret_cast<decltype(sess->stream)>(&stream_stand_in);
    }
    CHECK(resolve_guardian_directory_route(rig.registry, &db.store(), "agent-1",
                                           rig.registry.session_id_of("agent-1"))
              .kind == GuardianDirectoryRoute::Kind::not_needed);
    {
        std::lock_guard lock(sess->stream_mu);
        sess->stream = nullptr; // the registry must not see the stand-in again
    }
}

TEST_CASE("guardian directory route: empty expected session is refused for an agent with no local session",
          "[server][guardian][ha][pg]") {
    DirRoutePg db;
    Rig rig;
    publish(db.store(), "agent-remote", "sess-r", "cluster-a");
    // Regression pin, green by design at the C1 stub: it guards behaviour that must not change.
    // The call passes an EMPTY expected session id: the first-statement empty-expected guard
    // refuses before any store read or row compare.
    CHECK(resolve_guardian_directory_route(rig.registry, &db.store(), "agent-remote",
                                           "")
              .kind == GuardianDirectoryRoute::Kind::no_route);
}

TEST_CASE("guardian directory route: empty expected session is refused against an empty row session",
          "[server][guardian][ha][pg]") {
    DirRoutePg db;
    Rig rig; // no local session: its session id reads as empty
    publish(db.store(), "agent-remote", "sess-r", "cluster-a");
    // Regression pin, green by design at the C1 stub: it guards behaviour that must not change.
    // The call passes an EMPTY expected session id and the row's session id is the empty string,
    // so string equality alone would match. The first-statement empty-expected guard refuses
    // before any store read or row compare.
    db.raw_exec("UPDATE gateway_route_store.agent_routes SET session_id = '' "
                "WHERE agent_id = 'agent-remote'");
    CHECK(resolve_guardian_directory_route(rig.registry, &db.store(), "agent-remote",
                                           "")
              .kind == GuardianDirectoryRoute::Kind::no_route);
}

// ---------------------------------------------------------------------------------------------
// #8906: the resolver judges the row against the session id the reconcile STARTED with
// (`expected_session_id`), not against a fresh read taken inside the resolver.
// ---------------------------------------------------------------------------------------------

TEST_CASE("guardian directory route: a session re-registered after the flow started is no_route even when the row matches the new session",
          "[server][guardian][ha][pg]") {
    DirRoutePg db;
    Rig rig;
    rig.adopt("agent-1", "sess-old");
    const std::string start = rig.registry.session_id_of("agent-1");
    REQUIRE(start == "sess-old");
    rig.adopt("agent-1", "sess-new"); // a second registration installs a new session
    REQUIRE(rig.registry.session_id_of("agent-1") == "sess-new");
    publish(db.store(), "agent-1", "sess-new", "cluster-b");
    const auto r = resolve_guardian_directory_route(rig.registry, &db.store(), "agent-1", start);
    CHECK(r.kind == GuardianDirectoryRoute::Kind::no_route);
    CHECK(r.cluster_id.empty());
}

// The post-read compare is the SOLE guard of this window: the row match compares the row to
// `expected_session_id`, not to the live registry, so a re-registration that lands while the
// directory read is in flight, with the row still the OLD session, is refused only there.
TEST_CASE("guardian directory route: a session re-registered during the directory read is no_route "
          "even when the row still names the expected session",
          "[server][guardian][ha][pg]") {
    DirRoutePg db;
    Rig rig;
    rig.adopt("agent-1", "sess-old");
    publish(db.store(), "agent-1", "sess-old", "cluster-a");
    const std::string start = rig.registry.session_id_of("agent-1");
    REQUIRE(start == "sess-old");

    // Declared before the Workers so the Workers release it (and join) first on every exit path.
    yuzu::test::HeldLocks held(db.pool());
    held.run("LOCK TABLE gateway_route_store.agent_routes IN ACCESS EXCLUSIVE MODE");
    GuardianDirectoryRoute r;
    yuzu::test::Workers workers([&] { held.rollback(); });
    workers.add(
        [&] { r = resolve_guardian_directory_route(rig.registry, &db.store(), "agent-1", start); });

    // The resolver passed its first compare and is parked inside lookup_routes.
    const bool parked =
        yuzu::test::wait_for_lock_waiter(db.pool(), yuzu::test::kLockWaitDeadline, "'relation'");
    if (parked)
        rig.adopt("agent-1", "sess-new"); // the new session; the row stays sess-old
    held.rollback();
    workers.join_all();

    REQUIRE(parked);
    REQUIRE(rig.registry.session_id_of("agent-1") == "sess-new");
    CHECK(r.kind == GuardianDirectoryRoute::Kind::no_route);
    CHECK(r.cluster_id.empty());
}

TEST_CASE("guardian directory route: an expected session equal to the current one is routed",
          "[server][guardian][ha][pg]") {
    DirRoutePg db;
    Rig rig;
    rig.adopt("agent-1", "sess-1");
    publish(db.store(), "agent-1", "sess-1", "cluster-a");
    // Regression pin, green by design at the C1 stub: it guards behaviour that must not change.
    const std::string start = rig.registry.session_id_of("agent-1");
    const auto r = resolve_guardian_directory_route(rig.registry, &db.store(), "agent-1", start);
    CHECK(r.kind == GuardianDirectoryRoute::Kind::routed);
    CHECK(r.cluster_id == "cluster-a");
}

TEST_CASE("guardian directory route: a stale expected session is no_route, not unreadable, when the directory is degraded",
          "[server][guardian][ha][pg]") {
    DirRoutePg db;
    Rig rig;
    rig.adopt("agent-1", "sess-old");
    const std::string start = rig.registry.session_id_of("agent-1");
    publish(db.store(), "agent-1", "sess-old", "cluster-a");
    db.raw_exec("ALTER TABLE gateway_route_store.agent_routes "
                "RENAME COLUMN gateway_node TO gateway_node_x");
    rig.adopt("agent-1", "sess-new");
    const auto r = resolve_guardian_directory_route(rig.registry, &db.store(), "agent-1", start);
    CHECK(r.kind == GuardianDirectoryRoute::Kind::no_route);
    CHECK(r.cluster_id.empty());
}

TEST_CASE("guardian directory route: empty expected session is refused even when the local session and row match",
          "[server][guardian][ha][pg]") {
    DirRoutePg db;
    Rig rig;
    rig.adopt("agent-1", "sess-1");
    publish(db.store(), "agent-1", "sess-1", "cluster-a");
    const auto r = resolve_guardian_directory_route(rig.registry, &db.store(), "agent-1", "");
    CHECK(r.kind == GuardianDirectoryRoute::Kind::no_route);
    CHECK(r.cluster_id.empty());
}

TEST_CASE("guardian directory route: a non-empty expected session never matches an empty row session",
          "[server][guardian][ha][pg]") {
    DirRoutePg db;
    Rig rig;
    rig.adopt("agent-1", "sess-1");
    publish(db.store(), "agent-1", "sess-1", "cluster-a");
    db.raw_exec("UPDATE gateway_route_store.agent_routes SET session_id = '' "
                "WHERE agent_id = 'agent-1'");
    // Regression pin, green by design at the C1 stub: it guards behaviour that must not change.
    const auto r = resolve_guardian_directory_route(rig.registry, &db.store(), "agent-1", "sess-1");
    CHECK(r.kind == GuardianDirectoryRoute::Kind::no_route);
    CHECK(r.cluster_id.empty());
}

// The `not_needed` arm with a store wired: a live stream means the local session can deliver, so
// the directory is never read, and the session-identity decision must still run first.

TEST_CASE("guardian directory route: a live stream with a store wired refuses a superseded expected session",
          "[server][guardian][ha][pg]") {
    DirRoutePg db;
    Rig rig;
    rig.adopt("agent-1", "sess-1");
    publish(db.store(), "agent-1", "sess-1", "cluster-a");
    auto sess = rig.registry.get_session("agent-1");
    REQUIRE(sess != nullptr);
    StreamStandIn stand_in{sess};
    REQUIRE_FALSE(rig.registry.needs_directory_consult("agent-1"));
    // Control: the registry's own session is accepted on this arm.
    CHECK(resolve_guardian_directory_route(rig.registry, &db.store(), "agent-1", "sess-1").kind ==
          GuardianDirectoryRoute::Kind::not_needed);
    const auto r =
        resolve_guardian_directory_route(rig.registry, &db.store(), "agent-1", "sess-old");
    CHECK(r.kind == GuardianDirectoryRoute::Kind::no_route);
    CHECK(r.cluster_id.empty());
}

TEST_CASE("guardian directory route: a live stream with a store wired refuses an empty expected session",
          "[server][guardian][ha][pg]") {
    DirRoutePg db;
    Rig rig;
    rig.adopt("agent-1", "sess-1");
    publish(db.store(), "agent-1", "sess-1", "cluster-a");
    auto sess = rig.registry.get_session("agent-1");
    REQUIRE(sess != nullptr);
    StreamStandIn stand_in{sess};
    REQUIRE_FALSE(rig.registry.needs_directory_consult("agent-1"));
    const auto r = resolve_guardian_directory_route(rig.registry, &db.store(), "agent-1", "");
    CHECK(r.kind == GuardianDirectoryRoute::Kind::no_route);
    CHECK(r.cluster_id.empty());
}

// The no-store arms: the session-identity decision does not depend on a Postgres store or a DSN,
// so these use a Rig only and run on every leg. They carry NO [pg] tag.

TEST_CASE("guardian directory route: no store and a matching expected session is not_needed",
          "[server][guardian][ha]") {
    Rig rig;
    rig.adopt("agent-1", "sess-1");
    auto sess = rig.registry.get_session("agent-1");
    REQUIRE(sess != nullptr);
    StreamStandIn stand_in{sess};
    REQUIRE_FALSE(rig.registry.needs_directory_consult("agent-1"));
    // Regression pin, green by design at the C1 stub: it guards behaviour that must not change.
    const auto r = resolve_guardian_directory_route(rig.registry, nullptr, "agent-1", "sess-1");
    CHECK(r.kind == GuardianDirectoryRoute::Kind::not_needed);
}

TEST_CASE("guardian directory route: no store and a superseded expected session is no_route",
          "[server][guardian][ha]") {
    Rig rig;
    rig.adopt("agent-1", "sess-1");
    rig.adopt("agent-1", "sess-2");
    REQUIRE(rig.registry.session_id_of("agent-1") == "sess-2");
    const auto r = resolve_guardian_directory_route(rig.registry, nullptr, "agent-1", "sess-1");
    CHECK(r.kind == GuardianDirectoryRoute::Kind::no_route);
    CHECK(r.cluster_id.empty());
}

TEST_CASE("guardian directory route: no store and an empty expected session is no_route for a session that has an id",
          "[server][guardian][ha]") {
    Rig rig;
    rig.adopt("agent-1", "sess-1");
    rig.adopt("agent-1", "sess-2");
    const auto r = resolve_guardian_directory_route(rig.registry, nullptr, "agent-1", "");
    CHECK(r.kind == GuardianDirectoryRoute::Kind::no_route);
}

TEST_CASE("guardian directory route: no store and an empty expected session is no_route for a registered session with no id",
          "[server][guardian][ha]") {
    Rig rig;
    // Registered but never map_session'd: the registry's session id is empty. Rig::adopt cannot
    // build this shape because it always maps a session id.
    auto reg = rig.registry.register_agent(info_for("agent-1"));
    REQUIRE(reg.has_value());
    REQUIRE(rig.registry.session_id_of("agent-1").empty());
    const auto r = resolve_guardian_directory_route(rig.registry, nullptr, "agent-1", "");
    CHECK(r.kind == GuardianDirectoryRoute::Kind::no_route);
}

TEST_CASE("guardian directory route: no store and an empty expected session is no_route for an agent with no session at all",
          "[server][guardian][ha]") {
    Rig rig;
    const auto r = resolve_guardian_directory_route(rig.registry, nullptr, "agent-absent", "");
    CHECK(r.kind == GuardianDirectoryRoute::Kind::no_route);
}

TEST_CASE("guardian directory route: no store and a non-empty expected session is no_route for an agent with no session at all",
          "[server][guardian][ha]") {
    Rig rig;
    const auto r =
        resolve_guardian_directory_route(rig.registry, nullptr, "agent-absent", "sess-1");
    CHECK(r.kind == GuardianDirectoryRoute::Kind::no_route);
    CHECK(r.cluster_id.empty());
}

TEST_CASE("guardian directory route: no store and a non-empty expected session is no_route for a registered session with no id",
          "[server][guardian][ha]") {
    Rig rig;
    // Registered but never map_session'd: the registry's session id is empty, so a non-empty
    // expected id cannot match it.
    auto reg = rig.registry.register_agent(info_for("agent-1"));
    REQUIRE(reg.has_value());
    REQUIRE(rig.registry.session_id_of("agent-1").empty());
    const auto r = resolve_guardian_directory_route(rig.registry, nullptr, "agent-1", "sess-1");
    CHECK(r.kind == GuardianDirectoryRoute::Kind::no_route);
    CHECK(r.cluster_id.empty());
}
