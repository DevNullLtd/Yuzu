// HA WS-5 (ADR-2002 §7a) — cross-replica presence merge into
// AgentRegistry::all_ids()/evaluate_scope(). A live OfflineEndpointStore is
// the presence source; register_agent alone simulates the LOCAL registry, a
// direct OfflineEndpointStore::upsert() (with no matching register_agent)
// simulates an agent connected to a DIFFERENT replica.

#include <catch2/catch_test_macros.hpp>

#include "agent_registry.hpp"
#include "event_bus.hpp"
#include "guardian_online_agents.hpp"
#include "offline_endpoint_store.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "scope_engine.hpp"
#include "tag_store.hpp"

#include "../test_helpers.hpp"

#include <yuzu/metrics.hpp>

#include <libpq-fe.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <expected>
#include <future>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <optional>
#include <span>
#include <unordered_map>
#include <unordered_set>

using yuzu::server::detail::AgentRegistry;
using yuzu::server::detail::EventBus;
using yuzu::server::OfflineEndpointStore;
using yuzu::server::PresenceReadError; // #4981 PR-1
using yuzu::server::ScopeEvalError;    // #4981 PR-1
using yuzu::server::TagStore;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;

namespace agent_pb = ::yuzu::agent::v1;

namespace {

agent_pb::AgentInfo make_agent_info(const std::string& id, const std::string& os,
                                    const std::string& hostname) {
    agent_pb::AgentInfo a;
    a.set_agent_id(id);
    a.set_hostname(hostname);
    a.mutable_platform()->set_os(os);
    a.mutable_platform()->set_arch("x86_64");
    a.set_agent_version("0.13.0");
    return a;
}

yuzu::test::PgTestTemplate presence_tpl{"agent_presence", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    OfflineEndpointStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("agent_presence template: store failed to migrate");
}};

bool contains(const std::vector<std::string>& v, const std::string& id) {
    return std::find(v.begin(), v.end(), id) != v.end();
}

} // namespace

TEST_CASE("HA WS-5: all_ids() merges live presence for a remote-only agent", "[pg][ha][presence]") {
    YUZU_REQUIRE_PG_DB_TPL(db, presence_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    OfflineEndpointStore store{pool};
    REQUIRE(store.is_open());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("local-agent", "linux", "local-host"));

    SECTION("unconfigured presence: byte-identical to pre-WS-5 local-only behavior") {
        REQUIRE(store.upsert("remote-agent", "remote-host", "windows",
                             /*last_heartbeat_ms=*/0, /*agent_ts=*/0, "1.0.0", "x86_64",
                             "sess-remote"));
        auto ids = registry.all_ids();
        CHECK(contains(ids, "local-agent"));
        CHECK_FALSE(contains(ids, "remote-agent")); // presence never consulted
        CHECK(registry.local_agent_count() == ids.size());
    }

    SECTION("configured presence: a remote-only live row is merged in") {
        registry.configure_presence(&store, std::chrono::hours(1));
        REQUIRE(store.upsert("remote-agent", "remote-host", "windows", 0, 0, "1.0.0", "x86_64",
                             "sess-remote"));
        auto ids = registry.all_ids();
        CHECK(contains(ids, "local-agent"));
        CHECK(contains(ids, "remote-agent"));
        // local_agent_count() never includes presence, by construction.
        CHECK(registry.local_agent_count() == 1);
        CHECK(ids.size() == 2);
    }

    SECTION("local always wins: an id in BOTH is never duplicated") {
        registry.configure_presence(&store, std::chrono::hours(1));
        REQUIRE(store.upsert("local-agent", "stale-host-from-presence", "windows", 0, 0, "9.9.9",
                             "arm64", "sess-x"));
        auto ids = registry.all_ids();
        CHECK(std::count(ids.begin(), ids.end(), "local-agent") == 1);
        CHECK(ids.size() == 1);
    }

    SECTION("presence outside the TTL window is not merged") {
        registry.configure_presence(&store, std::chrono::seconds(0));
        REQUIRE(store.upsert("remote-agent", "remote-host", "windows", 0, 0, "", "", ""));
        auto ids = registry.all_ids();
        CHECK_FALSE(contains(ids, "remote-agent"));
    }
}

TEST_CASE("known_agent_count is local UNION presence, deduped, and typed on a degraded read",
          "[ha][presence]") {
    using yuzu::server::PresenceIdentity;
    using yuzu::server::PresenceReadError;
    yuzu::MetricsRegistry metrics;
    EventBus bus;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("local-1", "linux", "h1"));
    (void)registry.register_agent(make_agent_info("local-2", "linux", "h2"));

    // No reader configured yet: the count is the local-only size, as all_ids().
    REQUIRE(registry.known_agent_count().has_value());
    CHECK(*registry.known_agent_count() == registry.local_agent_count());

    std::expected<std::vector<PresenceIdentity>, PresenceReadError> reply =
        std::vector<PresenceIdentity>{{"local-1", "h1", "linux", "", ""},
                                      {"remote-1", "h3", "windows", "", ""},
                                      {"remote-2", "h4", "darwin", "", ""}};
    registry.configure_presence([&reply](std::chrono::seconds) { return reply; },
                                std::chrono::hours(1));

    auto n = registry.known_agent_count();
    REQUIRE(n.has_value());
    CHECK(*n == 4); // local-1 is in both sets and counted once
    CHECK(*n == registry.all_ids().size());

    SECTION("a degraded read is an error, not the local-only count") {
        AgentRegistry degraded(bus, metrics);
        (void)degraded.register_agent(make_agent_info("local-1", "linux", "h1"));
        degraded.configure_presence(
            [](std::chrono::seconds)
                -> std::expected<std::vector<PresenceIdentity>, PresenceReadError> {
                return std::unexpected(PresenceReadError::Truncated);
            },
            std::chrono::hours(1));
        auto d = degraded.known_agent_count();
        REQUIRE_FALSE(d.has_value());
        CHECK(d.error() == PresenceReadError::Truncated);
    }
}

// #7566: the Hardware list takes "online" from the roster read's own `live` column plus THIS
// replica's sessions. local_ids() is the second half: it must be exactly the local sessions, must
// never include a presence-only agent, and must not depend on the presence read at all, so a failed
// or truncated presence read cannot change it.
TEST_CASE("local_ids is the local sessions only and ignores the presence read", "[ha][presence]") {
    using yuzu::server::PresenceIdentity;
    yuzu::MetricsRegistry metrics;
    EventBus bus;
    AgentRegistry registry(bus, metrics);

    SECTION("empty registry") {
        CHECK(registry.local_ids().empty());
    }

    (void)registry.register_agent(make_agent_info("local-1", "linux", "h1"));
    (void)registry.register_agent(make_agent_info("local-2", "windows", "h2"));

    SECTION("no presence configured: the local ids") {
        auto ids = registry.local_ids();
        std::sort(ids.begin(), ids.end());
        CHECK(ids == std::vector<std::string>{"local-1", "local-2"});
    }
    SECTION("a presence-only agent is in all_ids() but never in local_ids()") {
        std::expected<std::vector<PresenceIdentity>, PresenceReadError> reply =
            std::vector<PresenceIdentity>{{"remote-1", "h3", "windows", "", ""}};
        registry.configure_presence([&reply](std::chrono::seconds) { return reply; },
                                    std::chrono::hours(1));
        CHECK(contains(registry.all_ids(), "remote-1"));
        const auto ids = registry.local_ids();
        CHECK_FALSE(contains(ids, "remote-1"));
        CHECK(ids.size() == 2);
    }
    SECTION("a failed or truncated presence read does not change it, and is not even asked") {
        int reads = 0;
        registry.configure_presence(
            [&reads](std::chrono::seconds)
                -> std::expected<std::vector<PresenceIdentity>, PresenceReadError> {
                ++reads;
                return std::unexpected(PresenceReadError::Truncated);
            },
            std::chrono::hours(1));
        auto ids = registry.local_ids();
        std::sort(ids.begin(), ids.end());
        CHECK(ids == std::vector<std::string>{"local-1", "local-2"});
        CHECK(reads == 0); // the whole point: nothing here can fail
    }
    SECTION("a departed session leaves the list") {
        registry.remove_agent("local-1");
        CHECK(registry.local_ids() == std::vector<std::string>{"local-2"});
    }
}

TEST_CASE("HA WS-5: evaluate_scope resolves a remote-only agent's identity attributes",
          "[pg][ha][presence]") {
    YUZU_REQUIRE_PG_DB_TPL(db, presence_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    OfflineEndpointStore store{pool};
    REQUIRE(store.is_open());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    registry.configure_presence(&store, std::chrono::hours(1));
    (void)registry.register_agent(make_agent_info("local-agent", "linux", "local-host"));
    REQUIRE(store.upsert("remote-agent", "remote-host", "windows", 0, 0, "2.0.0", "arm64",
                         "sess-remote"));

    SECTION("ostype matches the presence-sourced value") {
        auto parsed = yuzu::scope::parse(R"(ostype == "windows")");
        REQUIRE(parsed.has_value());
        auto matched = registry.evaluate_scope(*parsed, nullptr);
        REQUIRE(matched.has_value());
        CHECK(contains(*matched, "remote-agent"));
        CHECK_FALSE(contains(*matched, "local-agent"));
    }

    SECTION("hostname/arch/agent_version all resolve for a presence-only id") {
        auto parsed = yuzu::scope::parse(
            R"((hostname == "remote-host") AND (arch == "arm64") AND (agent_version == "2.0.0"))");
        REQUIRE(parsed.has_value());
        auto matched = registry.evaluate_scope(*parsed, nullptr);
        REQUIRE(matched.has_value());
        CHECK(contains(*matched, "remote-agent"));
    }

    SECTION("a predicate matching neither agent returns an empty (non-null) result") {
        auto parsed = yuzu::scope::parse(R"(hostname == "nobody-here")");
        REQUIRE(parsed.has_value());
        auto matched = registry.evaluate_scope(*parsed, nullptr);
        REQUIRE(matched.has_value());
        CHECK(matched->empty());
    }
}

// HA WS-5 governance hardening (Gate 3 quality-engineer finding, 2026-09-22):
// the code comment on the presence-only resolver in agent_registry.cpp
// claims "tag:/props. already resolve correctly for these ids" since the
// bulk preloads (tag_values/props_values) are id-keyed, not scoped to local
// agents_ — that claim was previously unverified by test. This closes the
// tag: half with a REAL TagStore (the store-first #3295 precedence path);
// props. would need a CustomPropertiesStore fixture this file doesn't
// otherwise need, so is left for a follow-up if this pattern proves useful
// elsewhere.
TEST_CASE("HA WS-5: evaluate_scope resolves tag:<key> for a remote-only agent via "
          "the store-first bulk preload",
          "[pg][ha][presence]") {
    YUZU_REQUIRE_PG_DB_TPL(db, presence_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    OfflineEndpointStore store{pool};
    REQUIRE(store.is_open());
    TagStore tag_store{pool};
    REQUIRE(tag_store.is_open());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    registry.configure_presence(&store, std::chrono::hours(1));
    (void)registry.register_agent(make_agent_info("local-agent", "linux", "local-host"));
    REQUIRE(store.upsert("remote-agent", "remote-host", "windows", 0, 0, "", "", "sess-remote"));
    REQUIRE(tag_store.set_tag("remote-agent", "department", "finance").has_value());

    auto parsed = yuzu::scope::parse(R"(tag:department == "finance")");
    REQUIRE(parsed.has_value());
    // tag_store passed this time (unlike the sibling TEST_CASE above, which
    // deliberately passes nullptr) — this is exactly the STORE-FIRST path
    // (agent_registry.cpp's `tag:` resolver branch), not the in-memory
    // scopable_tags fallback, which a presence-only id has no source for at
    // all (no AgentSession exists for it).
    auto matched = registry.evaluate_scope(*parsed, &tag_store);
    REQUIRE(matched.has_value());
    CHECK(contains(*matched, "remote-agent"));
    CHECK_FALSE(contains(*matched, "local-agent"));
}

// HA WS-5 governance hardening (Gate 3 performance finding, 2026-09-22):
// live_presence()'s cache must not re-fetch on every call within its TTL
// window, and must fetch again once stale.
TEST_CASE("HA WS-5: live_presence() caches within its TTL window", "[pg][ha][presence]") {
    YUZU_REQUIRE_PG_DB_TPL(db, presence_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    OfflineEndpointStore store{pool};
    REQUIRE(store.is_open());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    registry.configure_presence(&store, std::chrono::hours(1));

    REQUIRE(store.upsert("cache-agent-1", "h", "linux", 0, 0, "", "", "sess-1"));
    auto ids_first = registry.all_ids();
    CHECK(contains(ids_first, "cache-agent-1"));

    // A row added AFTER the first (now-cached) read must NOT appear until
    // the cache window (3s) elapses — proves the second call is served from
    // cache, not a fresh Postgres read.
    REQUIRE(store.upsert("cache-agent-2", "h", "linux", 0, 0, "", "", "sess-2"));
    auto ids_second = registry.all_ids();
    CHECK_FALSE(contains(ids_second, "cache-agent-2"));

    // Age the presence cache by one full TTL (so the next read sees it at least a
    // TTL old) instead of sleeping past the window.
    registry.expire_presence_cache_for_test();
    auto ids_after_ttl = registry.all_ids();
    CHECK(contains(ids_after_ttl, "cache-agent-2"));
}

TEST_CASE("HA WS-5: a graceful disconnect's remove_if_session prevents zero-monolith-outcome drift",
          "[pg][ha][presence]") {
    // Simulates the decoy-row shape the WS-4 slices held themselves to: once
    // an agent is gone from BOTH the local registry (simulated here by never
    // registering it) AND presence (remove_if_session already ran), it must
    // not be resolvable via evaluate_scope — exactly the pre-WS-5 behavior
    // for a disconnected agent.
    YUZU_REQUIRE_PG_DB_TPL(db, presence_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    OfflineEndpointStore store{pool};
    REQUIRE(store.is_open());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    registry.configure_presence(&store, std::chrono::hours(1));

    const auto hb_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                           std::chrono::system_clock::now().time_since_epoch())
                           .count();
    REQUIRE(store.upsert("departed-agent", "h", "linux", hb_ms, 0, "", "", "sess-departed"));
    REQUIRE(store.remove_if_session("departed-agent", "sess-departed")); // the disconnect handler's call

    auto parsed = yuzu::scope::parse(R"(ostype == "linux")");
    REQUIRE(parsed.has_value());
    auto matched = registry.evaluate_scope(*parsed, nullptr);
    REQUIRE(matched.has_value());
    CHECK_FALSE(contains(*matched, "departed-agent"));

    // #5678: the clear keeps the roster row (so /hardware lists the device
    // offline), but the online population is all_ids() ∩ roster, and all_ids()
    // is local sessions plus cached durable presence (live_presence(), <= 3 s
    // kPresenceCacheTtl). The cleared row is excluded from presence, so a
    // departed device is not online once that cache refreshes; the cache is
    // unpopulated in this test, so all_ids() excludes it outright.
    bool on_roster = false;
    const auto roster = store.query_stale_within(std::chrono::hours(1));
    REQUIRE(roster.has_value()); // #5531: the roster read is typed
    for (const auto& e : roster->rows)
        on_roster = on_roster || e.agent_id == "departed-agent";
    CHECK(on_roster);
    CHECK_FALSE(contains(registry.all_ids(), "departed-agent"));
}

// External review hardening (2026-09-22, @Doomgoose) — 3 more BLOCKING bugs
// in the same "silently narrower dispatch target set" class, found after the
// first governance round. Direct coverage for the two AgentRegistry-level
// fixes (has_any_reachable, remove_agent_if_session's gated durable presence clear);
// forward_legacy_command's route_unreadable branch fix is HTTP-handler-level
// and shares the same already-tested dispatch_confined_arms machinery, so is
// not independently re-tested here.

TEST_CASE("HA WS-5: has_any_reachable() checks presence, unlike has_any()",
          "[pg][ha][presence]") {
    YUZU_REQUIRE_PG_DB_TPL(db, presence_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    OfflineEndpointStore store{pool};
    REQUIRE(store.is_open());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    registry.configure_presence(&store, std::chrono::hours(1));

    SECTION("zero local, zero presence: both report false") {
        CHECK_FALSE(registry.has_any());
        CHECK_FALSE(registry.has_any_reachable());
    }

    SECTION("zero local, but presence shows a live remote agent: has_any() misses it, "
            "has_any_reachable() does not") {
        REQUIRE(store.upsert("remote-only", "h", "linux", 0, 0, "", "", "sess-remote"));
        CHECK_FALSE(registry.has_any());
        CHECK(registry.has_any_reachable());
    }

    SECTION("a local agent alone: both report true") {
        (void)registry.register_agent(make_agent_info("local-agent", "linux", "local-host"));
        CHECK(registry.has_any());
        CHECK(registry.has_any_reachable());
    }
}

TEST_CASE("HA WS-5: remove_agent_if_session reports whether it removed the CURRENT session",
          "[ha]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);

    // session_id is not part of AgentInfo — it's assigned server-side via
    // map_session() once the Subscribe handshake completes, mirroring
    // production (register_agent, then map_session).
    (void)registry.register_agent(make_agent_info("agent-x", "linux", "host-x"));
    registry.map_session("sess-1", "agent-x");

    SECTION("a matching session_id removes it and returns true") {
        CHECK(registry.remove_agent_if_session("agent-x", "sess-1"));
        CHECK_FALSE(registry.has_any());
    }

    SECTION("a stale/mismatched session_id no-ops and returns false — "
            "the exact case the durable-presence-clear gate depends on") {
        // Simulates: agent-x reconnects under a NEW session (sess-2) on the
        // SAME replica before sess-1's disconnect handler runs. sess-1's
        // late cleanup must not report "removed" (which would otherwise
        // trigger a durable presence clear for a still-live agent).
        (void)registry.register_agent(make_agent_info("agent-x", "linux", "host-x"));
        registry.map_session("sess-2", "agent-x");

        CHECK_FALSE(registry.remove_agent_if_session("agent-x", "sess-1"));
        // agent-x is still registered, under sess-2.
        CHECK(registry.has_any());
    }
}

TEST_CASE("HA WS-5: has_remote_presence — direct single-lock membership check",
          "[pg][ha][presence]") {
    YUZU_REQUIRE_PG_DB_TPL(db, presence_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    OfflineEndpointStore store{pool};
    REQUIRE(store.is_open());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("local-agent", "linux", "local-host"));
    // #5685 hp-1: "locally known" means locally DELIVERABLE. A bare registration (empty
    // gateway_node, no stream) is not, so give this agent the placement a CONNECTED handled
    // on this replica would have published.
    REQUIRE(registry.set_gateway_route(
        "local-agent", /*session_id=*/{}, "test-gateway",
        {std::string(yuzu::server::detail::kGatewayWireCapabilityDispatchTagV1)}));

    SECTION("every id in the list is locally known: false (no widening)") {
        CHECK_FALSE(registry.has_remote_presence({"local-agent"}));
    }

    SECTION("a local session with no delivery path (empty gateway_node, no stream) widens "
            "(#5685 hp-1: send_to_all would skip it)") {
        (void)registry.register_agent(make_agent_info("shadowed", "linux", "shadow-host"));
        CHECK(registry.lacks_local_delivery_path("shadowed"));
        CHECK_FALSE(registry.lacks_local_delivery_path("local-agent"));
        CHECK_FALSE(registry.lacks_local_delivery_path("never-registered"));
        CHECK(registry.has_remote_presence({"local-agent", "shadowed"}));
    }

    SECTION("a candidate list containing an id NOT in the local registry: true") {
        CHECK(registry.has_remote_presence({"local-agent", "remote-only"}));
    }

    SECTION("empty candidate list: false") {
        CHECK_FALSE(registry.has_remote_presence({}));
    }
}

// #5685 follow-up: a replica holding NO session for an agent still reports the plugins that agent
// lacks, from the durable list the owning replica's heartbeat published.
TEST_CASE("HA WS-5: ids_missing_plugin merges the published plugin list for ids with no local "
          "session (local wins - unknown and degraded fail open - results are cached)",
          "[pg][ha][presence][plugin_visibility]") {
    YUZU_REQUIRE_PG_DB_TPL(db, presence_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    OfflineEndpointStore store{pool};
    REQUIRE(store.is_open());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry r2(bus, metrics); // the NON-owning replica
    r2.configure_presence(&store, std::chrono::hours(1));

    // The CONFIRMATION read: agent -> the session its routable directory row names. A cached
    // absence is withheld only while this agrees with the session that published the list.
    std::unordered_map<std::string, std::string> routes;
    bool confirm_stub_ids = false; // stub readers below name ids no test row backs: confirm as "S"
    r2.configure_route_session_reader(
        [&](std::span<const yuzu::server::PluginAbsence> claims)
            -> std::optional<std::unordered_set<std::string>> {
            std::unordered_set<std::string> confirmed;
            for (const auto& c : claims) {
                const auto it = routes.find(c.agent_id);
                if (it != routes.end() ? it->second == c.session_id : confirm_stub_ids)
                    confirmed.insert(c.agent_id);
            }
            return confirmed;
        });
    const auto absences = [](std::vector<std::string> ids) {
        std::vector<yuzu::server::PluginAbsence> v;
        for (auto& id : ids)
            v.push_back({std::move(id), "S"});
        return v;
    };
    const auto use_stub_reader = [&](AgentRegistry::PluginMissingReadFn fn) {
        confirm_stub_ids = true;
        routes.clear(); // stub ids are confirmed as session "S", whatever the store rows said
        r2.configure_presence_plugin_reader(std::move(fn));
    };

    // Published by the owning replica: one lacks "echo", one has it, one never published.
    REQUIRE(store.upsert("yuzu_test_pm_lacks", "h", "linux", 1, 0, "1", "x", "s1"));
    REQUIRE(store.publish_plugins("yuzu_test_pm_lacks", "s1", {"os_info"}));
    REQUIRE(store.upsert("yuzu_test_pm_has", "h", "linux", 1, 0, "1", "x", "s2"));
    REQUIRE(store.publish_plugins("yuzu_test_pm_has", "s2", {"echo"}));
    REQUIRE(store.upsert("yuzu_test_pm_unknown", "h", "linux", 1, 0, "1", "x", "s3"));
    routes = {{"yuzu_test_pm_lacks", "s1"}, {"yuzu_test_pm_has", "s2"}, {"yuzu_test_pm_unknown", "s3"}};

    SECTION("a remote agent whose published list lacks the plugin is reported missing") {
        const auto missing = r2.ids_missing_plugin("echo", "sql");
        CHECK(missing == std::unordered_set<std::string>{"yuzu_test_pm_lacks"});
    }

    SECTION("local wins: a local session with the plugin is not reported on the row's word") {
        auto info = make_agent_info("yuzu_test_pm_lacks", "linux", "h");
        info.add_plugins()->set_name("echo"); // this replica's own session says it HAS echo
        (void)r2.register_agent(info);
        CHECK(r2.ids_missing_plugin("echo", "sql").empty());
    }

    SECTION("local wins: a local session with an EMPTY list is unknown, not absent") {
        (void)r2.register_agent(make_agent_info("yuzu_test_pm_lacks", "linux", "h"));
        CHECK(r2.ids_missing_plugin("echo", "sql").empty());
    }

    SECTION("a protective action is never withheld on inventory grounds") {
        CHECK(r2.ids_missing_plugin("firewall", "quarantine").empty());
    }

    SECTION("unconfigured (single replica): byte-identical to local-only") {
        AgentRegistry solo(bus, metrics);
        CHECK(solo.ids_missing_plugin("echo", "sql").empty());
    }

    SECTION("a degraded read fails OPEN and the failure is cached for the TTL") {
        std::atomic<int> calls{0};
        use_stub_reader(
            [&](std::chrono::seconds, std::string_view)
                -> std::expected<std::vector<yuzu::server::PluginAbsence>, PresenceReadError> {
                ++calls;
                return std::unexpected(PresenceReadError::DbError);
            });
        CHECK(r2.ids_missing_plugin("echo", "sql").empty());
        CHECK(r2.ids_missing_plugin("echo", "sql").empty());
        CHECK(calls.load() == 1); // the failure is negative-cached, not retried per dispatch
    }

    SECTION("a throwing reader fails open and does not wedge the plugin") {
        std::atomic<int> calls{0};
        use_stub_reader(
            [&](std::chrono::seconds, std::string_view)
                -> std::expected<std::vector<yuzu::server::PluginAbsence>, PresenceReadError> {
                if (++calls == 1)
                    throw std::runtime_error("boom");
                return absences({"yuzu_test_pm_lacks"});
            });
        CHECK(r2.ids_missing_plugin("echo", "sql").empty()); // the throw: fail open
        r2.expire_presence_cache_for_test();
        CHECK(r2.ids_missing_plugin("echo", "sql") ==
              std::unordered_set<std::string>{"yuzu_test_pm_lacks"}); // next read works
    }

    SECTION("the result is cached per plugin for the TTL and re-read after it") {
        std::atomic<int> calls{0};
        use_stub_reader(
            [&](std::chrono::seconds, std::string_view plugin)
                -> std::expected<std::vector<yuzu::server::PluginAbsence>, PresenceReadError> {
                ++calls;
                return absences({"remote-" + std::string(plugin)});
            });
        CHECK(r2.ids_missing_plugin("echo", "sql") ==
              std::unordered_set<std::string>{"remote-echo"});
        CHECK(r2.ids_missing_plugin("echo", "sql").size() == 1);
        CHECK(calls.load() == 1); // second call inside the TTL: no re-read
        CHECK(r2.ids_missing_plugin("os_info", "list").size() == 1);
        CHECK(calls.load() == 2); // a different plugin is its own entry
        r2.expire_presence_cache_for_test();
        CHECK(r2.ids_missing_plugin("echo", "sql").size() == 1);
        CHECK(calls.load() == 3); // after the TTL: re-read
    }

    SECTION("the plugin cache is bounded: a flood of distinct names cannot grow it past the cap") {
        std::atomic<int> calls{0};
        use_stub_reader(
            [&](std::chrono::seconds, std::string_view)
                -> std::expected<std::vector<yuzu::server::PluginAbsence>, PresenceReadError> {
                ++calls;
                return absences({});
            });
        const int distinct = 200;
        for (int n = 0; n < distinct; ++n)
            (void)r2.ids_missing_plugin("plug" + std::to_string(n), "act");
        CHECK(calls.load() == distinct);
        // Entries past the cap evicted earlier ones: the first name is read again.
        (void)r2.ids_missing_plugin("plug0", "act");
        CHECK(calls.load() == distinct + 1);
    }

    SECTION("concurrent dispatches for one plugin share a single refresh and none blocks") {
        std::atomic<int> calls{0};
        std::atomic<bool> release{false};
        use_stub_reader(
            [&](std::chrono::seconds, std::string_view)
                -> std::expected<std::vector<yuzu::server::PluginAbsence>, PresenceReadError> {
                // Only the FIRST read may block: a second one (single-flight broken) returns at
                // once, so the assertions below FAIL instead of the test hanging.
                if (++calls == 1)
                    while (!release.load())
                        std::this_thread::sleep_for(std::chrono::milliseconds(1));
                return absences({"yuzu_test_pm_lacks"});
            });
        std::thread refresher([&] { (void)r2.ids_missing_plugin("echo", "sql"); });
        // Releases the blocked read and joins on EVERY exit, including a failed REQUIRE: a joinable
        // std::thread destroyed by the unwind would call std::terminate and abort the whole binary.
        struct JoinGuard {
            std::atomic<bool>& rel;
            std::thread& t;
            ~JoinGuard() {
                rel = true;
                if (t.joinable())
                    t.join();
            }
        } join_guard{release, refresher};
        const auto started = std::chrono::steady_clock::now();
        while (calls.load() == 0 && std::chrono::steady_clock::now() - started <
                                        std::chrono::seconds(10))
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        REQUIRE(calls.load() == 1);
        // While the one refresh is in flight, other callers neither wait for it nor start a
        // second read: with no stale entry they fail open, and live presence is not blocked.
        CHECK(r2.ids_missing_plugin("echo", "sql").empty());
        CHECK(r2.all_ids().size() == 3); // the three presence rows: not blocked by the read
        CHECK(calls.load() == 1);
        release = true;
        refresher.join(); // the guard then finds it already joined
        CHECK(calls.load() == 1);
        CHECK(r2.ids_missing_plugin("echo", "sql") ==
              std::unordered_set<std::string>{"yuzu_test_pm_lacks"}); // the refresh landed
    }

    SECTION("a refresh in flight serves a RECENT stale entry but fails open past kMaxStaleServe") {
        std::atomic<int> calls{0};
        std::atomic<bool> block_next{false};
        std::atomic<bool> entered{false};
        std::atomic<bool> release{false};
        use_stub_reader(
            [&](std::chrono::seconds, std::string_view)
                -> std::expected<std::vector<yuzu::server::PluginAbsence>, PresenceReadError> {
                ++calls;
                if (block_next.exchange(false)) {
                    entered = true;
                    while (!release.load())
                        std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
                return absences({"stale-x"});
            });
        // With the entry `age` old and a refresh blocked in flight, what does a second caller get?
        const auto during_refresh = [&](std::chrono::seconds age) {
            r2.age_plugin_cache_for_test(age);
            entered = false;
            release = false;
            block_next = true;
            std::thread refresher([&] { (void)r2.ids_missing_plugin("echo", "sql"); });
            struct JoinGuard {
                std::atomic<bool>& rel;
                std::thread& t;
                ~JoinGuard() {
                    rel = true;
                    if (t.joinable())
                        t.join();
                }
            } guard{release, refresher};
            const auto started = std::chrono::steady_clock::now();
            while (!entered.load() && std::chrono::steady_clock::now() - started <
                                          std::chrono::seconds(10))
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            REQUIRE(entered.load());
            return r2.ids_missing_plugin("echo", "sql"); // served while the refresh is in flight
        };
        // Populate the entry.
        REQUIRE(r2.ids_missing_plugin("echo", "sql") == std::unordered_set<std::string>{"stale-x"});
        CHECK(during_refresh(std::chrono::seconds(4)) ==
              std::unordered_set<std::string>{"stale-x"}); // past the 3 s TTL, under 30 s: served
        CHECK(during_refresh(std::chrono::seconds(40)).empty()); // older than 30 s: fail open
    }

    SECTION("a single replica never pays the read: presence holds nothing beyond local sessions") {
        std::atomic<int> calls{0};
        use_stub_reader(
            [&](std::chrono::seconds, std::string_view)
                -> std::expected<std::vector<yuzu::server::PluginAbsence>, PresenceReadError> {
                ++calls;
                return absences({"x"});
            });
        // This replica holds a session for every one of the three presence rows.
        for (const char* id : {"yuzu_test_pm_lacks", "yuzu_test_pm_has", "yuzu_test_pm_unknown"})
            (void)r2.register_agent(make_agent_info(id, "linux", "h"));
        r2.expire_presence_cache_for_test();
        CHECK(r2.ids_missing_plugin("echo", "sql").empty());
        CHECK(calls.load() == 0);
        // A fourth presence row this replica holds no session for: the read is now worth it.
        REQUIRE(store.upsert("yuzu_test_pm_remote", "h", "linux", 1, 0, "1", "x", "s9"));
        r2.expire_presence_cache_for_test();
        CHECK(r2.ids_missing_plugin("echo", "sql") == std::unordered_set<std::string>{"x"});
        CHECK(calls.load() == 1);
    }
}

// #5685 follow-up: a published absence is only a CANDIDATE. It is withheld while the agent's routable
// directory row still names the session that published the list, so an agent that re-registered
// (the registration rewrites the row before the agent is handed its new session) is no longer judged
// by its previous session's list, with no dependence on a heartbeat or a best-effort clear.
TEST_CASE("HA WS-5: a cross-replica plugin absence is withheld only while the directory row names "
          "the session that published the list",
          "[pg][ha][presence][plugin_visibility]") {
    YUZU_REQUIRE_PG_DB_TPL(db, presence_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    OfflineEndpointStore store{pool};
    REQUIRE(store.is_open());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry r2(bus, metrics); // the NON-owning replica
    r2.configure_presence(&store, std::chrono::hours(1));

    const std::string agent = "yuzu_test_pm_conf";
    // The OWNING replica's previous session s-old published a list lacking "echo"; the durable
    // endpoint row still names s-old (the new session has not heartbeated).
    REQUIRE(store.upsert(agent, "h", "linux", 1, 0, "1", "x", "s-old"));
    REQUIRE(store.publish_plugins(agent, "s-old", {"os_info"}));

    std::optional<std::unordered_map<std::string, std::string>> directory;
    std::atomic<int> directory_reads{0};
    bool throw_on_read = false;
    r2.configure_route_session_reader(
        [&](std::span<const yuzu::server::PluginAbsence> claims)
            -> std::optional<std::unordered_set<std::string>> {
            ++directory_reads;
            if (throw_on_read)
                throw std::runtime_error("boom");
            if (!directory)
                return std::nullopt;
            std::unordered_set<std::string> confirmed;
            for (const auto& c : claims)
                if (const auto it = directory->find(c.agent_id);
                    it != directory->end() && it->second == c.session_id)
                    confirmed.insert(c.agent_id);
            return confirmed;
        });
    const auto outcome = [&](const char* o) {
        return metrics
            .counter("yuzu_server_plugin_absence_confirm_total", {{"outcome", o}})
            .value();
    };
    const std::unordered_set<std::string> withheld{agent};
    const std::unordered_set<std::string> none{};

    SECTION("the row still names the publishing session: withheld (the feature is intact)") {
        directory = std::unordered_map<std::string, std::string>{{agent, "s-old"}};
        CHECK(r2.ids_missing_plugin("echo", "sql") == withheld);
        CHECK(outcome("withheld") == 1.0);
        CHECK(outcome("not_confirmed") == 0.0);
    }

    SECTION("the agent re-registered (row names a newer session) and has not heartbeated: sent") {
        directory = std::unordered_map<std::string, std::string>{{agent, "s-new"}};
        CHECK(r2.ids_missing_plugin("echo", "sql") == none);
        CHECK(outcome("not_confirmed") == 1.0);
        CHECK(outcome("withheld") == 0.0);
    }

    SECTION("each candidate is judged on its own row: one confirms, one does not") {
        REQUIRE(store.upsert("yuzu_test_pm_conf2", "h", "linux", 1, 0, "1", "x", "s2-old"));
        REQUIRE(store.publish_plugins("yuzu_test_pm_conf2", "s2-old", {"os_info"}));
        directory = std::unordered_map<std::string, std::string>{{agent, "s-old"}, {"yuzu_test_pm_conf2", "s2-new"}};
        CHECK(r2.ids_missing_plugin("echo", "sql") == withheld);
        CHECK(outcome("withheld") == 1.0);
        CHECK(outcome("not_confirmed") == 1.0);
    }

    SECTION("no row (a direct agent), or an unroutable row (absent from the confirmation): sent") {
        directory = std::unordered_map<std::string, std::string>{};
        CHECK(r2.ids_missing_plugin("echo", "sql") == none);
        CHECK(outcome("not_confirmed") == 1.0);
    }

    SECTION("a degraded or throwing confirmation read fails OPEN") {
        directory = std::nullopt;
        CHECK(r2.ids_missing_plugin("echo", "sql") == none);
        CHECK(outcome("degraded") == 1.0);
        directory = std::unordered_map<std::string, std::string>{{agent, "s-old"}};
        throw_on_read = true;
        CHECK(r2.ids_missing_plugin("echo", "sql") == none);
        CHECK(outcome("degraded") == 2.0);
        // A reader that throws must release its in-flight slot: after more throws than the cap
        // (2) a healthy read is still admitted and withholds.
        CHECK(r2.ids_missing_plugin("echo", "sql") == none);
        CHECK(r2.ids_missing_plugin("echo", "sql") == none);
        throw_on_read = false;
        CHECK(r2.ids_missing_plugin("echo", "sql") == withheld);
        CHECK(outcome("shed") == 0.0);
    }

    SECTION("the outcome series are seeded at 0 once configured, with or without a reader") {
        // A FRESH registry and metrics: `outcome()` above creates a series on demand, so only the
        // exposition of a registry nothing else has touched can show that the seeding happened.
        for (const bool with_reader : {false, true}) {
            yuzu::MetricsRegistry fresh;
            AgentRegistry r3(bus, fresh);
            if (with_reader)
                r3.configure_route_session_reader(
                    [](std::span<const yuzu::server::PluginAbsence>)
                        -> std::optional<std::unordered_set<std::string>> { return std::nullopt; });
            else
                r3.configure_route_session_reader({});
            const std::string text = fresh.serialize();
            for (const char* o : {"withheld", "not_confirmed", "degraded", "shed", "unwired"}) {
                CAPTURE(with_reader, o);
                CHECK(text.find(std::string("yuzu_server_plugin_absence_confirm_total{outcome=\"") +
                                o + "\"}") != std::string::npos);
            }
        }
    }

    SECTION("no confirmation reader wired: nothing cross-replica is ever withheld") {
        r2.configure_route_session_reader({});
        CHECK(r2.ids_missing_plugin("echo", "sql") == none);
        CHECK(outcome("unwired") == 1.0);
    }

    SECTION("the confirmation is read per dispatch, never cached with the candidate list") {
        directory = std::unordered_map<std::string, std::string>{{agent, "s-old"}};
        CHECK(r2.ids_missing_plugin("echo", "sql") == withheld);
        // The agent re-registers INSIDE the candidate cache's TTL: the very next dispatch sends.
        directory = std::unordered_map<std::string, std::string>{{agent, "s-new"}};
        CHECK(r2.ids_missing_plugin("echo", "sql") == none);
        CHECK(directory_reads.load() == 2);
    }

    SECTION("a local session still wins and no confirmation is needed for it") {
        directory = std::unordered_map<std::string, std::string>{{agent, "s-old"}};
        auto info = make_agent_info(agent, "linux", "h");
        info.add_plugins()->set_name("os_info"); // this replica's own session lacks "echo" too
        (void)r2.register_agent(info);
        CHECK(r2.ids_missing_plugin("echo", "sql") == withheld); // judged locally
        CHECK(directory_reads.load() == 0);
    }
}

// The confirmation reader is unwired at server stop while dispatch threads may still be inside
// `ids_missing_plugin`. The registry copies the std::function under its mutex and calls the copy
// with no lock held, so a reconfigure racing a call is a data-race-free swap (a TSan target).
TEST_CASE("ids_missing_plugin tolerates the confirmation reader being rewired concurrently",
          "[server][ha][presence][plugin_visibility]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    registry.configure_presence(
        [](std::chrono::seconds)
            -> std::expected<std::vector<yuzu::server::PresenceIdentity>, yuzu::server::PresenceReadError> {
            return std::vector<yuzu::server::PresenceIdentity>{yuzu::server::PresenceIdentity{.agent_id = "yuzu_test_cc_a"},
                                                  yuzu::server::PresenceIdentity{.agent_id = "yuzu_test_cc_b"}};
        },
        std::chrono::hours(1));
    registry.configure_presence_plugin_reader(
        [](std::chrono::seconds, std::string_view)
            -> std::expected<std::vector<yuzu::server::PluginAbsence>, yuzu::server::PresenceReadError> {
            return std::vector<yuzu::server::PluginAbsence>{{"yuzu_test_cc_a", "S"},
                                                              {"yuzu_test_cc_b", "S"}};
        });
    const auto confirm_all = [](std::span<const yuzu::server::PluginAbsence> claims)
        -> std::optional<std::unordered_set<std::string>> {
        std::unordered_set<std::string> ids;
        for (const auto& c : claims)
            ids.insert(c.agent_id);
        return ids;
    };
    registry.configure_route_session_reader(confirm_all);

    std::atomic<bool> stop{false};
    std::atomic<int> calls{0};
    std::atomic<int> torn{0};
    std::vector<std::thread> readers;
    // Joins on every exit, including a failed REQUIRE (a joinable thread destroyed by the unwind
    // would std::terminate the whole binary).
    struct Joiner {
        std::atomic<bool>& stop;
        std::vector<std::thread>& threads;
        ~Joiner() {
            stop = true;
            for (auto& t : threads)
                if (t.joinable())
                    t.join();
        }
    } joiner{stop, readers};
    for (int i = 0; i < 4; ++i)
        readers.emplace_back([&] {
            while (!stop.load()) {
                const auto missing = registry.ids_missing_plugin("echo", "sql");
                // Either rewired state is a valid answer: confirmed (both) or unwired (none).
                if (missing.size() != 0 && missing.size() != 2)
                    ++torn;
                ++calls;
            }
        });
    for (int i = 0; i < 2000; ++i) {
        registry.configure_route_session_reader(i % 2 == 0 ? yuzu::server::RouteSessionConfirmFn{} : yuzu::server::RouteSessionConfirmFn{confirm_all});
        std::this_thread::yield();
    }
    stop = true;
    for (auto& t : readers)
        t.join();
    CHECK(calls.load() > 0);
    CHECK(torn.load() == 0); // every answer seen during the rewiring was one of the two valid ones
    registry.configure_route_session_reader(confirm_all);
    registry.expire_presence_cache_for_test();
    CHECK(registry.ids_missing_plugin("echo", "sql").size() == 2);
}

// The admission cap: a dispatch burst must not be able to put an unbounded number of confirmation
// reads (each a pool lease and fleet-sized arrays) in flight. A caller past the cap withholds
// nothing and is counted `shed`.
TEST_CASE("ids_missing_plugin sheds a confirmation past the in-flight cap and fails open",
          "[server][ha][presence][plugin_visibility]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    registry.configure_presence(
        [](std::chrono::seconds)
            -> std::expected<std::vector<yuzu::server::PresenceIdentity>,
                             yuzu::server::PresenceReadError> {
            return std::vector<yuzu::server::PresenceIdentity>{
                yuzu::server::PresenceIdentity{.agent_id = "yuzu_test_shed_a"}};
        },
        std::chrono::hours(1));
    registry.configure_presence_plugin_reader(
        [](std::chrono::seconds, std::string_view)
            -> std::expected<std::vector<yuzu::server::PluginAbsence>,
                             yuzu::server::PresenceReadError> {
            return std::vector<yuzu::server::PluginAbsence>{{"yuzu_test_shed_a", "S"}};
        });
    std::atomic<int> entered{0};
    std::atomic<bool> release{true}; // open while the candidate cache is primed below
    registry.configure_route_session_reader(
        [&](std::span<const yuzu::server::PluginAbsence> claims)
            -> std::optional<std::unordered_set<std::string>> {
            ++entered;
            while (!release.load())
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            std::unordered_set<std::string> ids;
            for (const auto& c : claims)
                ids.insert(c.agent_id);
            return ids;
        });
    const auto outcome = [&](const char* o) {
        return metrics.counter("yuzu_server_plugin_absence_confirm_total", {{"outcome", o}})
            .value();
    };
    // Prime the per-plugin candidate cache so the callers below do not race its single-flight
    // refresh (a caller that loses it fails open before the confirmation, which is not what this
    // test is about), then close the gate so the next confirmations block inside the reader.
    REQUIRE(registry.ids_missing_plugin("echo", "sql") ==
            std::unordered_set<std::string>{"yuzu_test_shed_a"});
    entered = 0;
    release = false;
    std::vector<std::thread> blocked;
    struct Joiner {
        std::atomic<bool>& release;
        std::vector<std::thread>& threads;
        ~Joiner() {
            release = true;
            for (auto& t : threads)
                if (t.joinable())
                    t.join();
        }
    } joiner{release, blocked};
    for (int i = 0; i < 2; ++i)
        blocked.emplace_back([&] { (void)registry.ids_missing_plugin("echo", "sql"); });
    const auto started = std::chrono::steady_clock::now();
    while (entered.load() < 2 &&
           std::chrono::steady_clock::now() - started < std::chrono::seconds(10))
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    REQUIRE(entered.load() == 2);
    // The cap (2) is full: a third caller is shed and withholds nothing, without waiting.
    CHECK(registry.ids_missing_plugin("echo", "sql").empty());
    CHECK(entered.load() == 2); // it never reached the reader
    CHECK(outcome("shed") == 1.0);
    // Shedding must not disturb the in-flight count: shed more times than the cap, then free the
    // slots and the next call must still be admitted.
    CHECK(registry.ids_missing_plugin("echo", "sql").empty());
    CHECK(registry.ids_missing_plugin("echo", "sql").empty());
    CHECK(outcome("shed") == 3.0);
    release = true;
    for (auto& t : blocked)
        t.join();
    // With the readers free again the slot is released and the next call is admitted.
    CHECK(registry.ids_missing_plugin("echo", "sql") ==
          std::unordered_set<std::string>{"yuzu_test_shed_a"});
    CHECK(outcome("shed") == 3.0);
}

// A direct register writes no route row, so an agent that registers on THIS replica while the
// confirmation read is in flight can still be confirmed by an older routable row. Local wins, and
// is re-checked after the read.
TEST_CASE("ids_missing_plugin does not withhold an agent that became local during the read",
          "[server][ha][presence][plugin_visibility]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    const std::string agent = "yuzu_test_local_race";
    registry.configure_presence(
        [&](std::chrono::seconds)
            -> std::expected<std::vector<yuzu::server::PresenceIdentity>,
                             yuzu::server::PresenceReadError> {
            return std::vector<yuzu::server::PresenceIdentity>{
                yuzu::server::PresenceIdentity{.agent_id = agent},
                yuzu::server::PresenceIdentity{.agent_id = "yuzu_test_local_race_other"}};
        },
        std::chrono::hours(1));
    registry.configure_presence_plugin_reader(
        [&](std::chrono::seconds, std::string_view)
            -> std::expected<std::vector<yuzu::server::PluginAbsence>,
                             yuzu::server::PresenceReadError> {
            return std::vector<yuzu::server::PluginAbsence>{{agent, "S"},
                                                              {"yuzu_test_local_race_other", "S"}};
        });
    // The test reader stands in for a slow read: it lets the agent register locally mid-call (the
    // production reader never calls back into the registry; the registry holds no lock here).
    registry.configure_route_session_reader(
        [&](std::span<const yuzu::server::PluginAbsence> claims)
            -> std::optional<std::unordered_set<std::string>> {
            auto info = make_agent_info(agent, "linux", "h");
            info.add_plugins()->set_name("echo");
            (void)registry.register_agent(info);
            std::unordered_set<std::string> ids;
            for (const auto& c : claims)
                ids.insert(c.agent_id);
            return ids;
        });
    const auto missing = registry.ids_missing_plugin("echo", "sql");
    CHECK(missing == std::unordered_set<std::string>{"yuzu_test_local_race_other"});
    const auto outcome = [&](const char* o) {
        return metrics.counter("yuzu_server_plugin_absence_confirm_total", {{"outcome", o}})
            .value();
    };
    CHECK(outcome("withheld") == 1.0);      // the other agent
    CHECK(outcome("not_confirmed") == 1.0); // the agent that became local during the read
}

// A held `stream_mu` means the session's connection fields are being read or published: it must
// read as HAVING a path and the dispatch gate must not block behind it.
TEST_CASE("no-delivery-path predicates never block behind a held stream_mu",
          "[server][dispatch][ha]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("yuzu_test_trylock", "linux", "h"));
    REQUIRE(registry.lacks_local_delivery_path("yuzu_test_trylock")); // no path while unlocked
    auto sess = registry.get_session("yuzu_test_trylock");
    REQUIRE(sess != nullptr);

    std::atomic<bool> locked{false};
    std::atomic<bool> done{false};
    std::thread holder([&] {
        std::lock_guard lock(sess->stream_mu);
        locked = true;
        while (!done.load())
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
    });
    while (!locked.load())
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    // Returns immediately (never blocks) and reports "has a path" while the lock is held. Run in a
    // task with a bounded wait: a blocking lock would otherwise hang the test instead of failing it.
    auto probe = std::async(std::launch::async, [&] {
        return std::array<bool, 3>{registry.lacks_local_delivery_path("yuzu_test_trylock"),
                                   registry.needs_directory_consult("yuzu_test_trylock"),
                                   registry.has_remote_presence({"yuzu_test_trylock"})};
    });
    const bool returned = probe.wait_for(std::chrono::seconds(10)) == std::future_status::ready;
    done = true; // let the holder go either way, so a blocked probe can finish and join
    holder.join();
    REQUIRE(returned);
    CHECK(probe.get() == std::array<bool, 3>{false, false, false});
    CHECK(registry.lacks_local_delivery_path("yuzu_test_trylock")); // back to no path
}

// The interleaving that matters for the lock order (`stream_mu` then `gw_pending_mu_`): a command is
// being sent through the directory while the session's CONNECTED publishes its placement. Whichever
// wins, a command that was reported queued is queued exactly once, and never as a ghost entry. This
// is a crash/deadlock/TSan probe, NOT closure evidence for the capability-check bypass: a bypass
// would still queue exactly one entry. The deterministic closure test is `send_via_directory sends
// a session that gained a delivery path through send_to` (test_dispatch_confined_arms.cpp).
TEST_CASE("send_via_directory racing set_gateway_route queues each accepted command exactly once",
          "[server][dispatch][ha]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    for (int round = 0; round < 200; ++round) {
        const std::string id = "yuzu_test_race_" + std::to_string(round);
        (void)registry.register_agent(make_agent_info(id, "linux", "h"));
        auto cmd = yuzu::server::detail::ClassifiedCommandTestAccess::make([&] {
            ::yuzu::agent::v1::CommandRequest c;
            c.set_command_id("race-" + std::to_string(round));
            c.set_plugin("os_info");
            c.set_action("version");
            c.set_dispatch_tag("v1|ro|none|0123456789abcdef0123456789abcdef");
            return c;
        }());
        std::atomic<bool> go{false};
        std::thread connected([&] {
            while (!go.load())
                std::this_thread::yield();
            (void)registry.set_gateway_route(
                id, /*session_id=*/{}, "test-gateway",
                {std::string(yuzu::server::detail::kGatewayWireCapabilityDispatchTagV1)});
        });
        struct JoinGuard {
            std::thread& t;
            ~JoinGuard() {
                if (t.joinable())
                    t.join();
            }
        } join_guard{connected};
        go = true;
        const bool sent = registry.send_via_directory(id, cmd, "cluster-stale");
        connected.join();
        const auto pending = registry.drain_gateway_pending();
        CHECK(pending.size() == (sent ? 1u : 0u)); // reported queued <=> exactly one entry
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// #4981 PR-1 (Finding B): presence-store degradation must be type-distinguishable
// from "confirmed zero presence-only agents" all the way up to evaluate_scope.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("HA WS-5: evaluate_scope (fleet-wide) ABORTS PresenceDegraded on a genuine "
          "presence-store failure, never a silently-narrowed match set (#4981 PR-1 B)",
          "[pg][ha][presence][failclosed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, presence_tpl);
    PgPool short_lock_pool{{.conninfo = db.dsn(), .size = 2, .lock_timeout_ms = 100}};
    REQUIRE(short_lock_pool.valid());
    OfflineEndpointStore degraded_store{short_lock_pool};
    REQUIRE(degraded_store.is_open());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    registry.configure_presence(&degraded_store, std::chrono::hours(1));
    (void)registry.register_agent(make_agent_info("local-agent", "linux", "local-host"));

    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(yuzu::server::pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);
    REQUIRE(yuzu::server::pg::exec_params(
                locker.get(), "LOCK TABLE endpoint_state.endpoints IN ACCESS EXCLUSIVE MODE",
                std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    auto parsed = yuzu::scope::parse(R"(ostype == "linux")");
    REQUIRE(parsed.has_value());
    auto matched = registry.evaluate_scope(*parsed, nullptr);
    REQUIRE_FALSE(matched.has_value());
    CHECK(matched.error().kind == ScopeEvalError::Kind::PresenceDegraded);

    REQUIRE(yuzu::server::pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);
}

TEST_CASE("HA WS-5: evaluate_scope ABORTS PresenceDegraded on a DROP-TABLE-class presence "
          "failure too (#4981 PR-1 B)",
          "[pg][ha][presence][failclosed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, presence_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    OfflineEndpointStore store{pool};
    REQUIRE(store.is_open());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    registry.configure_presence(&store, std::chrono::hours(1));
    (void)registry.register_agent(make_agent_info("local-agent", "linux", "local-host"));

    {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult r{PQexec(conn.get(), "DROP TABLE endpoint_state.endpoints CASCADE")};
        REQUIRE(r.ok());
    }

    auto parsed = yuzu::scope::parse(R"(ostype == "linux")");
    REQUIRE(parsed.has_value());
    auto matched = registry.evaluate_scope(*parsed, nullptr);
    REQUIRE_FALSE(matched.has_value());
    CHECK(matched.error().kind == ScopeEvalError::Kind::PresenceDegraded);
}

TEST_CASE("HA WS-5: evaluate_scope_local SUCCEEDS with local-only matches under the SAME "
          "presence degradation that aborts evaluate_scope (Guardian-collateral-safety, "
          "#4981 PR-1 B4)",
          "[pg][ha][presence][failclosed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, presence_tpl);
    PgPool short_lock_pool{{.conninfo = db.dsn(), .size = 2, .lock_timeout_ms = 100}};
    REQUIRE(short_lock_pool.valid());
    OfflineEndpointStore degraded_store{short_lock_pool};
    REQUIRE(degraded_store.is_open());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    registry.configure_presence(&degraded_store, std::chrono::hours(1));
    (void)registry.register_agent(make_agent_info("local-agent", "linux", "local-host"));

    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(yuzu::server::pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);
    REQUIRE(yuzu::server::pg::exec_params(
                locker.get(), "LOCK TABLE endpoint_state.endpoints IN ACCESS EXCLUSIVE MODE",
                std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    auto parsed = yuzu::scope::parse(R"(ostype == "linux")");
    REQUIRE(parsed.has_value());

    // evaluate_scope_local NEVER consults presence at all, so it succeeds
    // with the local match regardless — this is the regression-prevention
    // property the three Guardian push call sites depend on: a
    // presence-store outage must never periodically disarm a scoped rule.
    //
    // #4981 PR-1 (gov Gate 5 chaos-injector UP-12, gov Gate 8 quality-
    // engineer re-verify): success alone doesn't distinguish "never
    // consults presence" from "consults it, gets an error, and silently
    // ignores the result" — both look identical from the return value.
    // OfflineEndpointStore isn't a mockable interface, so prove it by
    // TIMING instead: the table is held under an ACCESS EXCLUSIVE lock with
    // only a 100ms `lock_timeout_ms` on the store's pool, so any attempted
    // query would block for up to that long before failing. A call that
    // returns in a small fraction of that window never reached the lock at
    // all — but ONLY if the presence cache is genuinely cold at this point:
    // `AgentRegistry::live_presence()` negative-caches a failed read for
    // `kPresenceCacheTtl` (3s), so calling this AFTER a fleet-wide
    // `evaluate_scope` (below) would measure a cache HIT regardless of
    // whether evaluate_scope_local's implementation is correct — an
    // empirically-confirmed false-green the first version of this test
    // shipped with (a mutation injecting the exact "consults presence and
    // discards the error" bug into evaluate_scope_local passed unchanged).
    // This call MUST run first, against the registry's still-epoch,
    // never-yet-populated cache, for the timing bound to mean anything.
    const auto t0 = std::chrono::steady_clock::now();
    auto local_matched = registry.evaluate_scope_local(*parsed, nullptr);
    const auto elapsed = std::chrono::steady_clock::now() - t0;
    REQUIRE(local_matched.has_value());
    REQUIRE(local_matched->size() == 1);
    CHECK((*local_matched)[0] == "local-agent");
    CHECK(elapsed < std::chrono::milliseconds(50));

    // The primary, presence-consulting entry point aborts under this exact
    // degradation — checked second and deliberately, now that the timing
    // proof above no longer depends on running before this call warms the
    // cache.
    auto fleet_matched = registry.evaluate_scope(*parsed, nullptr);
    REQUIRE_FALSE(fleet_matched.has_value());
    CHECK(fleet_matched.error().kind == ScopeEvalError::Kind::PresenceDegraded);

    REQUIRE(yuzu::server::pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);
}

TEST_CASE("HA WS-5: has_any_reachable() returns true under a degraded presence read even "
          "with zero local agents (#4981 PR-1 B5)",
          "[pg][ha][presence][failclosed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, presence_tpl);
    PgPool short_lock_pool{{.conninfo = db.dsn(), .size = 2, .lock_timeout_ms = 100}};
    REQUIRE(short_lock_pool.valid());
    OfflineEndpointStore degraded_store{short_lock_pool};
    REQUIRE(degraded_store.is_open());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    registry.configure_presence(&degraded_store, std::chrono::hours(1));
    // Deliberately ZERO local agents registered.

    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(yuzu::server::pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);
    REQUIRE(yuzu::server::pg::exec_params(
                locker.get(), "LOCK TABLE endpoint_state.endpoints IN ACCESS EXCLUSIVE MODE",
                std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    CHECK_FALSE(registry.has_any());
    // A degraded presence read must let the request proceed (so the ladder
    // can produce the specific PresenceDegraded reason) rather than a
    // confusingly-wrong "no agent connected" — see has_any_reachable()'s own
    // doc comment.
    CHECK(registry.has_any_reachable());

    REQUIRE(yuzu::server::pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);
}

TEST_CASE("HA WS-5: live_presence()'s negative cache serves a degraded read back within "
          "the TTL window — one real query, not one per caller (#4981 PR-1 B2)",
          "[pg][ha][presence][failclosed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, presence_tpl);
    PgPool short_lock_pool{{.conninfo = db.dsn(), .size = 2, .lock_timeout_ms = 100}};
    REQUIRE(short_lock_pool.valid());
    OfflineEndpointStore degraded_store{short_lock_pool};
    REQUIRE(degraded_store.is_open());
    yuzu::MetricsRegistry metrics;
    degraded_store.set_metrics(&metrics);

    EventBus bus;
    AgentRegistry registry(bus, metrics);
    registry.configure_presence(&degraded_store, std::chrono::hours(1));

    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(yuzu::server::pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);
    REQUIRE(yuzu::server::pg::exec_params(
                locker.get(), "LOCK TABLE endpoint_state.endpoints IN ACCESS EXCLUSIVE MODE",
                std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    // Two calls back-to-back, both well within the 3s kPresenceCacheTtl
    // window — the second must be served from the NEGATIVE cache, not issue
    // a second real (failing) query.
    auto parsed = yuzu::scope::parse(R"(ostype == "linux")");
    REQUIRE(parsed.has_value());
    auto first = registry.evaluate_scope(*parsed, nullptr);
    REQUIRE_FALSE(first.has_value());
    auto second = registry.evaluate_scope(*parsed, nullptr);
    REQUIRE_FALSE(second.has_value());

    CHECK(metrics
              .counter("yuzu_server_agent_presence_store_failed_total",
                       {{"op", "query_live_ids"}, {"reason", "db_error"}})
              .value() == 1);

    REQUIRE(yuzu::server::pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);
}

TEST_CASE("HA WS-5: evaluate_scope ABORTS PresenceDegraded when query_live_ids reports "
          "Truncated, succeeds normally exactly at kQueryRowCap (#4981 PR-1 B1/B)",
          "[pg][ha][presence][slow][failclosed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, presence_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    OfflineEndpointStore store{pool};
    REQUIRE(store.is_open());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    registry.configure_presence(&store, std::chrono::hours(1));

    PgConn conn{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);

    auto parsed = yuzu::scope::parse(R"(ostype == "linux")");
    REQUIRE(parsed.has_value());

    SECTION("kQueryRowCap + 1 rows: PresenceDegraded, never a silently-partial match set") {
        std::string sql =
            "INSERT INTO endpoint_state.endpoints (agent_id, hostname, os, last_heartbeat_ms, "
            "session_id) "
            "SELECT 'cap-'||g, 'h', 'linux', 0, 's' FROM generate_series(1, " +
            std::to_string(OfflineEndpointStore::kQueryRowCap + 1) + ") g";
        PgResult ins{PQexec(conn.get(), sql.c_str())};
        REQUIRE(ins.ok());

        auto matched = registry.evaluate_scope(*parsed, nullptr);
        REQUIRE_FALSE(matched.has_value());
        CHECK(matched.error().kind == ScopeEvalError::Kind::PresenceDegraded);
    }

    SECTION("exactly kQueryRowCap rows: succeeds normally") {
        std::string sql =
            "INSERT INTO endpoint_state.endpoints (agent_id, hostname, os, last_heartbeat_ms, "
            "session_id) "
            "SELECT 'cap-'||g, 'h', 'linux', 0, 's' FROM generate_series(1, " +
            std::to_string(OfflineEndpointStore::kQueryRowCap) + ") g";
        PgResult ins{PQexec(conn.get(), sql.c_str())};
        REQUIRE(ins.ok());

        auto matched = registry.evaluate_scope(*parsed, nullptr);
        REQUIRE(matched.has_value());
        CHECK(matched->size() == static_cast<std::size_t>(OfflineEndpointStore::kQueryRowCap));
    }
}

// #7553: a gateway session has nothing to cancel, so the reaper marks it quiet instead.
TEST_CASE("online_ids leaves out a quiet gateway session until it is heard from again",
          "[ha][presence][guardian]") {
    using yuzu::server::PresenceIdentity;
    yuzu::MetricsRegistry metrics;
    EventBus bus;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("gw-1", "linux", "h1"));
    CHECK(contains(registry.online_ids(), "gw-1"));

    registry.reap_stale_sessions(std::chrono::seconds(-1)); // everything is stale
    CHECK_FALSE(contains(registry.online_ids(), "gw-1"));
    CHECK(contains(registry.all_ids(), "gw-1")); // still registered

    SECTION("activity brings it back") {
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        registry.touch_activity("gw-1");
        CHECK(contains(registry.online_ids(), "gw-1"));
    }

    SECTION("a live presence row still counts it, once") {
        registry.configure_presence(
            [](std::chrono::seconds)
                -> std::expected<std::vector<PresenceIdentity>, PresenceReadError> {
                return std::vector<PresenceIdentity>{{"gw-1", "h1", "linux", "1", "x86_64"}};
            },
            std::chrono::seconds(90));
        CHECK(registry.online_ids() == std::vector<std::string>{"gw-1"});
    }
}

// #7553: the online list server.cpp hands GuardianApi. A degraded presence read must not come
// through as the narrower local-only list.
TEST_CASE("guardian online agents: degraded presence is nullopt, never the local list",
          "[ha][presence][guardian]") {
    using yuzu::server::PresenceIdentity;
    yuzu::MetricsRegistry metrics;
    EventBus bus;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("local-1", "linux", "h1"));
    const auto online = yuzu::server::make_registry_online_agents(registry);

    SECTION("healthy presence: local and remote") {
        registry.configure_presence(
            [](std::chrono::seconds)
                -> std::expected<std::vector<PresenceIdentity>, PresenceReadError> {
                return std::vector<PresenceIdentity>{{"remote-1", "h2", "linux", "1", "x86_64"}};
            },
            std::chrono::seconds(90));
        const auto ids = online();
        REQUIRE(ids.has_value());
        CHECK(contains(*ids, "local-1"));
        CHECK(contains(*ids, "remote-1"));
    }

    SECTION("a quiet gateway session is not counted") {
        registry.reap_stale_sessions(std::chrono::seconds(-1));
        const auto ids = online();
        REQUIRE(ids.has_value());
        CHECK_FALSE(contains(*ids, "local-1"));
    }

    SECTION("degraded presence") {
        registry.configure_presence(
            [](std::chrono::seconds)
                -> std::expected<std::vector<PresenceIdentity>, PresenceReadError> {
                return std::unexpected(PresenceReadError::DbError);
            },
            std::chrono::seconds(90));
        CHECK_FALSE(online().has_value());
    }
}
