/**
 * test_dex_api.cpp — the FIFTH per-family in-process API seam for the
 * presentation/core/engine split (ADR-0031, WS-A4), copying the
 * `verify_api`/`test_verify_api.cpp` template. `LocalDexApi` (dex_api.cpp) is
 * the DEX signals/experience-score assembly moved behind the `DexApi` seam:
 * the 9 builder-backed resources forward to the shared `build_dex_*_model`
 * helpers (deriving `since`/`fleet` internally), and the 3 builder-less ones
 * (signals/scope/signal_detail) make the same raw store reads the handler
 * assembled inline. Each case asserts the seam is behaviour-preserving —
 * PARITY with the direct builder/store read it wraps — plus the null-store
 * degrade. Reached only through the public `DexApi` interface + the
 * `make_local_dex_api` factory, exactly as a real presentation/MCP caller
 * will use it (`LocalDexApi` is private to dex_api.cpp).
 */

#include "dex_api_local.hpp"

#include "dex_apps_ui.hpp"             // render_dex_apps_fragment: the panel each cause reaches
#include "dex_read_builders.hpp"        // build_dex_*_model parity oracles (store-reaching)
#include "dex_read_model.hpp"          // the pure model structs
#include "dex_routes.hpp"              // dex_iso_since / dex_window_to_days
#include "dex_score_policy_json.hpp"   // dex_policy_in_force_from_stored
#include "guaranteed_state_store.hpp"  // seed + direct-read parity oracles
#include "key_provider.hpp"            // FileKeyProvider -- the real RuntimeConfigStore below
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"              // PgConn/PgResult -- the DROP-TABLE degrade tests below
#include "pg/secret_codec.hpp"
#include "runtime_config_store.hpp"    // the real policy store behind the production reader

#include "../test_helpers.hpp"
#include "../test_log_capture.hpp"

#include <libpq-fe.h>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <latch>
#include <cstdio>
#include <expected>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <catch2/catch_approx.hpp>
#include <catch2/catch_test_macros.hpp>

using yuzu::server::build_dex_device_score_model;
using yuzu::server::DexFleet;
using yuzu::server::GuaranteedStateEventRow;
using yuzu::server::GuaranteedStateStore;
using yuzu::server::make_local_dex_api;
using yuzu::server::pg::PgPool;
using Catch::Approx;

namespace {

yuzu::test::PgTestTemplate dex_api_tpl{"dexapi", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    GuaranteedStateStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("dexapi template: store failed to migrate");
    // Also carry the runtime_config schema (and the secrets schema its constructor
    // registers against), so a clone can open a real RuntimeConfigStore. Same recipe
    // as test_config_routes.cpp's cfgroutes template.
    yuzu::test::TempDir keys{"yuzu_test_keys_"};
    yuzu::server::FileKeyProvider provider(keys.path);
    yuzu::server::pg::SecretCodec codec(provider);
    PgPool rc_pool{{.conninfo = dsn, .size = 1}};
    yuzu::server::RuntimeConfigStore rc{rc_pool, codec};
    if (!rc.is_open())
        throw std::runtime_error("dexapi template: runtime config store failed to migrate");
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    if (PQstatus(conn.get()) != CONNECTION_OK)
        throw std::runtime_error("dexapi template: connect failed");
    if (!codec.init(conn.get()).has_value())
        throw std::runtime_error("dexapi template: codec init failed");
    yuzu::server::pg::PgResult reset{PQexec(conn.get(), "DELETE FROM secrets.kek_meta")};
    if (!reset.ok())
        throw std::runtime_error("dexapi template: kek_meta reset failed");
}};

void seed_crash(GuaranteedStateStore& store, const std::string& id, const std::string& agent,
                const std::string& proc, const std::string& plat, const std::string& ts) {
    GuaranteedStateEventRow e;
    e.event_id = id;
    e.rule_id = "__observation__";
    e.agent_id = agent;
    e.event_type = "process.crashed";
    e.severity = "info";
    e.detail_json = "{\"subject\":\"" + proc + "\",\"reason\":\"0xC0000005\",\"symbolic\":"
                    "\"ACCESS_VIOLATION\",\"component\":\"ntdll.dll\",\"platform\":\"" + plat +
                    "\"}";
    e.timestamp = ts;
    REQUIRE(store.insert_event(e));
}

// Like seed_crash, but any observation type and a reported app file version.
void seed_obs_v(GuaranteedStateStore& store, const std::string& id, const std::string& agent,
                const std::string& proc, const std::string& type, const std::string& version,
                const std::string& ts, const std::string& platform = "windows") {
    GuaranteedStateEventRow e;
    e.event_id = id;
    e.rule_id = "__observation__";
    e.agent_id = agent;
    e.event_type = type;
    e.severity = "info";
    e.detail_json = "{\"subject\":\"" + proc + "\",\"reason\":\"0xC0000005\",\"symbolic\":"
                    "\"ACCESS_VIOLATION\",\"component\":\"ntdll.dll\",\"platform\":\"" + platform + "\","
                    "\"version\":\"" + version + "\"}";
    e.timestamp = ts;
    REQUIRE(store.insert_event(e));
}

// Seed dates anchored a few days back from *now* so they stay inside the
// default 7d window (same rationale as test_dex_routes.cpp's kDayA/kDayB).
const std::string kTs = yuzu::server::dex_iso_since(2).substr(0, 10) + "T12:00:00Z";

} // namespace

TEST_CASE("DexApi: null store is the honest degrade, never a throw", "[pg][dex_api]") {
    // The macro gates on PG availability (skip locally when unset), but this
    // case exercises the null-store path — no seeding needed.
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    auto api = make_local_dex_api(/*store=*/nullptr, /*fleet_fn=*/{});

    CHECK(api->signals("7d", "").empty());
    CHECK(api->scope("7d").empty());
    const auto detail = api->signal_detail("process.crashed", "7d", "", 50);
    CHECK(detail.subjects.empty());
    CHECK(detail.by_os.empty());
    CHECK(detail.devices.empty());
    CHECK(detail.by_day.empty());
    // Builder-backed degrade: score unavailable, empty model — never a crash.
    CHECK(api->device_score("a1", "7d").score == -1);
    CHECK(api->apps("7d").apps.empty());
    CHECK(api->apps("7d").degraded); // a null store is a degrade, never an empty healthy list
}

// An unknown platform scope is refused before any store, policy or fleet work, so no
// Postgres is needed. The refusal warning is constant text (no token echo) and throttled:
// the immediate repeat is demoted (RefusalLogThrottle's interval is 60 s).
TEST_CASE("DexApi: apps with an unknown platform scope degrades invalid_scope and warns once",
          "[dex][dex_api]") {
    auto api = make_local_dex_api(/*store=*/nullptr, /*fleet_fn=*/{});
    std::string log;
    {
        yuzu::test::LogCapture cap;
        for (int i = 0; i < 2; ++i) {
            const auto m = api->apps("7d", "darwin");
            CHECK(m.degraded);
            CHECK(m.degraded_reason == "invalid_scope");
        }
        cap.stop();
        log = cap.text();
    }
    const std::string line = "DexApi::apps: platform scope refused (invalid_scope)";
    std::size_t n = 0;
    for (auto p = log.find(line); p != std::string::npos; p = log.find(line, p + 1))
        ++n;
    CHECK(n == 1);
    CHECK(log.find("darwin") == std::string::npos);
}

// An unavailable policy answers before the fleet snapshot is taken (no wasted work). No
// store is needed: the policy branch decides, so this runs in the non-Postgres suite.
TEST_CASE("DexApi: apps with an unavailable policy never takes the fleet snapshot",
          "[dex][dex_api]") {
    int fleet_calls = 0;
    auto api = make_local_dex_api(
        /*store=*/nullptr,
        [&fleet_calls] {
            ++fleet_calls;
            return yuzu::server::DexFleet{};
        },
        []() -> std::expected<yuzu::server::DexPolicyInForce, std::string> {
            return std::unexpected(std::string("store down"));
        });
    const auto m = api->apps("7d");
    CHECK(m.degraded);
    CHECK(m.degraded_reason == "score_policy_unavailable");
    CHECK(fleet_calls == 0);
}

TEST_CASE("DexApi: signals/scope/signal_detail match the direct store reads", "[pg][dex_api]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_crash(store, "e1", "a1", "notepad.exe", "windows", kTs);
    seed_crash(store, "e2", "a2", "notepad.exe", "windows", kTs);

    auto api = make_local_dex_api(&store, {});
    const std::string since = yuzu::server::dex_iso_since(yuzu::server::dex_window_to_days("7d"));

    // signals == store.dex_signal_summary(since, "")
    const auto via_api = api->signals("7d", "");
    const auto via_store = store.dex_signal_summary(since, "");
    REQUIRE(via_api.size() == via_store.size());
    REQUIRE_FALSE(via_api.empty());
    CHECK(via_api.front().obs_type == via_store.front().obs_type);
    CHECK(via_api.front().count == via_store.front().count);
    CHECK(via_api.front().distinct_devices == via_store.front().distinct_devices);

    // scope == store.dex_os_signal_scope(since)
    CHECK(api->scope("7d").size() == store.dex_os_signal_scope(since).size());

    // signal_detail bundles the four raw reads unchanged
    const auto detail = api->signal_detail("process.crashed", "7d", "", 50);
    CHECK(detail.subjects.size() == store.dex_signal_subjects("process.crashed", since, 50, "").size());
    CHECK(detail.devices.size() == store.dex_signal_devices("process.crashed", since, 50, "").size());
    CHECK(detail.by_day.size() == store.dex_signal_by_day("process.crashed", since, "").size());
    // notepad.exe crashed on two devices -> the most-affected list names both
    CHECK(detail.devices.size() == 2);
}

// WS-A4 PR-1 Gate 7 fix round (arch-1/sec8-1/sec8-2,
// "aggregates GLOBAL-ONLY"): signal_detail's `visible` post-limit filter
// (ADR-0031 WS-A4 PR-1 decision 3) was REMOVED, permanently — there is no
// confinement-scope concept left on this method to engage or refuse.
// REST/MCP gate this resource on the bare `GuaranteedState:Read`
// permission (a global grant; with RBAC off, any authenticated non-service/non-engine session only; round-3 revert,
// never `fleet_read_fn`) plus their own service-scoped-token denial, since
// subjects/by_os/by_day stay fleet-wide aggregates a per-row devices[]
// filter can never confine (ADR-0017 INV-3). The former "confines
// devices[] to the visible set, post-limit" test asserted exactly the
// removed parameter and is gone with it — see dex_api.hpp's own doc
// comment on `signal_detail` for the full rationale.

TEST_CASE("DexApi: device_score matches the shared builder (seam is a pure forward)",
          "[pg][dex_api]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_crash(store, "e1", "a1", "notepad.exe", "windows", kTs);

    auto api = make_local_dex_api(&store, {});
    const std::string since = yuzu::server::dex_iso_since(yuzu::server::dex_window_to_days("7d"));

    const auto via_api = api->device_score("a1", "7d");
    const auto via_builder = build_dex_device_score_model(&store, "a1", "7d", since);
    CHECK(via_api.agent_id == via_builder.agent_id);
    CHECK(via_api.window == via_builder.window);
    CHECK(via_api.score == via_builder.score);
    CHECK(via_api.signals.size() == via_builder.signals.size());
    CHECK_FALSE(via_api.degraded);
}

// #4855: a WIRED store whose signal-summary read DEGRADES (not merely
// null/unopened) must render score=-1, signals empty AND degraded=true —
// the pre-fix bug was exactly this case reading as a perfectly healthy
// score-100 with no signals. DROP TABLE on a second connection forces a
// genuine query-level failure while the store itself stays open (same
// technique test_guardian_routes.cpp uses for the Guardian census reads).
TEST_CASE("DexApi: device_score on a degraded signal-summary read reports "
          "score=-1 and degraded=true, never a fabricated healthy score",
          "[pg][dex_api][degraded]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_crash(store, "e1", "a1", "notepad.exe", "windows", kTs);

    {
        yuzu::server::pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE guaranteed_state_store.guardian_observations")};
        REQUIRE(d.ok());
    }

    auto api = make_local_dex_api(&store, {});
    const auto via_api = api->device_score("a1", "7d");
    CHECK(via_api.score == -1);
    CHECK(via_api.signals.empty());
    CHECK(via_api.degraded);

    // The pure dex_device_score(...) oracle the health-fragment/overview
    // per-device loops call must ALSO report -1 on this same degrade, not
    // just the builder above (closing the same bug on the fleet-scale path).
    const std::string since = yuzu::server::dex_iso_since(yuzu::server::dex_window_to_days("7d"));
    CHECK(yuzu::server::dex_device_score(&store, "a1", since) == -1);
}

TEST_CASE("DexApi: fleet-dependent reads use the injected FleetFn", "[pg][dex_api]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());

    // A non-empty fleet denominator flows through health()/trends()/overview();
    // an empty FleetFn degrades to DexFleet{} (the honest no-data denominator).
    bool fleet_called = false;
    auto api = make_local_dex_api(&store, [&]() -> DexFleet {
        fleet_called = true;
        return DexFleet{1, 1, {"windows"}};
    });
    (void)api->overview("7d");
    CHECK(fleet_called); // the seam obtains the fleet from the injected FleetFn
}

// Direct DexApi-level parity for the remaining builder-backed methods — each
// seam method output equals the corresponding build_dex_*_model(store,...)
// output on the same seeded data (the [dex] REST suite covers these
// indirectly; this matches the verify template's method-level parity). The
// fleet-dependent methods use the SAME fixed DexFleet the builder is handed.
TEST_CASE("DexApi: builder-backed methods match their shared builders", "[pg][dex_api]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_crash(store, "e1", "a1", "notepad.exe", "windows", kTs);
    seed_crash(store, "e2", "a2", "notepad.exe", "windows", kTs);

    const DexFleet fleet{1, 1, {"windows"}};
    auto api = make_local_dex_api(&store, [&]() { return fleet; });
    const std::string w = "7d";
    const std::string since = yuzu::server::dex_iso_since(yuzu::server::dex_window_to_days(w));

    SECTION("device_history") {
        const auto a = api->device_history("a1", w);
        const auto b = yuzu::server::build_dex_device_history_model(&store, "a1", w, since);
        CHECK(a.agent_id == b.agent_id);
        CHECK(a.window == b.window);
        CHECK(a.history.size() == b.history.size());
    }
    SECTION("observation") {
        const auto a = api->observation("a1", "e1");
        const auto b = yuzu::server::build_dex_observation_model(&store, "a1", "e1");
        REQUIRE(a.has_value() == b.has_value());
        if (a)
            CHECK(a->event_id == b->event_id);
        // A foreign/absent event_id resolves to nullopt on both paths.
        CHECK_FALSE(api->observation("a2", "e1").has_value()); // e1 belongs to a1
    }
    SECTION("app") {
        const auto a = api->app("notepad.exe", w);
        const auto b = yuzu::server::build_dex_app_model(&store, "notepad.exe", w, since, nullptr);
        CHECK(a.process_name == b.process_name);
        CHECK(a.devices.size() == b.devices.size());
        CHECK(a.modules.size() == b.modules.size());
    }
    SECTION("catalogue_group") {
        // "App reliability" is a real dex_signal_groups() family (process.crashed
        // is a member), so both paths return a present model.
        const auto a = api->catalogue_group("App reliability", "all", w);
        const auto b = yuzu::server::build_dex_catalogue_group_model(&store, "App reliability",
                                                                     "all", fleet, w, since);
        REQUIRE(a.has_value() == b.has_value());
        if (a) {
            CHECK(a->group_name == b->group_name);
            CHECK(a->total_type_count == b->total_type_count);
        }
        // An unknown family is nullopt on both.
        CHECK_FALSE(api->catalogue_group("no-such-family", "all", w).has_value());
    }
    SECTION("health") {
        const auto a = api->health("default", w);
        const auto b = yuzu::server::build_dex_health_model(&store, fleet, "default", w, since);
        CHECK(a.score == b.score);
        CHECK(a.reporting == b.reporting);
        CHECK(a.band == b.band);
    }
    SECTION("trends") {
        const auto a = api->trends(w);
        const auto b = yuzu::server::build_dex_trends_model(&store, fleet, w, since);
        CHECK(a.window == b.window);
        CHECK(a.days.size() == b.days.size());
        CHECK(a.families.size() == b.families.size());
    }
}

// ── Apps read: per application and per version ───────────────────────────────
//
// Seeded events (all platform windows, inside the 7d window), FleetFn
// windows_online = 20:
//   app.exe     1.0.0.0  a1: 1 crash + 1 hang     a2: 1 crash
//               2.0.0.0  a2: 1 crash   a3: 6 crashes (capped at 5)   a4: 1 crash
//   aardvark.exe 1.0     b1: 1 crash   (lexically first, least active)
// Hand-computed for app.exe: crashes 10, hangs 1, devices 4 (a2 is in both
// versions and counts once), capped crash sum 1+2+5+1 = 9, capped hangs 1.
// 2.0.0.0: 3 devices, 8 crashes, capped 1+5+1 = 7. 1.0.0.0: 2 devices,
// 2 crashes + 1 hang.
namespace {
// 20 Windows devices online: the population every Apps case below uses. The
// five fixture devices are among them, so their figures are online figures.
yuzu::server::DexFleet fleet20() {
    yuzu::server::DexFleet f;
    f.windows_online = 20;
    for (const char* id : {"a1", "a2", "a3", "a4", "b1"})
        f.connected_agents.emplace_back(id, "windows");
    for (int i = 0; i < 15; ++i)
        f.connected_agents.emplace_back("idle-" + std::to_string(i), "windows");
    f.total_online = 20;
    return f;
}

// fleet20's Windows devices plus two Linux (l1, l2) and one macOS (m1) device.
yuzu::server::DexFleet fleet23() {
    auto f = fleet20();
    f.connected_agents.emplace_back("l1", "linux");
    f.connected_agents.emplace_back("l2", "linux");
    f.connected_agents.emplace_back("m1", "macos");
    f.linux_online = 2;
    f.macos_online = 1;
    f.total_online = 23;
    return f;
}

void seed_apps_fixture(GuaranteedStateStore& store) {
    int n = 0;
    auto id = [&] { return "ap" + std::to_string(++n); };
    seed_obs_v(store, id(), "a1", "app.exe", "process.crashed", "1.0.0.0", kTs);
    seed_obs_v(store, id(), "a1", "app.exe", "process.hung", "1.0.0.0", kTs);
    seed_obs_v(store, id(), "a2", "app.exe", "process.crashed", "1.0.0.0", kTs);
    seed_obs_v(store, id(), "a2", "app.exe", "process.crashed", "2.0.0.0", kTs);
    for (int i = 0; i < 6; ++i)
        seed_obs_v(store, id(), "a3", "app.exe", "process.crashed", "2.0.0.0", kTs);
    seed_obs_v(store, id(), "a4", "app.exe", "process.crashed", "2.0.0.0", kTs);
    seed_obs_v(store, id(), "b1", "aardvark.exe", "process.crashed", "1.0", kTs);
}
} // namespace

TEST_CASE("DexApi: apps carries per-version figures, activity order and the population",
          "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);

    auto api = make_local_dex_api(&store, fleet20);
    const auto m = api->apps("7d");
    REQUIRE_FALSE(m.degraded);
    CHECK(m.population == std::optional<int64_t>{20});
    REQUIRE(m.apps.size() == 2);
    // Activity rank (11 events) beats lexical order ("aardvark.exe" sorts first).
    CHECK(m.apps[0].subject == "app.exe");
    CHECK(m.apps[1].subject == "aardvark.exe");

    const auto& app = m.apps[0];
    CHECK(app.figures.crashes == 10);
    CHECK(app.figures.hangs == 1);
    CHECK(app.figures.distinct_devices == 4);
    REQUIRE(app.figures.share_affected);
    CHECK(app.figures.share_affected->estimate == yuzu::server::dex_proportion(4, 20)->estimate);
    REQUIRE(app.figures.rate_per_1000);
    CHECK(app.figures.rate_per_1000->estimate == yuzu::server::dex_rate(11, 0.02)->estimate);
    yuzu::server::StabilityInputs in;
    in.reporting_devices = 20;
    in.devices_affected = 4;
    in.crash_events = 9;
    in.hang_events = 1;
    const auto expect = yuzu::server::compute_stability_score(in, 0);
    REQUIRE(app.figures.score.score);
    CHECK(*app.figures.score.score == *expect.score);

    REQUIRE(app.versions.size() == 2);
    CHECK(app.version_count == 2);
    CHECK_FALSE(app.versions_truncated);
    CHECK(app.versions[0].version == "2.0.0.0");
    CHECK(app.versions[0].figures.distinct_devices == 3);
    CHECK(app.versions[0].figures.crashes == 8);
    in.devices_affected = 3;
    in.crash_events = 7;
    in.hang_events = 0;
    CHECK(*app.versions[0].figures.score.score == *yuzu::server::compute_stability_score(in, 0).score);
    CHECK(app.versions[1].version == "1.0.0.0");
    CHECK(app.versions[1].figures.distinct_devices == 2);
    CHECK(app.versions[1].figures.crashes == 2);
    CHECK(app.versions[1].figures.hangs == 1);

    // One affected device, published with every figure and no floor field.
    CHECK(m.apps[1].figures.distinct_devices == 1);
    CHECK(m.apps[1].figures.share_affected);
    CHECK(m.apps[1].figures.score.score);
    CHECK(yuzu::server::dex_apps_json(m).find("below_floor") == std::string::npos);
}

TEST_CASE("DexApi: apps without a FleetFn has an unknown population, scores withheld",
          "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    const auto m = make_local_dex_api(&store, {})->apps("7d");
    REQUIRE_FALSE(m.degraded);
    CHECK_FALSE(m.population);
    REQUIRE_FALSE(m.apps.empty());
    CHECK_FALSE(m.apps[0].figures.share_affected);
    CHECK_FALSE(m.apps[0].figures.rate_per_1000);
    CHECK(std::string(m.apps[0].figures.score.withheld) == "no_population");
    // No fleet source: which affected devices are online is unknown, not zero.
    CHECK_FALSE(m.apps[0].figures.distinct_devices_online.has_value());
    CHECK_FALSE(m.apps[0].versions[0].figures.distinct_devices_online.has_value());
}

TEST_CASE("DexApi: apps on a failed store read is degraded, never an empty list",
          "[pg][dex][apps_model][degraded]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE guaranteed_state_store.guardian_observations")};
        REQUIRE(d.ok());
    }
    const auto m = make_local_dex_api(&store, {})->apps("7d");
    CHECK(m.degraded);
    CHECK(m.apps.empty());
    CHECK(m.degraded_reason == "query_error"); // a missing table is a query error, not a timeout
}

TEST_CASE("DexApi: apps caps versions at 20 and flags it", "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    std::vector<std::string> versions;
    for (int i = 1; i <= 21; ++i) {
        const std::string v = "1.0.0." + std::to_string(i);
        versions.push_back(v);
        seed_obs_v(store, "v" + std::to_string(i), "d" + std::to_string(i), "many.exe",
                   "process.crashed", v, kTs);
    }
    // The lexically last version ("1.0.0.9") is the most affected: it must be
    // kept and listed first, so the cut ranks by devices, not by name.
    seed_obs_v(store, "v-extra", "d-extra", "many.exe", "process.crashed", "1.0.0.9", kTs);
    const auto m = make_local_dex_api(&store, {})->apps("7d");
    REQUIRE(m.apps.size() == 1);
    CHECK(m.apps[0].version_count == 21);
    CHECK(m.apps[0].versions_truncated);
    // Then equal devices: the kept 19 are the lexically smallest, in order.
    std::sort(versions.begin(), versions.end());
    versions.pop_back(); // "1.0.0.9", listed first
    versions.resize(19);
    versions.insert(versions.begin(), "1.0.0.9");
    REQUIRE(m.apps[0].versions.size() == 20);
    for (std::size_t i = 0; i < 20; ++i)
        CHECK(m.apps[0].versions[i].version == versions[i]);
}

// The injected score policy reaches the Apps read: a valid override moves one
// application's (and its version's) band and the model names the policy and the
// override; a stored document that is invalid scores under the shipped defaults
// and says so; an unreadable policy degrades the whole read with the store open,
// so the policy branch (not the null-store one) decides.
TEST_CASE("DexApi: apps uses the injected score policy and an unreadable one degrades",
          "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    using yuzu::server::DexPolicyInForce;
    using yuzu::server::StabilityBand;

    // Default edges: app.exe scores 86.12 (Good, edge 90), its 2.0.0.0 scores 89.6.
    const auto base = make_local_dex_api(&store, fleet20)->apps("7d");
    REQUIRE(base.apps.size() == 2);
    REQUIRE(base.apps[0].figures.score.band);
    CHECK(*base.apps[0].figures.score.band == StabilityBand::Good);
    CHECK(base.policy.source == "default"); // an empty policy function is the shipped defaults
    CHECK(base.policy.fault.empty());

    const std::string lowered_doc = R"({"overrides":[{"image":"app.exe","tiers":{"edges":{"excellent":80}}}]})";
    auto lowered = [&]() -> std::expected<DexPolicyInForce, std::string> {
        return yuzu::server::dex_policy_in_force_from_stored(lowered_doc);
    };
    const auto m = make_local_dex_api(&store, fleet20, lowered)->apps("7d");
    REQUIRE_FALSE(m.degraded);
    REQUIRE(m.apps.size() == 2);
    CHECK(m.policy.source == "custom");
    CHECK(m.policy.revision == yuzu::server::dex_score_policy_revision(lowered_doc));
    REQUIRE(m.apps[0].figures.score.band);
    CHECK(*m.apps[0].figures.score.band == StabilityBand::Excellent);
    CHECK(m.apps[0].profile == yuzu::server::DexPolicyProfile::Override);
    REQUIRE(m.apps[0].versions.size() == 2);
    REQUIRE(m.apps[0].versions[0].figures.score.band);
    CHECK(*m.apps[0].versions[0].figures.score.band == StabilityBand::Excellent);
    // The override is per image: aardvark.exe keeps the default edges.
    REQUIRE(m.apps[1].figures.score.band);
    CHECK(*m.apps[1].figures.score.band == *base.apps[1].figures.score.band);
    CHECK(m.apps[1].profile == yuzu::server::DexPolicyProfile::Default);

    // A stored document with a duplicate override scores under the shipped defaults,
    // with the fault named, never half-applied.
    auto duplicated = []() -> std::expected<DexPolicyInForce, std::string> {
        return yuzu::server::dex_policy_in_force_from_stored(
            std::string(R"({"overrides":[{"image":"dup.exe"},{"image":"dup.exe"}]})"));
    };
    const auto refused = make_local_dex_api(&store, fleet20, duplicated)->apps("7d");
    REQUIRE_FALSE(refused.degraded);
    CHECK(refused.policy.source == "default");
    CHECK(refused.policy.fault == "override_key_duplicate at overrides[1].image");
    REQUIRE(refused.apps.size() == 2);
    CHECK(*refused.apps[0].figures.score.band == *base.apps[0].figures.score.band);

    // A policy that cannot be read is a degrade with its own reason, no apps.
    auto unreadable = []() -> std::expected<DexPolicyInForce, std::string> {
        return std::unexpected(std::string("store down"));
    };
    const auto bad = make_local_dex_api(&store, fleet20, unreadable)->apps("7d");
    CHECK(bad.degraded);
    CHECK(bad.degraded_reason == "score_policy_unavailable");
    CHECK(bad.apps.empty());
}

// The production wiring end to end, minus the server boot: a real RuntimeConfigStore
// holds the policy document under kDexScorePolicyKey (so the key is allow-listed and
// the literal in runtime_config_store.cpp matches the constant), the production reader
// maps the store's answer, the provider caches it on an injected clock, and the Apps
// read scores under it. Then the store loses the row, then becomes unreadable.
TEST_CASE("DexApi: the stored score policy reaches the Apps read through the production reader",
          "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    yuzu::test::TempDir keys{"yuzu_test_keys_"};
    yuzu::server::FileKeyProvider provider(keys.path);
    yuzu::server::pg::SecretCodec codec(provider);
    PgPool rc_pool{{.conninfo = db.dsn(), .size = 2}};
    yuzu::server::RuntimeConfigStore rc{rc_pool, codec};
    REQUIRE(rc.is_open());

    using yuzu::server::DexScorePolicyProvider;
    using yuzu::server::StabilityBand;
    const std::string key(yuzu::server::kDexScorePolicyKey);
    const std::string lowered_doc =
        R"({"overrides":[{"image":"app.exe","tiers":{"edges":{"excellent":80}}}]})";
    REQUIRE(rc.set(key, lowered_doc, "test").has_value());

    std::int64_t now_ms = 1'000'000;
    DexScorePolicyProvider provider_under_test(yuzu::server::dex_score_policy_store_reader(rc),
                                               [&now_ms] { return now_ms; });
    auto api = make_local_dex_api(
        &store, fleet20, [&provider_under_test] { return provider_under_test.current(); });

    // A stored document is the policy in force: custom source, its revision, the
    // lowered edge moving app.exe's band (86.12 is Good under the default edges).
    const auto custom = api->apps("7d");
    REQUIRE_FALSE(custom.degraded);
    CHECK(custom.policy.source == "custom");
    CHECK(custom.policy.revision == yuzu::server::dex_score_policy_revision(lowered_doc));
    REQUIRE(custom.apps.size() == 2);
    REQUIRE(custom.apps[0].figures.score.band);
    CHECK(*custom.apps[0].figures.score.band == StabilityBand::Excellent);
    CHECK(custom.apps[0].profile == yuzu::server::DexPolicyProfile::Override);

    // Nothing stored is a good read of the shipped defaults, once the cache expires.
    REQUIRE(rc.remove(key));
    now_ms += yuzu::server::kDexPolicyRefreshMs;
    const auto cleared = api->apps("7d");
    REQUIRE_FALSE(cleared.degraded);
    CHECK(cleared.policy.source == "default");
    CHECK(cleared.policy.revision == "default");
    REQUIRE(cleared.apps[0].figures.score.band);
    CHECK(*cleared.apps[0].figures.score.band == StabilityBand::Good);
    const std::int64_t last_good_ms = now_ms;

    // The store becomes unreadable: the reader reports the error, the provider
    // serves the last good policy until its staleness bound, and past it the read
    // degrades.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE runtime_config_store.runtime_config")};
        REQUIRE(d.ok());
    }
    CHECK_FALSE(yuzu::server::dex_score_policy_store_reader(rc)().has_value());
    now_ms = last_good_ms + yuzu::server::kDexPolicyRefreshMs;
    const auto stale = api->apps("7d");
    REQUIRE_FALSE(stale.degraded);
    CHECK(stale.policy.source == "default");
    now_ms = last_good_ms + yuzu::server::kDexPolicyStaleCapMs + 1;
    const auto expired = api->apps("7d");
    CHECK(expired.degraded);
    CHECK(expired.degraded_reason == "score_policy_unavailable");
    CHECK(expired.apps.empty());
}

// The production WRITER binding against a real RuntimeConfigStore: the create, replace and
// remove arms each reach the policy key (observed through the production reader and the row's
// updated_by), and a stale expected text changes nothing.
TEST_CASE("DexApi: the production score policy writer binds the conditional writes to the "
          "policy key",
          "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    yuzu::test::TempDir keys{"yuzu_test_keys_"};
    yuzu::server::FileKeyProvider provider(keys.path);
    yuzu::server::pg::SecretCodec codec(provider);
    PgPool rc_pool{{.conninfo = db.dsn(), .size = 2}};
    yuzu::server::RuntimeConfigStore rc{rc_pool, codec};
    REQUIRE(rc.is_open());

    const auto read = yuzu::server::dex_score_policy_store_reader(rc);
    const auto writes = yuzu::server::dex_score_policy_store_writer(rc);
    const std::string key(yuzu::server::kDexScorePolicyKey);
    auto updated_by = [&] {
        const auto e = rc.get(key);
        REQUIRE(e.has_value());
        REQUIRE(e->has_value());
        return (*e)->updated_by;
    };
    auto stored_text = [&]() -> std::optional<std::string> {
        const auto r = read();
        REQUIRE(r.has_value());
        return *r;
    };
    auto canonical_with_excellent = [](double e) {
        auto p = yuzu::server::dex_default_score_policy();
        p.tiers.edges.excellent = e;
        return yuzu::server::dex_score_policy_canonical(p);
    };
    const std::string first = canonical_with_excellent(95.0);
    const std::string second = canonical_with_excellent(96.0);

    // Create: nothing stored; a second create is stale and changes nothing.
    REQUIRE(writes.compare_and_set(std::nullopt, first, "alice").value());
    CHECK(stored_text() == first);
    CHECK(updated_by() == "alice");
    CHECK_FALSE(writes.compare_and_set(std::nullopt, second, "bob").value());
    CHECK(stored_text() == first);

    // Replace: only against the exact stored text.
    CHECK_FALSE(writes.compare_and_set(second, second, "bob").value());
    REQUIRE(writes.compare_and_set(first, second, "bob").value());
    CHECK(stored_text() == second);
    CHECK(updated_by() == "bob");

    // Remove: only the exact stored text; the reader then sees no row.
    CHECK_FALSE(writes.compare_and_remove(first).value());
    CHECK(stored_text() == second);
    REQUIRE(writes.compare_and_remove(second).value());
    CHECK_FALSE(stored_text().has_value());
}

// Counts are Windows-scoped: Linux and macOS rows never reach the numerator, and
// a subject seen only off Windows is not listed at all.
TEST_CASE("DexApi: apps counts Windows rows only", "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    seed_obs_v(store, "lx1", "a9", "app.exe", "process.crashed", "1.0.0.0", kTs, "linux");
    seed_obs_v(store, "lx2", "a9", "app.exe", "process.crashed", "3.0.0.0", kTs, "linux");
    for (int i = 1; i <= 3; ++i)
        seed_obs_v(store, "mc" + std::to_string(i), "m1", "linux-only.exe", "process.crashed", "1.0",
                   kTs, "macos");
    const auto m = make_local_dex_api(&store, fleet20)->apps("7d");
    REQUIRE(m.apps.size() == 2);
    CHECK(m.apps[0].subject == "app.exe");
    CHECK(m.apps[1].subject == "aardvark.exe");
    CHECK(m.apps[0].figures.crashes == 10);
    CHECK(m.apps[0].figures.hangs == 1);
    CHECK(m.apps[0].figures.distinct_devices == 4);
    CHECK(m.apps[0].version_count == 2);
}

// A platform scope answers over that scope's online devices only; the population
// and every figure move together.
TEST_CASE("DexApi: apps platform scope", "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    for (int i = 1; i <= 3; ++i)
        seed_obs_v(store, "lxo" + std::to_string(i), "l1", "linux-only.bin", "process.crashed", "1.0",
                   kTs, "linux");
    for (int i = 1; i <= 2; ++i)
        seed_obs_v(store, "mco" + std::to_string(i), "m1", "macos-only.app", "process.crashed", "1.0",
                   kTs, "macos");
    auto api = make_local_dex_api(&store, fleet23);

    const auto win = api->apps("7d");
    REQUIRE_FALSE(win.degraded);
    CHECK(win.population == 20);
    REQUIRE(win.apps.size() == 2);
    CHECK(win.apps[0].subject == "app.exe");
    CHECK(win.apps[1].subject == "aardvark.exe");

    const auto all = api->apps("7d", "all");
    REQUIRE_FALSE(all.degraded);
    CHECK(all.population == 23);
    CHECK(all.apps_total == 4);
    REQUIRE(all.apps.size() == 4);
    for (const auto& a : all.apps)
        if (a.subject == "linux-only.bin") {
            REQUIRE(a.figures.share_affected);
            CHECK(a.figures.share_affected->estimate == yuzu::server::dex_proportion(1, 23)->estimate);
        }

    const auto lin = api->apps("7d", "linux");
    REQUIRE_FALSE(lin.degraded);
    CHECK(lin.population == 2);
    REQUIRE(lin.apps.size() == 1);
    CHECK(lin.apps[0].subject == "linux-only.bin");

    const auto mac = api->apps("7d", "macos");
    REQUIRE_FALSE(mac.degraded);
    CHECK(mac.population == 1);
    REQUIRE(mac.apps.size() == 1);
    CHECK(mac.apps[0].subject == "macos-only.app");
}

TEST_CASE("DexApi: apps windows scope is byte-identical to the one-argument read",
          "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    seed_obs_v(store, "lxo1", "l1", "linux-only.bin", "process.crashed", "1.0", kTs, "linux");
    auto api = make_local_dex_api(&store, fleet23);
    const auto implicit = api->apps("7d");
    const auto windows = api->apps("7d", "windows");
    REQUIRE_FALSE(windows.degraded);
    CHECK(yuzu::server::dex_apps_json(implicit) == yuzu::server::dex_apps_json(windows));
    CHECK(nlohmann::json::parse(yuzu::server::dex_apps_json(windows))["population_basis"] ==
          "windows_online");
    CHECK(nlohmann::json::parse(yuzu::server::dex_apps_json(api->apps("7d", "all")))["population_basis"] ==
          "all_online");
    // The additive key: the windows read (both spellings) carries one key, all carries three.
    const auto wj = nlohmann::json::parse(yuzu::server::dex_apps_json(windows));
    CHECK(wj["crash_source_coverage"] == nlohmann::json{{"windows", "complete"}});
    CHECK(nlohmann::json::parse(yuzu::server::dex_apps_json(implicit))["crash_source_coverage"] ==
          wj["crash_source_coverage"]);
    CHECK(nlohmann::json::parse(yuzu::server::dex_apps_json(api->apps("7d", "all")))["crash_source_coverage"] ==
          nlohmann::json{{"windows", "complete"}, {"linux", "partial"}, {"macos", "partial"}});
}

// A Linux or macOS scope with signals but no connected device in it: the subject is
// listed, nothing is shared or scored against a zero population.
TEST_CASE("DexApi: apps on an empty Linux fleet and an empty macOS fleet", "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    seed_obs_v(store, "lxe1", "l9", "linux-only.bin", "process.crashed", "1.0", kTs, "linux");
    seed_obs_v(store, "mce1", "m9", "macos-only.app", "process.crashed", "1.0", kTs, "macos");
    auto api = make_local_dex_api(&store, fleet20); // Windows devices only
    for (const auto& [scope, subject] :
         {std::pair<const char*, const char*>{"linux", "linux-only.bin"}, {"macos", "macos-only.app"}}) {
        const auto m = api->apps("7d", scope);
        REQUIRE_FALSE(m.degraded);
        CHECK(m.population == 0);
        REQUIRE(m.apps.size() == 1);
        CHECK(m.apps[0].subject == subject);
        CHECK(m.apps[0].figures.distinct_devices_online == 0);
        CHECK_FALSE(m.apps[0].figures.share_affected);
        CHECK_FALSE(m.apps[0].figures.rate_per_1000);
        CHECK(std::string(m.apps[0].figures.score.withheld) == "no_population");
    }
    CHECK(api->apps("7d", "windows").population == 20);
}

TEST_CASE("DexApi: apps with an invalid scope is degraded before policy or fleet",
          "[dex][dex_api]") {
    int fleet_calls = 0;
    int policy_calls = 0;
    auto api = make_local_dex_api(
        /*store=*/nullptr,
        [&fleet_calls] {
            ++fleet_calls;
            return yuzu::server::DexFleet{};
        },
        [&policy_calls]() -> std::expected<yuzu::server::DexPolicyInForce, std::string> {
            ++policy_calls;
            return yuzu::server::DexPolicyInForce{};
        });
    for (const char* bad : {"", "darwin", "Windows"}) {
        const auto m = api->apps("7d", bad);
        CHECK(m.degraded);
        CHECK(m.degraded_reason == "invalid_scope");
    }
    CHECK(fleet_calls == 0);
    CHECK(policy_calls == 0);
}

TEST_CASE("DexApi: apps all scope without a FleetFn has an unknown population",
          "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    const auto m = make_local_dex_api(&store, {})->apps("7d", "all");
    REQUIRE_FALSE(m.degraded);
    CHECK_FALSE(m.population);
    REQUIRE_FALSE(m.apps.empty());
    CHECK(std::string(m.apps[0].figures.score.withheld) == "no_population");
}

// 102 subjects: the top 100 by devices affected then activity are kept, ties fall
// to subject order, and the cut is made on that rank, not on name.
TEST_CASE("DexApi: apps keeps the top 100 applications by activity", "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    int n = 0;
    auto crashes = [&](const std::string& subject, int count) {
        for (int i = 0; i < count; ++i)
            seed_obs_v(store, "cap" + std::to_string(++n), "d" + subject, subject, "process.crashed",
                       "1.0", kTs);
    };
    crashes("zz-top.exe", 3);  // most active, lexically last
    crashes("a-least.exe", 1); // least active, lexically first
    for (int i = 1; i <= 100; ++i) {
        char name[16];
        std::snprintf(name, sizeof name, "m%03d.exe", i);
        crashes(name, 2); // a 100-wide tie that spans the cut
    }
    const auto m = make_local_dex_api(&store, fleet20)->apps("7d");
    REQUIRE_FALSE(m.degraded);
    REQUIRE(m.apps.size() == static_cast<std::size_t>(yuzu::server::kDexAppsLimit));
    CHECK(m.apps.front().subject == "zz-top.exe");
    CHECK(m.apps.back().subject == "m099.exe");
    for (const auto& a : m.apps) {
        CHECK(a.subject != "a-least.exe");
        CHECK(a.subject != "m100.exe");
    }
}

// An intact store with no observations is a successful empty read, not a degrade.
TEST_CASE("DexApi: apps on an intact empty store is a healthy empty list", "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    const auto m = make_local_dex_api(&store, {})->apps("7d");
    CHECK_FALSE(m.degraded);
    CHECK(m.apps.empty());
}

// One sick device crash-looping three applications must not displace an
// application on eight devices from the top-N cut: membership is the most
// devices affected, and apps_total/apps_truncated name the cut.
TEST_CASE("DexApi: apps top-N membership is devices affected, not raw events",
          "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    int n = 0;
    for (const char* app : {"sick-a.exe", "sick-b.exe", "sick-c.exe"})
        for (int i = 0; i < 9; ++i)
            seed_obs_v(store, "sk" + std::to_string(++n), "sick", app, "process.crashed", "1.0", kTs);
    for (int i = 0; i < 8; ++i)
        seed_obs_v(store, "wd" + std::to_string(++n), "w" + std::to_string(i), "widespread.exe",
                   "process.crashed", "1.0", kTs);
    const auto rows = store.dex_app_stability_checked(yuzu::server::dex_iso_since(7), "windows",
                                                      /*app_limit=*/2, 20, 5, {});
    REQUIRE(rows);
    int totals = 0;
    bool widespread = false;
    for (const auto& r : *rows) {
        if (r.version)
            continue;
        ++totals;
        CHECK(r.apps_total == 4);
        widespread = widespread || r.subject == "widespread.exe";
    }
    CHECK(totals == 2);
    CHECK(widespread);
    const auto m = yuzu::server::dex_apps_model_from_rows("7d", yuzu::server::kDexAppsScopeWindows, *rows, 20,
                                                          yuzu::server::DexPolicyInForce{});
    CHECK(m.apps_total == 4);
    CHECK(m.apps_truncated);
}

// Store-level pins for the window, the per-device cap and last_seen.
TEST_CASE("DexApi: apps store read honours the window, the per-device cap and last_seen",
          "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    const std::string later = yuzu::server::dex_iso_since(1).substr(0, 10) + "T12:00:00Z";
    const std::string old_ts = yuzu::server::dex_iso_since(40).substr(0, 10) + "T12:00:00Z";
    int n = 0;
    auto id = [&] { return "q" + std::to_string(++n); };
    // One device, 4 crashes in each of two versions: capped at 5 per device, 4 per version.
    for (int i = 0; i < 4; ++i) {
        seed_obs_v(store, id(), "c1", "cap.exe", "process.crashed", "1.0", kTs);
        seed_obs_v(store, id(), "c1", "cap.exe", "process.crashed", "2.0", i == 0 ? later : kTs);
    }
    for (int i = 0; i < 7; ++i)
        seed_obs_v(store, id(), "c2", "cap.exe", "process.hung", "1.0", kTs);
    seed_obs_v(store, id(), "c3", "cap.exe", "process.crashed", "2.0", old_ts); // outside 7d
    const std::vector<std::string> online{"c1", "c2", "c3"};
    auto total_of = [](const std::vector<yuzu::server::DexAppStabilityRow>& rows) {
        for (const auto& r : rows)
            if (!r.version)
                return r;
        FAIL("no total row");
        return yuzu::server::DexAppStabilityRow{};
    };
    const auto week =
        store.dex_app_stability_checked(yuzu::server::dex_iso_since(7), "windows", 10, 20, 5, online);
    REQUIRE(week);
    const auto t = total_of(*week);
    CHECK(t.crashes == 8);
    CHECK(t.capped_crashes == 5);
    CHECK(t.hangs == 7);
    CHECK(t.capped_hangs == 5);
    CHECK(t.affected_devices == 2);
    CHECK(t.affected_online == 2); // c3 is online but outside the window
    CHECK(t.crashes_online == 8);
    CHECK(t.hangs_online == 7);
    CHECK(t.last_seen == later);
    for (const auto& r : *week) // a version row caps its hangs per device too
        if (r.version == "1.0.0.0")
            CHECK(r.capped_hangs == 5);
    const auto all = store.dex_app_stability_checked("", "windows", 10, 20, 5, online);
    REQUIRE(all);
    CHECK(total_of(*all).affected_devices == 3);
    CHECK(total_of(*all).crashes == 9);
    for (const auto& r : *all) // a version row's last_seen is its newest observation
        if (r.version == "2.0.0.0")
            CHECK(r.last_seen == later);
}

// Membership and version cuts: each SECTION seeds its own small store and reads the
// statement directly, so a changed ORDER BY, COUNT or collation shows in the rows.
TEST_CASE("DexApi: apps store cuts rank by devices, then events, then byte-order name",
          "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    int n = 0;
    auto obs = [&](const char* agent, const char* app, const char* type, const char* ver) {
        seed_obs_v(store, "mb" + std::to_string(++n), agent, app, type, ver, kTs);
    };
    const std::string since = yuzu::server::dex_iso_since(7);
    auto kept = [&](int app_limit, int version_limit, bool versions) {
        std::vector<std::string> out;
        const auto rows = store.dex_app_stability_checked(since, "windows", app_limit, version_limit, 5, {});
        REQUIRE(rows);
        for (const auto& r : *rows)
            if (r.version.has_value() == versions)
                out.push_back(r.subject + (r.version ? "@" + *r.version : ""));
        std::sort(out.begin(), out.end());
        return out;
    };
    using Names = std::vector<std::string>;
    SECTION("the version cut ranks by devices, not events, and breaks ties in byte order") {
        obs("d1", "v.exe", "process.crashed", "2.0.0.0");
        obs("d2", "v.exe", "process.crashed", "2.0.0.0");
        for (int i = 0; i < 3; ++i)
            obs("d3", "v.exe", "process.crashed", "1.0.0.9");
        CHECK(kept(10, 1, true) == Names{"v.exe@2.0.0.0"});
        // Under a locale collation that ignores dots "1.0.10.0" sorts before "1.0.1.9".
        obs("d4", "t.exe", "process.crashed", "1.0.10.0");
        obs("d5", "t.exe", "process.crashed", "1.0.1.9");
        CHECK(kept(10, 1, true) == Names{"t.exe@1.0.1.9", "v.exe@2.0.0.0"});
    }
    SECTION("membership counts a device once even when it spans versions") {
        for (const char* ver : {"1.0", "2.0"})
            for (int i = 0; i < 5; ++i)
                obs("sick", "sick.exe", "process.crashed", ver);
        obs("p1", "pair.exe", "process.crashed", "1.0");
        obs("p2", "pair.exe", "process.crashed", "1.0");
        CHECK(kept(1, 20, false) == Names{"pair.exe"});
    }
    SECTION("an equal-devices equal-crashes tie is broken by hangs, then byte-order name") {
        obs("d1", "a-plain.exe", "process.crashed", "1.0");
        obs("d2", "z-hang.exe", "process.crashed", "1.0");
        obs("d2", "z-hang.exe", "process.hung", "1.0");
        CHECK(kept(1, 20, false) == Names{"z-hang.exe"});
    }
    SECTION("an all-equal tie falls to byte order, not database collation") {
        obs("d1", "a.exe", "process.crashed", "1.0");
        obs("d2", "B.exe", "process.crashed", "1.0");
        CHECK(kept(1, 20, false) == Names{"B.exe"});
    }
    SECTION("apps_total names the cut exactly at app_limit and app_limit + 1") {
        for (const char* app : {"x.exe", "y.exe", "z.exe"})
            obs("d1", app, "process.crashed", "1.0");
        const yuzu::server::DexPolicyInForce policy;
        for (int limit : {3, 2}) {
            const auto rows = store.dex_app_stability_checked(since, "windows", limit, 20, 5, {});
            REQUIRE(rows);
            const auto m = yuzu::server::dex_apps_model_from_rows("7d", yuzu::server::kDexAppsScopeWindows, *rows, 20, policy);
            CHECK(m.apps_total == 3);
            CHECK(m.apps_truncated == (limit == 2));
        }
    }
}

// Churn: the share's numerator is the affected devices that are ONLINE, drawn in the
// statement from the same ids whose count is the population, so a device that crashed
// and went offline is in the window-wide counts and nowhere in the share.
TEST_CASE("DexApi: apps share numerator is the affected devices that are online",
          "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    int n = 0;
    // Seven devices crash app.exe (2 versions for gone1) and go offline.
    for (int i = 1; i <= 7; ++i)
        seed_obs_v(store, "ch" + std::to_string(++n), "gone" + std::to_string(i), "app.exe",
                   "process.crashed", "1.0.0.0", kTs);
    seed_obs_v(store, "ch" + std::to_string(++n), "gone1", "app.exe", "process.hung", "2.0.0.0", kTs);
    // One online device crashes it too (twice), and one more hangs a different app.
    seed_obs_v(store, "ch" + std::to_string(++n), "up1", "app.exe", "process.crashed", "1.0.0.0", kTs);
    seed_obs_v(store, "ch" + std::to_string(++n), "up1", "app.exe", "process.crashed", "2.0.0.0", kTs);
    seed_obs_v(store, "ch" + std::to_string(++n), "up2", "other.exe", "process.hung", "1.0.0.0", kTs);

    yuzu::server::DexFleet fleet;
    fleet.windows_online = 999; // deliberately not the id count: the population follows the ids
    fleet.connected_agents.emplace_back("up1", "windows");
    fleet.connected_agents.emplace_back("up2", "windows");
    fleet.connected_agents.emplace_back("lin1", "linux"); // not Windows: never in the set
    for (int i = 0; i < 48; ++i)
        fleet.connected_agents.emplace_back("idle" + std::to_string(i), "windows");
    const auto m = make_local_dex_api(&store, [&] { return fleet; })->apps("7d");
    REQUIRE_FALSE(m.degraded);
    CHECK(m.population == std::optional<int64_t>{50});
    REQUIRE(m.apps.size() == 2);
    const auto& app = m.apps[0]; // 10 events beat other.exe's 1
    REQUIRE(app.subject == "app.exe");
    CHECK(app.figures.crashes == 9);
    CHECK(app.figures.hangs == 1);
    CHECK(app.figures.distinct_devices == 8);        // seven gone + up1
    CHECK(app.figures.distinct_devices_online == 1); // up1 alone
    REQUIRE(app.figures.share_affected);
    CHECK(app.figures.share_affected->estimate == yuzu::server::dex_proportion(1, 50)->estimate);
    REQUIRE(app.figures.rate_per_1000);
    CHECK(app.figures.rate_per_1000->estimate == yuzu::server::dex_rate(2, 0.05)->estimate);
    // Seven of the eight affected devices are offline: the score is withheld, not 99.
    CHECK_FALSE(app.figures.score.score);
    CHECK(std::string(app.figures.score.withheld) == "offline_affected");
    // Versions: 1.0.0.0 has eight devices (one online), 2.0.0.0 has two (one online).
    REQUIRE(app.versions.size() == 2);
    CHECK(app.versions[0].version == "1.0.0.0");
    CHECK(app.versions[0].figures.distinct_devices == 8);
    CHECK(app.versions[0].figures.distinct_devices_online == 1);
    CHECK(app.versions[1].figures.distinct_devices == 2);
    CHECK(app.versions[1].figures.distinct_devices_online == 1);
    // Version rows use the online figures too: each has one online device (up1) with one crash.
    for (const auto& v : app.versions) {
        REQUIRE(v.figures.share_affected);
        CHECK(v.figures.share_affected->estimate == yuzu::server::dex_proportion(1, 50)->estimate);
        REQUIRE(v.figures.rate_per_1000);
        CHECK(v.figures.rate_per_1000->estimate == yuzu::server::dex_rate(1, 0.05)->estimate);
        CHECK(std::string(v.figures.score.withheld) == "offline_affected");
    }
    // other.exe: its only device is online.
    CHECK(m.apps[1].figures.distinct_devices_online == 1);
}

// A fleet with no Windows device online has an empty set: counts stay, share is withheld.
TEST_CASE("DexApi: apps with nothing online keeps the counts and publishes no share",
          "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    const auto m = make_local_dex_api(&store, [] { return DexFleet{}; })->apps("7d");
    REQUIRE_FALSE(m.degraded);
    CHECK(m.population == std::optional<int64_t>{0});
    REQUIRE(m.apps.size() == 2);
    CHECK(m.apps[0].figures.distinct_devices == 4);
    CHECK(m.apps[0].figures.distinct_devices_online == 0);
    CHECK_FALSE(m.apps[0].figures.share_affected);
    CHECK(std::string(m.apps[0].figures.score.withheld) == "no_population");
}

// One Apps read holds a lease for seconds, so reads over the budget are refused at once
// as a degrade (the handler's retryable 503), never queued behind the pool or served empty.
TEST_CASE("DexApi: apps read over its concurrency budget is refused as a degrade",
          "[pg][dex][apps_model][degraded]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    yuzu::MetricsRegistry metrics; // declared before the store so it outlives it
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    store.set_metrics(&metrics);
    const auto counter = [&] {
        return metrics
            .counter("yuzu_server_guardian_read_degrade_total",
                     {{"reason", "concurrency_budget"}, {"source", "guardian_state"}})
            .value();
    };
    CHECK(GuaranteedStateStore::kDexAppsConcurrentReads == 4); // the documented budget
    const auto api = make_local_dex_api(&store, fleet20);
    REQUIRE_FALSE(api->apps("7d").degraded);
    CHECK(counter() == 0.0);
    store.set_apps_read_budget_for_test(0);
    const auto refused = api->apps("7d");
    CHECK(refused.degraded);
    CHECK(refused.apps.empty());
    CHECK(counter() == 1.0); // counted once under the documented reason and source
    CHECK_FALSE(store.dex_app_stability_checked("", "windows", 10, 20, 5, {}));
    CHECK(counter() == 2.0);
    // A refusal releases its slot: with a budget of one, two reads in a row both serve,
    // and a leaked slot would refuse the first (the count would already be at the budget).
    store.set_apps_read_budget_for_test(1);
    CHECK_FALSE(api->apps("7d").degraded);
    CHECK_FALSE(api->apps("7d").degraded);
}

// -- AP-2.17 model parameters --------------------------------------------------

// The per-device event cap reaches the store per application: capme.exe has 7 crashes on
// a1 and 1 on a2 (both in fleet20's online set, so the affected devices are all online and
// the score is published). The crashes deduction is 20 * capped / (20 * cap) and the hangs
// deduction 8 * capped / (20 * cap). Hangs above the cap and a second version of capme.exe
// (and of the unaffected app.exe) cover the per-version caps and the once-per-application
// cap: capped events are summed per device and version for a version row, and per device
// across versions for the application row.
TEST_CASE("DexApi: a per-application event cap override reaches the store", "[pg][dex][apps_model]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    int n = 0;
    auto id = [&] { return "cap" + std::to_string(++n); };
    for (int i = 0; i < 7; ++i)
        seed_obs_v(store, id(), "a1", "capme.exe", "process.crashed", "1.0", kTs);
    seed_obs_v(store, id(), "a2", "capme.exe", "process.crashed", "1.0", kTs);
    // The store keeps a subject's bytes, so this is its own row; the policy still folds
    // its name to capme.exe.
    for (int i = 0; i < 3; ++i)
        seed_obs_v(store, id(), "a3", "CapMe.EXE", "process.crashed", "1.0", kTs);
    // Hangs, and a second version. Per (version, device) crash/hang counts for capme.exe:
    //   1.0: a1 7/6, a2 1/1, a4 3/3        2.0: a1 4/4, a4 3/3
    // a4 stays under cap 5 in each version but sums to 6 across them; CapMe.EXE: a3 3/4.
    const auto seed_n = [&](const char* agent, const char* app, const char* type, const char* ver,
                            int count) {
        for (int i = 0; i < count; ++i)
            seed_obs_v(store, id(), agent, app, type, ver, kTs);
    };
    seed_n("a1", "capme.exe", "process.hung", "1.0", 6);
    seed_n("a2", "capme.exe", "process.hung", "1.0", 1);
    seed_n("a4", "capme.exe", "process.crashed", "1.0", 3);
    seed_n("a4", "capme.exe", "process.hung", "1.0", 3);
    seed_n("a1", "capme.exe", "process.crashed", "2.0", 4);
    seed_n("a1", "capme.exe", "process.hung", "2.0", 4);
    seed_n("a4", "capme.exe", "process.crashed", "2.0", 3);
    seed_n("a4", "capme.exe", "process.hung", "2.0", 3);
    seed_n("a3", "CapMe.EXE", "process.hung", "1.0", 4);
    // A subject that differs from the override key "capmi.exe" only by a non-ASCII byte pair
    // (U+0130): a locale-aware lower() can fold it to ASCII "i", the ASCII-only fold must not.
    seed_n("a3", "CAPM\xC4\xB0.EXE", "process.crashed", "1.0", 4);
    // The unaffected control: a2 hangs 3 on each of app.exe's two versions (6 across them).
    seed_n("a2", "app.exe", "process.hung", "1.0.0.0", 3);
    seed_n("a2", "app.exe", "process.hung", "2.0.0.0", 3);
    using yuzu::server::DexAppsModel;
    using yuzu::server::DexPolicyInForce;
    using yuzu::server::DexPolicyProfile;

    const auto apps_under = [&](const std::string& doc) {
        auto fn = [doc]() -> std::expected<DexPolicyInForce, std::string> {
            return yuzu::server::dex_policy_in_force_from_stored(doc);
        };
        return make_local_dex_api(&store, fleet20, fn)->apps("7d");
    };
    const auto row = [](const DexAppsModel& m, const std::string& subject) -> decltype(m.apps.front()) {
        const auto it = std::find_if(m.apps.begin(), m.apps.end(),
                                     [&](const auto& a) { return a.subject == subject; });
        REQUIRE(it != m.apps.end());
        return *it;
    };
    const auto crashes_points = [](const auto& a) {
        REQUIRE(a.figures.score.score.has_value());
        return a.figures.score.deductions[1].points;
    };
    const auto hangs_points = [](const auto& a) {
        REQUIRE(a.figures.score.score.has_value());
        return a.figures.score.deductions[2].points;
    };
    const auto version_of = [](const auto& a, const std::string& v) -> const auto& {
        const auto it = std::find_if(a.versions.begin(), a.versions.end(),
                                     [&](const auto& x) { return x.version == v; });
        REQUIRE(it != a.versions.end());
        return *it;
    };

    // Default policy (cap 5). capme.exe application row: a1 5, a2 1, a4 min(6, 5) = 5 capped
    // crashes (11) and, the same, 11 capped hangs; 1.0 row 5+1+3 = 9, 2.0 row 4+3 = 7 (both
    // kinds). The unfolded subject: 3 crashes, 4 hangs.
    const auto base = make_local_dex_api(&store, fleet20)->apps("7d");
    REQUIRE_FALSE(base.degraded);
    CHECK(crashes_points(row(base, "capme.exe")) == Approx(20.0 * 11 / (20 * 5)));
    CHECK(hangs_points(row(base, "capme.exe")) == Approx(8.0 * 11 / (20 * 5)));
    CHECK(crashes_points(version_of(row(base, "capme.exe"), "1.0.0.0")) == Approx(20.0 * 9 / (20 * 5)));
    CHECK(hangs_points(version_of(row(base, "capme.exe"), "1.0.0.0")) == Approx(8.0 * 9 / (20 * 5)));
    CHECK(crashes_points(version_of(row(base, "capme.exe"), "2.0.0.0")) == Approx(20.0 * 7 / (20 * 5)));
    CHECK(hangs_points(version_of(row(base, "capme.exe"), "2.0.0.0")) == Approx(8.0 * 7 / (20 * 5)));
    CHECK(crashes_points(row(base, "CapMe.EXE")) == Approx(20.0 * 3 / (20 * 5)));
    CHECK(hangs_points(row(base, "CapMe.EXE")) == Approx(8.0 * 4 / (20 * 5)));
    // app.exe hangs: 1.0.0.0 a1 1 + a2 3 = 4, 2.0.0.0 a2 3, application a1 1 + a2 min(6, 5) = 6.
    CHECK(hangs_points(row(base, "app.exe")) == Approx(8.0 * 6 / (20 * 5)));
    CHECK(hangs_points(version_of(row(base, "app.exe"), "1.0.0.0")) == Approx(8.0 * 4 / (20 * 5)));
    CHECK(hangs_points(version_of(row(base, "app.exe"), "2.0.0.0")) == Approx(8.0 * 3 / (20 * 5)));
    CHECK(row(base, "capme.exe").profile == DexPolicyProfile::Default);
    const double app_exe_base = crashes_points(row(base, "app.exe"));

    // An override for capme.exe (cap 2): the application row a1 2, a2 1, a4 2 = 5 (a4's two
    // versions are capped once, not 2 + 2); 1.0 row 2+1+2 = 5, 2.0 row 2+2 = 4, for both kinds.
    const auto over = apps_under(
        R"({"version":2,"overrides":[{"image":"capme.exe","model":{"per_device_event_cap":2}}]})");
    REQUIRE_FALSE(over.degraded);
    CHECK(over.policy.fault.empty());
    CHECK(crashes_points(row(over, "capme.exe")) == Approx(20.0 * 5 / (20 * 2)));
    CHECK(hangs_points(row(over, "capme.exe")) == Approx(8.0 * 5 / (20 * 2)));
    CHECK(crashes_points(version_of(row(over, "capme.exe"), "1.0.0.0")) == Approx(20.0 * 5 / (20 * 2)));
    CHECK(hangs_points(version_of(row(over, "capme.exe"), "1.0.0.0")) == Approx(8.0 * 5 / (20 * 2)));
    CHECK(crashes_points(version_of(row(over, "capme.exe"), "2.0.0.0")) == Approx(20.0 * 4 / (20 * 2)));
    CHECK(hangs_points(version_of(row(over, "capme.exe"), "2.0.0.0")) == Approx(8.0 * 4 / (20 * 2)));
    CHECK(row(over, "capme.exe").profile == DexPolicyProfile::Override);
    // The ASCII fold in SQL and in the resolver agree: the unfolded subject gets the override too.
    CHECK(crashes_points(row(over, "CapMe.EXE")) == Approx(20.0 * 2 / (20 * 2)));
    CHECK(hangs_points(row(over, "CapMe.EXE")) == Approx(8.0 * 2 / (20 * 2)));
    CHECK(row(over, "CapMe.EXE").profile == DexPolicyProfile::Override);
    // Sibling of the ASCII fold: a non-ASCII-different subject neither matches nor gets the
    // override (a lower()-based join would give it cap 2).
    const auto ovi = apps_under(
        R"({"version":2,"overrides":[{"image":"capmi.exe","model":{"per_device_event_cap":2}}]})");
    REQUIRE_FALSE(ovi.degraded);
    CHECK(row(ovi, "CAPM\xC4\xB0.EXE").profile == DexPolicyProfile::Default);
    CHECK(crashes_points(row(ovi, "CAPM\xC4\xB0.EXE")) == Approx(20.0 * 4 / (20 * 5)));
    // Other applications keep the global cap.
    CHECK(crashes_points(row(over, "app.exe")) == Approx(app_exe_base));
    CHECK(hangs_points(row(over, "app.exe")) == Approx(8.0 * 6 / (20 * 5)));
    CHECK(hangs_points(version_of(row(over, "app.exe"), "1.0.0.0")) == Approx(8.0 * 4 / (20 * 5)));
    CHECK(hangs_points(version_of(row(over, "app.exe"), "2.0.0.0")) == Approx(8.0 * 3 / (20 * 5)));
    CHECK(row(over, "app.exe").profile == DexPolicyProfile::Default);

    // A global cap of 1 with no override: application row 1+1+1 = 3, 1.0 row 3, 2.0 row 2.
    const auto glob = apps_under(R"({"version":2,"model":{"per_device_event_cap":1}})");
    REQUIRE_FALSE(glob.degraded);
    CHECK(crashes_points(row(glob, "capme.exe")) == Approx(20.0 * 3 / (20 * 1)));
    CHECK(hangs_points(row(glob, "capme.exe")) == Approx(8.0 * 3 / (20 * 1)));
    CHECK(crashes_points(version_of(row(glob, "capme.exe"), "1.0.0.0")) == Approx(20.0 * 3 / (20 * 1)));
    CHECK(hangs_points(version_of(row(glob, "capme.exe"), "1.0.0.0")) == Approx(8.0 * 3 / (20 * 1)));
    CHECK(crashes_points(version_of(row(glob, "capme.exe"), "2.0.0.0")) == Approx(20.0 * 2 / (20 * 1)));
    CHECK(hangs_points(version_of(row(glob, "capme.exe"), "2.0.0.0")) == Approx(8.0 * 2 / (20 * 1)));
    CHECK(row(glob, "capme.exe").profile == DexPolicyProfile::Default);
    // app.exe hangs at cap 1: 1.0.0.0 a1 1 + a2 1 = 2, 2.0.0.0 a2 1, application a1 1 + a2 1 = 2.
    CHECK(hangs_points(row(glob, "app.exe")) == Approx(8.0 * 2 / (20 * 1)));
    CHECK(hangs_points(version_of(row(glob, "app.exe"), "1.0.0.0")) == Approx(8.0 * 2 / (20 * 1)));
    CHECK(hangs_points(version_of(row(glob, "app.exe"), "2.0.0.0")) == Approx(8.0 * 1 / (20 * 1)));

    // A global cap of 1 with an override of 3: capme.exe takes the override (application row
    // 3+1+3 = 7, 1.0 row 7, 2.0 row 3+3 = 6, both kinds), app.exe keeps the global 1.
    const auto mixed = apps_under(
        R"({"version":2,"model":{"per_device_event_cap":1},)"
        R"("overrides":[{"image":"capme.exe","model":{"per_device_event_cap":3}}]})");
    REQUIRE_FALSE(mixed.degraded);
    CHECK(crashes_points(row(mixed, "capme.exe")) == Approx(20.0 * 7 / (20 * 3)));
    CHECK(hangs_points(row(mixed, "capme.exe")) == Approx(8.0 * 7 / (20 * 3)));
    CHECK(crashes_points(version_of(row(mixed, "capme.exe"), "1.0.0.0")) == Approx(20.0 * 7 / (20 * 3)));
    CHECK(hangs_points(version_of(row(mixed, "capme.exe"), "1.0.0.0")) == Approx(8.0 * 7 / (20 * 3)));
    CHECK(crashes_points(version_of(row(mixed, "capme.exe"), "2.0.0.0")) == Approx(20.0 * 6 / (20 * 3)));
    CHECK(hangs_points(version_of(row(mixed, "capme.exe"), "2.0.0.0")) == Approx(8.0 * 6 / (20 * 3)));
    CHECK(hangs_points(row(mixed, "CapMe.EXE")) == Approx(8.0 * 3 / (20 * 3)));
    CHECK(hangs_points(row(mixed, "app.exe")) == Approx(8.0 * 2 / (20 * 1)));
}

// -- #7520, #7522: why an Apps read was refused, driven for real -------------------------------

namespace {

using yuzu::server::DexReadFault;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgResult;

double degrade_count(yuzu::MetricsRegistry& metrics, const char* reason) {
    return metrics
        .counter("yuzu_server_guardian_read_degrade_total",
                 {{"reason", reason}, {"source", "guardian_state"}})
        .value();
}

// A dedicated connection OUTSIDE every pool under test, so holding a lock on it never takes a lease.
struct TableLock {
    PgConn conn;
    explicit TableLock(const std::string& dsn) : conn{PQconnectdb(dsn.c_str())} {
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    }
    void hold_observations() {
        PgResult b{PQexec(conn.get(), "BEGIN")};
        REQUIRE(b.ok());
        PgResult l{PQexec(conn.get(),
                          "LOCK TABLE guaranteed_state_store.guardian_observations IN ACCESS EXCLUSIVE MODE")};
        REQUIRE(l.ok());
    }
    void release() {
        PgResult r{PQexec(conn.get(), "ROLLBACK")};
        REQUIRE(r.ok());
    }
    // Closing the connection ends its transaction and drops the lock. Idempotent and non-throwing,
    // so a ScopeExit can call it mid-unwind (release() holds a REQUIRE and cannot).
    void close() noexcept { conn.reset(); }
};

std::string apps_page(const yuzu::server::DexAppsModel& m) {
    return yuzu::server::render_dex_apps_fragment(m, 7, "windows");
}

} // namespace

// The issue's "refused in under a second" is asserted as "refused while the lock is still held":
// this suite bars elapsed-time assertions, and a refusal that returns while four reads are parked
// on the lock cannot have waited for any of them.
TEST_CASE("DexApi: budget saturation refuses the fifth read while four are parked on a table lock",
          "[pg][dex][apps_model][degraded][saturation]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    yuzu::MetricsRegistry metrics; // declared before the store so it outlives it
    // The budget of four plus headroom, so no reader waits for a lease, and no lock timeout can cancel
    // a blocked reader as 55P03.
    PgPool pool{{.conninfo = db.dsn(), .size = 6, .lock_timeout_ms = 0}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    store.set_metrics(&metrics);
    // No policy function: the refused read needs no lease (a policy read would take one).
    const auto api = make_local_dex_api(&store, fleet20);

    TableLock lock(db.dsn());
    lock.hold_observations();
    constexpr int kBudget = GuaranteedStateStore::kDexAppsConcurrentReads;
    std::latch entered(kBudget);
    std::atomic<int> served{0};
    std::vector<std::thread> readers;
    // Runs on every exit, including a failed REQUIRE or a reader that could not be started: closes
    // the lock connection (which unparks the readers), joins every reader that did start, then clears
    // the barrier. A joinable std::thread destroyed during unwinding would terminate the whole test
    // binary and every later [pg] case with it. Installed before the first reader starts; it must not
    // throw, so it holds no REQUIRE. Declared after everything it touches, so it destructs first.
    yuzu::test::ScopeExit cleanup{[&] {
        lock.close();
        for (auto& t : readers)
            if (t.joinable())
                t.join();
        store.set_apps_read_barrier_for_test({});
    }};
    store.set_apps_read_barrier_for_test([&] { entered.count_down(); });
    for (int i = 0; i < kBudget; ++i)
        readers.emplace_back([&] {
            const auto r = store.dex_app_stability_checked("", "windows", 10, 20, 5, {});
            if (r)
                served.fetch_add(1);
        });
    entered.wait(); // four reads hold their slots; each goes on to block on the table lock

    const double before = degrade_count(metrics, "concurrency_budget");
    const auto refused = api->apps("7d");
    CHECK(refused.degraded);
    CHECK(refused.degraded_reason == "concurrency_budget");
    CHECK(apps_page(refused).find("Application stability is busy") != std::string::npos);
    CHECK(degrade_count(metrics, "concurrency_budget") == before + 1.0);
    CHECK(served.load() == 0); // the lock is still held: nobody has finished

    lock.release();
    for (auto& t : readers)
        t.join();
    CHECK(served.load() == kBudget); // the guard clears the barrier after this, once the threads joined
}

// A 1 s statement timeout stands in for the issue's 31 s hold (the production pool's is 30 s).
TEST_CASE("DexApi: a statement the pool cancels is statement_timeout, and its slot is freed",
          "[pg][dex][apps_model][degraded][timeout]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    yuzu::MetricsRegistry metrics;
    PgPool seed_pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore seeder(seed_pool); // seeding stays on the default-timeout store
    REQUIRE(seeder.is_open());
    seed_apps_fixture(seeder);
    PgPool pool{{.conninfo = db.dsn(), .size = 2, .statement_timeout_ms = 1000, .lock_timeout_ms = 0}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    store.set_metrics(&metrics);
    {
        // A DSN or PGOPTIONS that names its own `statement_timeout` replaces the pool's value, and the
        // read would then never be cancelled: fail here instead of hanging.
        auto lease = pool.try_acquire_for(std::chrono::seconds(5));
        REQUIRE(lease);
        PgResult sh{PQexec(lease.get(), "SHOW statement_timeout")};
        REQUIRE(sh.ok());
        REQUIRE(std::string(PQgetvalue(sh.get(), 0, 0)) == "1s");
    }
    const auto api = make_local_dex_api(&store, fleet20);
    TableLock lock(db.dsn());
    lock.hold_observations();
    const double before = degrade_count(metrics, "statement_timeout");
    const auto m = api->apps("7d");
    CHECK(m.degraded);
    CHECK(m.degraded_reason == "statement_timeout");
    const std::string page = apps_page(m);
    CHECK(page.find("Choose a shorter window") != std::string::npos);
    CHECK(page.find("<tr") == std::string::npos); // never a figure
    CHECK(degrade_count(metrics, "statement_timeout") == before + 1.0);
    CHECK(degrade_count(metrics, "query_error") == 0.0);
    lock.release();
    // The budget slot was freed: with a budget of one, the next read serves.
    store.set_apps_read_budget_for_test(1);
    CHECK_FALSE(api->apps("7d").degraded);
}

// #7520 asks for each cause to be driven. The read's bounded lease wait (3 s) is clamped by the pool
// to its saturation fast-fail window (500 ms) when every connection is already out, so the wait is
// bounded and short; nothing here sleeps.
TEST_CASE("DexApi: a pool with no free lease is pool_acquire_timeout and the busy panel",
          "[pg][dex][apps_model][degraded][pool]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    const auto api = make_local_dex_api(&store, fleet20);
    auto held = pool.try_acquire_for(std::chrono::seconds(5)); // the only lease
    REQUIRE(held);
    const auto m = api->apps("7d");
    CHECK(m.degraded);
    CHECK(m.degraded_reason == "pool_acquire_timeout");
    CHECK(apps_page(m).find("Application stability is busy") != std::string::npos);
}

TEST_CASE("DexApi: a failed query is query_error and the database-read panel",
          "[pg][dex][apps_model][degraded][query]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    TableLock admin(db.dsn());
    {
        PgResult r{PQexec(admin.conn.get(),
                          "ALTER TABLE guaranteed_state_store.guardian_observations "
                          "RENAME TO guardian_observations_away")};
        REQUIRE(r.ok());
    }
    const auto fault = store.dex_app_stability_checked("", "windows", 10, 20, 5, {});
    REQUIRE_FALSE(fault);
    CHECK(fault.error() == DexReadFault::kQueryError);
    const auto m = make_local_dex_api(&store, fleet20)->apps("7d");
    CHECK(m.degraded_reason == "query_error");
    CHECK(apps_page(m).find("The database read failed") != std::string::npos);
    {
        PgResult r{PQexec(admin.conn.get(),
                          "ALTER TABLE guaranteed_state_store.guardian_observations_away "
                          "RENAME TO guardian_observations")};
        REQUIRE(r.ok());
    }
    CHECK_FALSE(make_local_dex_api(&store, fleet20)->apps("7d").degraded);
}

TEST_CASE("DexApi: an unopened store is store_not_open", "[dex][apps_model][degraded]") {
    // A malformed conninfo never connects, so no database is needed.
    PgPool pool{{.conninfo = "=quohth4eeQu5 garbage =", .size = 1}};
    REQUIRE_FALSE(pool.valid());
    GuaranteedStateStore store(pool);
    REQUIRE_FALSE(store.is_open());
    const auto fault = store.dex_app_stability_checked("", "windows", 10, 20, 5, {});
    REQUIRE_FALSE(fault);
    CHECK(fault.error() == DexReadFault::kStoreNotOpen);
    const auto m = make_local_dex_api(&store, fleet20)->apps("7d");
    CHECK(m.degraded);
    CHECK(m.degraded_reason == "store_not_open");
    CHECK(yuzu::server::dex_degraded_message(m) == "DEX store read degraded (store_not_open)");
}

TEST_CASE("DexApi: a zero budget is concurrency_budget in the model and its message",
          "[pg][dex][apps_model][degraded]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    store.set_apps_read_budget_for_test(0);
    const auto fault = store.dex_app_stability_checked("", "windows", 10, 20, 5, {});
    REQUIRE_FALSE(fault);
    CHECK(fault.error() == DexReadFault::kConcurrencyBudget);
    const auto m = make_local_dex_api(&store, fleet20)->apps("7d");
    CHECK(m.degraded_reason == "concurrency_budget");
    CHECK(yuzu::server::dex_degraded_message(m) == "DEX store read degraded (concurrency_budget)");
}

// -- #7519: the observer provider -----------------------------------------------------------

TEST_CASE("DexApi: the observer provider is called once with the scope's ids and its split reaches "
          "the model",
          "[pg][dex][apps_model][observer]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    using yuzu::server::DexObserverState;
    int calls = 0;
    std::vector<std::string> seen;
    const auto observer = [&](const std::vector<std::string>& ids) {
        ++calls;
        seen = ids;
        std::vector<DexObserverState> out(ids.size(), DexObserverState::Armed);
        if (!out.empty())
            out.front() = DexObserverState::Disarmed;
        return out;
    };
    const auto api = make_local_dex_api(&store, fleet23, {}, observer);
    const auto m = api->apps("7d", "linux");
    REQUIRE_FALSE(m.degraded);
    CHECK(calls == 1);
    CHECK(seen == std::vector<std::string>{"l1", "l2"}); // exactly the scope's ids
    REQUIRE(m.observer_state);
    REQUIRE(m.observer_state->size() == 1);
    CHECK((*m.observer_state)[0].platform == "linux");
    CHECK((*m.observer_state)[0].disarmed == 1);
    CHECK((*m.observer_state)[0].armed == 1);
    const auto all = api->apps("7d", "all");
    REQUIRE(all.observer_state);
    CHECK(calls == 2);
    int64_t sum = 0;
    for (const auto& r : *all.observer_state)
        sum += r.armed + r.disarmed + r.none_reported;
    CHECK(sum == *all.population); // the split and the population cannot disagree

    // A refused read never pays the observer pass.
    store.set_apps_read_budget_for_test(0);
    const auto refused = api->apps("7d", "all");
    CHECK(refused.degraded);
    CHECK_FALSE(refused.observer_state);
    CHECK(calls == 2);
    store.set_apps_read_budget_for_test(4);

    // No observer function: unknown, never zero. No fleet source: no ids to ask about.
    CHECK_FALSE(make_local_dex_api(&store, fleet23)->apps("7d", "all").observer_state);
    CHECK_FALSE(make_local_dex_api(&store, {}, {}, observer)->apps("7d", "all").observer_state);
    CHECK(calls == 2);
}

// The observer split is an optional addition to a read that already succeeded: a provider that
// throws must not discard the read. The API contains it once, for every caller.
TEST_CASE("DexApi: an observer provider that throws leaves a successful Apps read intact with the "
          "split unset",
          "[pg][dex][apps_model][observer]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    using yuzu::server::DexObserverState;
    int calls = 0;
    const auto throwing = [&](const std::vector<std::string>&) -> std::vector<DexObserverState> {
        ++calls;
        throw std::runtime_error("observer boom\nsecond line");
    };
    const auto baseline = make_local_dex_api(&store, fleet23)->apps("7d", "all");
    REQUIRE_FALSE(baseline.degraded);
    REQUIRE_FALSE(baseline.apps.empty());

    const auto api = make_local_dex_api(&store, fleet23, {}, throwing);
    std::string log;
    yuzu::server::DexAppsModel m;
    {
        yuzu::test::LogCapture cap;
        m = api->apps("7d", "all");
        (void)api->apps("7d", "all"); // the immediate repeat is demoted: one warning per interval
        cap.stop();
        log = cap.text();
    }
    CHECK(calls == 2);
    CHECK_FALSE(m.degraded);
    CHECK(m.degraded_reason.empty());
    CHECK_FALSE(m.observer_state); // unset, as with no source wired
    CHECK(m.population == baseline.population);
    CHECK(m.apps_total == baseline.apps_total);
    REQUIRE(m.apps.size() == baseline.apps.size());
    for (std::size_t i = 0; i < m.apps.size(); ++i)
        CHECK(m.apps[i].subject == baseline.apps[i].subject);
    // The exception text is neutralised (the newline folds to '_': one log line). The first call
    // warns; the repeat inside the interval is demoted to debug, so exactly one warning.
    const std::string line = "[warning] DexApi::apps: observer state unavailable: observer boom_second line";
    std::size_t n = 0;
    for (auto p = log.find(line); p != std::string::npos; p = log.find(line, p + 1))
        ++n;
    CHECK(n == 1);
}

// ── apps_usage: the fleet usage read at one request instant ───────────────────

namespace {

using yuzu::server::DexAppsUsageModel;
using yuzu::server::DexUsageQuery;
using yuzu::server::DexUsageRead;
using yuzu::server::DexUsageRefusal;
using yuzu::server::DexUsageSlice;
using yuzu::server::DexUsageSliceKind;
using yuzu::server::DexUsageState;
using yuzu::server::DexUsageWiring;
using Visible = std::optional<std::unordered_set<std::string>>;

// A wiring whose usage read counts its calls, keeps the last query and returns `result`.
struct UsageProbe {
    int reads{0};
    DexUsageQuery last;
    std::expected<DexUsageRead, std::string> result{DexUsageRead{}};
    std::expected<std::vector<std::string>, std::string> group{std::vector<std::string>{}};
    int group_reads{0};

    DexUsageWiring wiring() {
        DexUsageWiring w;
        w.read = [this](const DexUsageQuery& q) {
            ++reads;
            last = q;
            return result;
        };
        w.group_members = [this](const std::string&) {
            ++group_reads;
            return group;
        };
        w.tag_values = [](const std::string&) {
            return std::optional<std::unordered_map<std::string, std::string>>{
                std::unordered_map<std::string, std::string>{}};
        };
        w.observation_retention_days = 30;
        return w;
    }
};

std::int64_t wall_epoch() {
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
}

const DexUsageSlice kFleetSlice{DexUsageSliceKind::Fleet, ""};

// An engaged visible set of exactly these ids (a braced list of two literals would read as an
// iterator range).
Visible visible_of(std::initializer_list<std::string> ids) {
    return Visible{std::unordered_set<std::string>(ids)};
}

} // namespace

// Every refusal before the Apps read needs no store: the order is scope, policy, fleet, wiring.
TEST_CASE("DexApi: apps_usage refuses an unknown scope, an unreadable policy, no fleet and no wiring "
          "before any read",
          "[dex][dex_api][usage]") {
    SECTION("unknown platform scope") {
        auto api = make_local_dex_api(nullptr, fleet23);
        const auto r = api->apps_usage("7d", "darwin", kFleetSlice, 1, std::nullopt);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().reason == "apps_degraded");
        CHECK(r.error().detail == "invalid_scope");
    }
    SECTION("policy unavailable never takes the fleet snapshot") {
        int fleet_calls = 0;
        auto api = make_local_dex_api(
            nullptr,
            [&fleet_calls] {
                ++fleet_calls;
                return DexFleet{};
            },
            []() -> std::expected<yuzu::server::DexPolicyInForce, std::string> {
                return std::unexpected(std::string("store down"));
            });
        const auto r = api->apps_usage("7d", "all", kFleetSlice, 1, std::nullopt);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().reason == "apps_degraded");
        CHECK(r.error().detail == "score_policy_unavailable");
        CHECK(fleet_calls == 0);
    }
    SECTION("no FleetFn is no_population") {
        UsageProbe probe;
        auto api = make_local_dex_api(nullptr, {}, {}, {}, probe.wiring());
        const auto r = api->apps_usage("7d", "all", kFleetSlice, 1, std::nullopt);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().reason == "no_population");
        CHECK(probe.reads == 0);
    }
    SECTION("empty wiring is usage_unavailable/not_wired") {
        int fleet_calls = 0;
        auto api = make_local_dex_api(nullptr, [&fleet_calls] {
            ++fleet_calls;
            return fleet23();
        });
        const auto r = api->apps_usage("7d", "all", kFleetSlice, 1, std::nullopt);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().reason == "usage_unavailable");
        CHECK(r.error().detail == "not_wired");
        CHECK(fleet_calls == 0);
    }
}

TEST_CASE("DexApi: apps_usage reads the Apps list and the usage at one request instant",
          "[pg][dex_api][usage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    UsageProbe probe;
    int fleet_calls = 0;
    int observer_calls = 0;
    auto api = make_local_dex_api(
        &store,
        [&fleet_calls] {
            ++fleet_calls;
            return fleet23();
        },
        {},
        [&observer_calls](const std::vector<std::string>& ids) {
            ++observer_calls;
            return std::vector<yuzu::server::DexObserverState>(ids.size());
        },
        probe.wiring());

    const auto before = wall_epoch();
    const auto r = api->apps_usage("7d", "all", kFleetSlice, 1, std::nullopt);
    const auto after = wall_epoch();
    REQUIRE(r.has_value());
    CHECK(fleet_calls == 1); // ONE snapshot
    CHECK(probe.reads == 1);
    CHECK(r->as_of_epoch >= before);
    CHECK(r->as_of_epoch <= after);
    // Every cut derives from that one instant.
    CHECK(probe.last.until_iso == yuzu::server::dex_iso_at(r->as_of_epoch));
    CHECK(probe.last.since_iso == yuzu::server::dex_iso_since_at(r->as_of_epoch, 7));
    // The freshness cut is a width, measured by the owner against the database clock.
    CHECK(probe.last.fresh_secs == yuzu::server::kDexUsageFreshSecs);
    CHECK(r->population == 23);
    // A usage read never pays the observer pass.
    CHECK(observer_calls == 0);
    // The rows are the Apps rows, in order.
    const auto apps = api->apps("7d", "all");
    REQUIRE_FALSE(apps.degraded);
    REQUIRE(r->apps.size() == apps.apps.size());
    for (std::size_t i = 0; i < apps.apps.size(); ++i)
        CHECK(r->apps[i].subject == apps.apps[i].subject);
    CHECK(observer_calls == 1); // apps() still does
}

TEST_CASE("DexApi: apps_usage builds the population from the admitted device set", "[pg][dex_api][usage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    UsageProbe probe;
    auto api = make_local_dex_api(&store, fleet23, {}, {}, probe.wiring());

    const auto one = api->apps_usage("7d", "all", kFleetSlice, 1, visible_of({"a1"}));
    REQUIRE(one.has_value());
    CHECK(one->population == 1);
    REQUIRE(probe.last.devices.size() == 1);
    CHECK(probe.last.devices[0].agent_id == "a1");

    // Engaged-empty is a model of nothing visible, not a refusal: population 0, every row no_usage.
    const auto none = api->apps_usage("7d", "all", kFleetSlice, 1, Visible{std::unordered_set<std::string>{}});
    REQUIRE(none.has_value());
    CHECK(none->population == 0);
    CHECK(probe.last.devices.empty());
    REQUIRE_FALSE(none->apps.empty());
    for (const auto& a : none->apps) {
        CHECK(a.state == DexUsageState::NoUsage);
        CHECK(a.rate_withheld == "no_usage");
    }

    // The platform scope narrows within the admitted set.
    const auto linux_only = api->apps_usage("7d", "linux", kFleetSlice, 1, visible_of({"a1", "l1"}));
    REQUIRE(linux_only.has_value());
    CHECK(linux_only->population == 1);
    CHECK(probe.last.devices[0].agent_id == "l1");
}

TEST_CASE("DexApi: apps_usage maps a failed read and a failed group read to a refusal that names the cause",
          "[pg][dex_api][usage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    UsageProbe probe;
    auto api = make_local_dex_api(&store, fleet23, {}, {}, probe.wiring());

    probe.result = std::unexpected(std::string("concurrency_budget"));
    const auto budget = api->apps_usage("7d", "all", kFleetSlice, 1, std::nullopt);
    REQUIRE_FALSE(budget.has_value());
    CHECK(budget.error().reason == "usage_unavailable");
    CHECK(budget.error().detail == "concurrency_budget");

    // The read succeeded but names a subject the Apps list does not have: the model refuses it.
    DexUsageRead bad;
    bad.cells.push_back({999, 0, 1, 1, 0, 1, 1});
    probe.result = bad;
    const auto invalid = api->apps_usage("7d", "all", kFleetSlice, 1, std::nullopt);
    REQUIRE_FALSE(invalid.has_value());
    CHECK(invalid.error().reason == "usage_unavailable");
    CHECK(invalid.error().detail == "invalid_read");
    probe.result = DexUsageRead{};

    const DexUsageSlice group{DexUsageSliceKind::Group, "g1"};
    probe.group = std::unexpected(std::string("unknown_group"));
    const auto unknown = api->apps_usage("7d", "all", group, 1, std::nullopt);
    REQUIRE_FALSE(unknown.has_value());
    CHECK(unknown.error().reason == "invalid_slice");
    CHECK(unknown.error().detail == "unknown_group");

    probe.group = std::unexpected(std::string("group_unavailable"));
    const auto down = api->apps_usage("7d", "all", group, 1, std::nullopt);
    REQUIRE_FALSE(down.has_value());
    CHECK(down.error().reason == "group_unavailable");
    CHECK(down.error().detail == "group_unavailable");

    // A group that exists puts its members in cell 0 and everyone else in the residual cell.
    probe.group = std::vector<std::string>{"a1", "l1"};
    const auto ok = api->apps_usage("7d", "all", group, 1, std::nullopt);
    REQUIRE(ok.has_value());
    int in_group = 0;
    for (const auto& d : probe.last.devices)
        in_group += d.cell == 0 ? 1 : 0;
    CHECK(in_group == 2);
    CHECK(ok->slice.key == "g1");
}

TEST_CASE("DexApi: apps_usage caches a model for the exact request and the visible set, never a refusal",
          "[pg][dex_api][usage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    UsageProbe probe;
    int fleet_calls = 0;
    auto api = make_local_dex_api(
        &store,
        [&fleet_calls] {
            ++fleet_calls;
            return fleet23();
        },
        {}, {}, probe.wiring());

    const auto first = api->apps_usage("7d", "all", kFleetSlice, 1, std::nullopt);
    REQUIRE(first.has_value());
    REQUIRE(probe.reads == 1);
    const auto again = api->apps_usage("7d", "all", kFleetSlice, 1, std::nullopt);
    REQUIRE(again.has_value());
    CHECK(probe.reads == 1); // a hit skips the usage read
    CHECK(again->as_of_epoch == first->as_of_epoch);
    CHECK(fleet_calls == 2); // the snapshot is still taken: it is part of the key

    // Anything that changes the answer changes the key.
    (void)api->apps_usage("7d", "all", kFleetSlice, 5, std::nullopt); // floor
    CHECK(probe.reads == 2);
    (void)api->apps_usage("7d", "all", {DexUsageSliceKind::Platform, ""}, 1, std::nullopt); // slice
    CHECK(probe.reads == 3);
    (void)api->apps_usage("30d", "all", kFleetSlice, 1, std::nullopt); // window
    CHECK(probe.reads == 4);
    (void)api->apps_usage("7d", "windows", kFleetSlice, 1, std::nullopt); // platform
    CHECK(probe.reads == 5);
    (void)api->apps_usage("7d", "all", kFleetSlice, 1, visible_of({"a1"})); // a narrower visible set
    CHECK(probe.reads == 6);
    (void)api->apps_usage("7d", "all", kFleetSlice, 1, visible_of({"a1", "a2"}));
    CHECK(probe.reads == 7);
    // The same visible set in any order is one entry; a confined caller never reads the wider one.
    (void)api->apps_usage("7d", "all", kFleetSlice, 1, visible_of({"a2", "a1"}));
    CHECK(probe.reads == 7);
    (void)api->apps_usage("7d", "all", kFleetSlice, 1, visible_of({"a1"}));
    CHECK(probe.reads == 7);

    // A tag slice with no key and one with the default key are the same request.
    const auto implicit = api->apps_usage("7d", "all", {DexUsageSliceKind::Tag, ""}, 1, std::nullopt);
    REQUIRE(implicit.has_value());
    CHECK(implicit->slice.key == yuzu::server::kDexDefaultCohortKey);
    const int after_tag = probe.reads;
    (void)api->apps_usage("7d", "all", {DexUsageSliceKind::Tag, yuzu::server::kDexDefaultCohortKey}, 1,
                          std::nullopt);
    CHECK(probe.reads == after_tag);
    (void)api->apps_usage("7d", "all", {DexUsageSliceKind::Tag, "ring"}, 1, std::nullopt);
    CHECK(probe.reads == after_tag + 1);

    // A floor below one is applied as one, so it shares the entry of floor 1.
    (void)api->apps_usage("7d", "all", kFleetSlice, 0, std::nullopt);
    CHECK(probe.reads == after_tag + 1);
}

TEST_CASE("DexApi: apps_usage never caches a refusal", "[pg][dex_api][usage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    UsageProbe probe;
    auto api = make_local_dex_api(&store, fleet23, {}, {}, probe.wiring());

    probe.result = std::unexpected(std::string("statement_timeout"));
    CHECK_FALSE(api->apps_usage("7d", "all", kFleetSlice, 1, std::nullopt).has_value());
    probe.result = DexUsageRead{};
    CHECK(api->apps_usage("7d", "all", kFleetSlice, 1, std::nullopt).has_value());
    CHECK(probe.reads == 2); // the failure left nothing behind
}

// The cache is bounded in time and in size. Both bounds are reached through the wiring's test-only
// fields, so neither case waits or sleeps.
TEST_CASE("DexApi: a cached usage model expires, and the cache holds 32 models", "[pg][dex_api][usage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    UsageProbe probe;
    auto wiring = probe.wiring();
    SECTION("an entry past its ttl is read again") {
        wiring.cache_ttl = std::chrono::seconds{0}; // every entry is already expired
        auto api = make_local_dex_api(&store, fleet23, {}, {}, std::move(wiring));
        REQUIRE(api->apps_usage("7d", "all", kFleetSlice, 1, std::nullopt).has_value());
        REQUIRE(api->apps_usage("7d", "all", kFleetSlice, 1, std::nullopt).has_value());
        CHECK(probe.reads == 2);
    }
    SECTION("a 33rd distinct request clears a full cache") {
        wiring.cache_ttl = std::chrono::hours{1}; // nothing expires: only the cap can evict
        auto api = make_local_dex_api(&store, fleet23, {}, {}, std::move(wiring));
        const auto ask = [&](std::int64_t floor) {
            REQUIRE(api->apps_usage("7d", "all", kFleetSlice, floor, std::nullopt).has_value());
        };
        for (std::int64_t floor = 1; floor <= 32; ++floor) // the floor is part of the key
            ask(floor);
        REQUIRE(probe.reads == 32);
        ask(1);
        CHECK(probe.reads == 32); // a full cache still answers
        ask(33);
        CHECK(probe.reads == 33);
        ask(1); // cleared to admit the 33rd
        CHECK(probe.reads == 34);
    }
}

// The policy revision and each visible device's platform are part of the key: a stale model for
// another policy or another platform split is never served.
TEST_CASE("DexApi: apps_usage reads again when the policy revision or a device's platform changes",
          "[pg][dex_api][usage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    UsageProbe probe;
    std::string revision = "r1";
    DexFleet fleet = fleet23();
    auto api = make_local_dex_api(
        &store, [&fleet] { return fleet; },
        [&revision]() -> std::expected<yuzu::server::DexPolicyInForce, std::string> {
            yuzu::server::DexPolicyInForce p;
            p.revision = revision;
            return p;
        },
        {}, probe.wiring());
    const auto ask = [&] { REQUIRE(api->apps_usage("7d", "all", kFleetSlice, 1, std::nullopt).has_value()); };
    ask();
    ask();
    CHECK(probe.reads == 1);
    revision = "r2";
    ask();
    CHECK(probe.reads == 2);
    ask();
    CHECK(probe.reads == 2);
    fleet.connected_agents.back().second = "linux"; // m1 was macos
    ask();
    CHECK(probe.reads == 3);
    ask();
    CHECK(probe.reads == 3);
}

TEST_CASE("DexApi: a tag slice with no tag source or an unreadable one is tag_unavailable",
          "[pg][dex_api][usage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    UsageProbe probe;
    auto wiring = probe.wiring();
    SECTION("no tag source is wired") {
        wiring.tag_values = {};
    }
    SECTION("the read fails") {
        wiring.tag_values = [](const std::string&) {
            return std::optional<std::unordered_map<std::string, std::string>>{};
        };
    }
    auto api = make_local_dex_api(&store, fleet23, {}, {}, std::move(wiring));
    const auto r = api->apps_usage("7d", "all", {DexUsageSliceKind::Tag, "ring"}, 1, std::nullopt);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().reason == "tag_unavailable");
    CHECK(probe.reads == 0); // refused before the usage read
}

// The injected instant is the API's one clock: the Apps window is cut at it, not at the wall clock.
TEST_CASE("DexApi: apps_usage cuts the Apps window at the request instant", "[pg][dex_api][usage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    // The instant is ten days back and the only row is a day before it: inside the 7 day window
    // cut at that instant, eleven days old at the wall clock.
    const std::int64_t at = wall_epoch() - 10 * 86400;
    seed_obs_v(store, "old1", "a1", "old.exe", "process.crashed", "1.0",
               yuzu::server::dex_iso_at(at - 86400));
    UsageProbe probe;
    auto wiring = probe.wiring();
    wiring.now_epoch = [at] { return at; };
    auto api = make_local_dex_api(&store, fleet23, {}, {}, std::move(wiring));

    const auto r = api->apps_usage("7d", "all", kFleetSlice, 1, std::nullopt);
    REQUIRE(r.has_value());
    CHECK(r->as_of_epoch == at);
    REQUIRE(r->apps.size() == 1);
    CHECK(r->apps[0].subject == "old.exe");
    CHECK(probe.last.until_iso == yuzu::server::dex_iso_at(at));
    // A skewed instant moves the observation window only: the freshness width is the constant.
    CHECK(probe.last.fresh_secs == yuzu::server::kDexUsageFreshSecs);
    // apps() takes its instant from the same source.
    const auto apps = api->apps("7d", "all");
    REQUIRE_FALSE(apps.degraded);
    REQUIRE(apps.apps.size() == 1);
}

TEST_CASE("DexApi: apps is unchanged by the shared window cut", "[pg][dex_api][usage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, dex_api_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    seed_apps_fixture(store);
    // One fixed instant for the seam and the oracle, so a clock tick cannot separate them.
    const std::int64_t now = wall_epoch();
    DexUsageWiring wiring;
    wiring.now_epoch = [now] { return now; };
    auto api = make_local_dex_api(&store, fleet23, {}, {}, std::move(wiring));
    // The same read through the shared builder at the same cut, over the same fleet.
    const auto fleet = fleet23();
    const auto oracle = yuzu::server::build_dex_apps_model(
        &store, "7d", yuzu::server::dex_iso_since_at(now, 7), "all",
        std::optional<std::vector<std::string>>{yuzu::server::dex_apps_online_ids(fleet, "all")},
        yuzu::server::DexPolicyInForce{});
    REQUIRE_FALSE(oracle.degraded);
    const auto through_seam = api->apps("7d", "all");
    REQUIRE_FALSE(through_seam.degraded);
    CHECK(yuzu::server::dex_apps_json(through_seam) == yuzu::server::dex_apps_json(oracle));
}

// The route-level cases (throwing or unwired DexApi) live in test_dex_routes.cpp.
