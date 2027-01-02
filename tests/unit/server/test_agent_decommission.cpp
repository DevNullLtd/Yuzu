// AgentDecommission cascade tests (ADR-3018 Decision 11 / roadmap D-3): the
// single decommission entry point that fans `delete_agent(agent_id)` across
// EVERY per-agent store, so an operator decommission durably erases a machine's
// stored rows (see agent_decommission.hpp for what Deleted means per store), the
// GDPR-erasure path the per-store `delete_agent` methods could not deliver on their own
// (zero production callers before this seam).
//
// Two layers:
//   * pure fan-out logic ([decommission]) — order, counts, null-skip,
//     best-effort continue-on-throw AND continue-on-false (a non-throwing delete
//     that did not commit is Failed, not Deleted), empty-id guard — driven
//     through the `add_store` seam with recording/throwing/failing fakes (no
//     database needed);
//   * a real-store fan-out ([pg][decommission][software_licensing]) — populate
//     all twelve stores (all born-on-PG), decommission one agent, and assert its
//     rows are gone from EVERY store while a bystander survives, including the
//     software_licensing, app_usage and offline_endpoint (#5682) stores.

#include <algorithm>
#include <catch2/catch_test_macros.hpp>

#include "agent_decommission.hpp"

#include "app_perf_daily_store.hpp"
#include "device_ci_kinds.hpp"
#include "guaranteed_state_store.hpp"
#include "management_group_store.hpp"
#include "device_inventory_store.hpp"
#include "inventory_ingest_outcome.hpp"
#include "inventory_store.hpp"
#include "software_inventory_store.hpp"
#include "software_licensing_store.hpp"
#include "software_lifecycle_store.hpp"
#include "app_usage_store.hpp"
#include "certificate_inventory_store.hpp"
#include "offline_endpoint_store.hpp"
#include "protection_store.hpp"

#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"

#include <yuzu/metrics.hpp>

#include <libpq-fe.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <cstdio>
#include <vector>

using yuzu::server::AgentDecommission;
using yuzu::server::AgentDecommissionStores;
using yuzu::server::DecommissionOutcome;
using yuzu::server::DecommissionResult;
using yuzu::server::to_string;

namespace {

// Find one store's line in an aggregated result by name (registration order is
// asserted separately, but named lookups keep the per-store assertions legible).
const yuzu::server::DecommissionStoreResult* find_store(const DecommissionResult& r,
                                                        std::string_view name) {
    for (const auto& s : r.stores)
        if (s.store == name)
            return &s;
    return nullptr;
}

} // namespace

// ── Pure fan-out logic (no database) ─────────────────────────────────────────

TEST_CASE("AgentDecommission fans delete_agent across every registered target, in order",
          "[decommission]") {
    std::vector<std::string> seen_a;
    std::vector<std::string> seen_b;

    AgentDecommission cascade;
    cascade.add_store("alpha", [&](std::string_view id) {
        seen_a.emplace_back(id);
        return true;
    });
    cascade.add_store("beta", [&](std::string_view id) {
        seen_b.emplace_back(id);
        return true;
    });

    const auto result = cascade.decommission("agent-x");

    CHECK(result.agent_id == "agent-x");
    CHECK(result.deleted == 2);
    CHECK(result.skipped == 0);
    CHECK(result.failed == 0);
    CHECK(result.ok());

    // Every target was invoked with the right agent id.
    REQUIRE(seen_a.size() == 1);
    REQUIRE(seen_b.size() == 1);
    CHECK(seen_a[0] == "agent-x");
    CHECK(seen_b[0] == "agent-x");

    // Per-store lines are in registration order, all Deleted.
    REQUIRE(result.stores.size() == 2);
    CHECK(result.stores[0].store == "alpha");
    CHECK(result.stores[1].store == "beta");
    CHECK(result.stores[0].outcome == DecommissionOutcome::Deleted);
    CHECK(result.stores[1].outcome == DecommissionOutcome::Deleted);
}

TEST_CASE("AgentDecommission skips a null/unconfigured store without failing the others",
          "[decommission]") {
    int live_calls = 0;

    AgentDecommission cascade;
    cascade.add_store("live-before", [&](std::string_view) {
        ++live_calls;
        return true;
    });
    cascade.add_store("unconfigured", nullptr); // e.g. a store not present on this deployment
    cascade.add_store("live-after", [&](std::string_view) {
        ++live_calls;
        return true;
    });

    const auto result = cascade.decommission("agent-x");

    CHECK(result.deleted == 2);
    CHECK(result.skipped == 1);
    CHECK(result.failed == 0);
    CHECK(result.ok()); // a Skipped target is not a failure
    CHECK(live_calls == 2); // both live stores still ran

    const auto* skipped = find_store(result, "unconfigured");
    REQUIRE(skipped != nullptr);
    CHECK(skipped->outcome == DecommissionOutcome::Skipped);
    CHECK(skipped->error.empty());
}

TEST_CASE("AgentDecommission reports a single store failure but does not abort the rest",
          "[decommission]") {
    int after_calls = 0;

    SECTION("a std::exception is captured, later stores still run") {
        AgentDecommission cascade;
        cascade.add_store("ok-before", [](std::string_view) { return true; });
        cascade.add_store("boom",
                          [](std::string_view) -> bool { throw std::runtime_error("kaboom"); });
        cascade.add_store("ok-after", [&](std::string_view) {
            ++after_calls;
            return true;
        });

        const auto result = cascade.decommission("agent-x");

        CHECK(result.deleted == 2);
        CHECK(result.failed == 1);
        CHECK(result.skipped == 0);
        CHECK_FALSE(result.ok());
        CHECK(after_calls == 1); // the throw did NOT abort the fan-out

        const auto* boom = find_store(result, "boom");
        REQUIRE(boom != nullptr);
        CHECK(boom->outcome == DecommissionOutcome::Failed);
        CHECK(boom->error == "kaboom");
    }

    SECTION("a non-std throw is captured as an unknown exception") {
        AgentDecommission cascade;
        cascade.add_store("boom", [](std::string_view) -> bool { throw 42; });
        cascade.add_store("ok-after", [&](std::string_view) {
            ++after_calls;
            return true;
        });

        const auto result = cascade.decommission("agent-x");

        CHECK(result.failed == 1);
        CHECK(result.deleted == 1);
        CHECK(after_calls == 1);

        const auto* boom = find_store(result, "boom");
        REQUIRE(boom != nullptr);
        CHECK(boom->outcome == DecommissionOutcome::Failed);
        CHECK(boom->error == "unknown exception");
    }
}

// The failure mode the void-returning interface structurally could NOT express
// (and so had no test): a store whose delete_agent returns WITHOUT throwing but
// reports that the delete is not confirmed committed: the real-world transient-PG case,
// where `with_txn_for` rolls back and returns false. It MUST record Failed, not
// Deleted, so a DecommissionResult can never claim erasure that never happened.
TEST_CASE("AgentDecommission records a non-throwing false return as Failed, not Deleted",
          "[decommission]") {
    int after_calls = 0;

    AgentDecommission cascade;
    cascade.add_store("ok-before", [](std::string_view) { return true; });
    // No throw, just a truthful "the delete is not confirmed committed" (e.g. a rolled-back
    // transaction / a lease it never acquired). Under the old void interface this
    // returned normally and was unconditionally recorded Deleted.
    cascade.add_store("silent-fail", [](std::string_view) { return false; });
    cascade.add_store("ok-after", [&](std::string_view) {
        ++after_calls;
        return true;
    });

    const auto result = cascade.decommission("agent-x");

    CHECK(result.deleted == 2);
    CHECK(result.failed == 1);
    CHECK(result.skipped == 0);
    CHECK_FALSE(result.ok()); // a store that did not commit flips ok() to false
    CHECK(after_calls == 1);  // the false return did NOT abort the fan-out

    const auto* sf = find_store(result, "silent-fail");
    REQUIRE(sf != nullptr);
    CHECK(sf->outcome == DecommissionOutcome::Failed); // NOT Deleted
    CHECK_FALSE(sf->error.empty());                    // a diagnostic is recorded
    // The text says "not confirmed", never "did not commit": an unacknowledged COMMIT is a false
    // return too, and its rows may be gone.
    CHECK(sf->error == "delete_agent reported failure (delete not confirmed committed)");
}

TEST_CASE("AgentDecommission treats an empty agent_id as a no-op — nothing is invoked",
          "[decommission]") {
    int calls = 0;

    AgentDecommission cascade;
    cascade.add_store("a", [&](std::string_view) {
        ++calls;
        return true;
    });
    cascade.add_store("b", [&](std::string_view) {
        ++calls;
        return true;
    });

    const auto result = cascade.decommission("");

    CHECK(calls == 0); // never touch a store with an empty id (no WHERE agent_id = '')
    CHECK(result.deleted == 0);
    CHECK(result.failed == 0);
    CHECK(result.skipped == cascade.target_count());
    CHECK(result.ok());
    for (const auto& s : result.stores)
        CHECK(s.outcome == DecommissionOutcome::Skipped);
}

TEST_CASE("AgentDecommission null-store constructor registers every store as Skipped",
          "[decommission]") {
    // The all-null construction (a deployment that configured no per-agent
    // stores) fans to nothing but still audits one line per store.
    AgentDecommission cascade{AgentDecommissionStores{}};
    CHECK(cascade.target_count() == 12); // inventory + 5 typed projections + presence + certs +
                                         // the Guardian census (guaranteed_state, #5675) +
                                         // protection state + declared lifecycle facts +
                                         // management-group memberships (#6352)

    const auto result = cascade.decommission("agent-x");
    CHECK(result.deleted == 0);
    CHECK(result.failed == 0);
    CHECK(result.skipped == 12);
    // The membership store is registered LAST: its point-in-time removal runs after every store
    // that can fail earlier, and the audit row lists it last.
    REQUIRE(result.stores.size() == 12);
    CHECK(result.stores.back().store == "management_group_memberships");
    // The Decision-11 store is present in the audit even when unconfigured.
    const auto* sl = find_store(result, "software_licensing");
    REQUIRE(sl != nullptr);
    CHECK(sl->outcome == DecommissionOutcome::Skipped);
}

TEST_CASE("DecommissionOutcome renders stable audit tags", "[decommission]") {
    CHECK(std::string_view(to_string(DecommissionOutcome::Deleted)) == "deleted");
    CHECK(std::string_view(to_string(DecommissionOutcome::Skipped)) == "skipped");
    CHECK(std::string_view(to_string(DecommissionOutcome::Failed)) == "failed");
}

namespace {
// Pre-migrated template (see PgTestTemplate in test_helpers.hpp) covering every
// store this file's [pg] tests construct — a store-behaviour test clones an
// already-migrated database instead of re-running the migrations.
yuzu::test::PgTestTemplate decommission_tpl{"decommission", [](const std::string& dsn) {
    yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    yuzu::server::InventoryStore inventory{pool};
    yuzu::server::SoftwareInventoryStore software_inventory{pool};
    yuzu::server::AppPerfDailyStore app_perf_daily{pool};
    yuzu::server::DeviceInventoryStore device_inventory{pool};
    yuzu::server::SoftwareLicensingStore software_licensing{pool};
    yuzu::server::AppUsageStore app_usage{pool};
    yuzu::server::OfflineEndpointStore offline_endpoint{pool};
    yuzu::server::CertificateInventoryStore certificate_inventory{pool};
    yuzu::server::ProtectionStore protection{pool};
    yuzu::server::SoftwareLifecycleStore software_lifecycle{pool};
    yuzu::server::GuaranteedStateStore guaranteed_state{pool}; // #5675: the ninth store
    yuzu::server::ManagementGroupStore management_groups{pool}; // #6352: last in the cascade
    if (!management_groups.is_open() || !guaranteed_state.is_open() ||
        !certificate_inventory.is_open() || !protection.is_open() || !software_lifecycle.is_open() ||
        !inventory.is_open() ||
        !software_inventory.is_open() || !app_perf_daily.is_open() || !device_inventory.is_open() ||
        !software_licensing.is_open() || !app_usage.is_open() || !offline_endpoint.is_open())
        throw std::runtime_error("decommission template: a store failed to migrate");
}};
} // namespace

// Directly exercise InventoryStore::delete_agent's new empty-id guard and bool
// commit-status return. The cascade short-circuits an empty id to all-Skipped
// before any deleter runs, so this guard is the store-level belt-and-braces
// that is otherwise reached by no test.
TEST_CASE("InventoryStore::delete_agent guards an empty id and reports commit status",
          "[pg][decommission][inventory]") {
    YUZU_REQUIRE_PG_DB_TPL(db, decommission_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    yuzu::server::InventoryStore inv{pool};
    REQUIRE(inv.is_open());
    inv.upsert("agent-x", "hardware_info", R"({"seed":"1"})", 1000);

    // Empty id: guarded — never a `WHERE agent_id = ''` — reports false (no
    // commit), and the real row is untouched.
    CHECK_FALSE(inv.delete_agent(""));
    auto got = inv.get_agent_inventory("agent-x", std::nullopt);
    REQUIRE(got.has_value()); // store open + query OK, not a degrade
    CHECK_FALSE(got->empty());

    // A real delete commits → true, and the row is gone.
    CHECK(inv.delete_agent("agent-x"));
    got = inv.get_agent_inventory("agent-x", std::nullopt);
    REQUIRE(got.has_value());
    CHECK(got->empty());

    // Idempotent: a 0-row delete of an already-erased agent still commits → true.
    CHECK(inv.delete_agent("agent-x"));
}

// ── Real-store fan-out (all born-on-Postgres) ────────────────────────────────

namespace {

std::int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

std::int64_t today_utc_midnight() {
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
    return (now / 86400) * 86400;
}

// Rows a device_ci child table holds for one agent (direct COUNT; -1 on any failure).
long long child_rows(yuzu::server::pg::PgPool& pool, const std::string& table,
                     const std::string& agent_id) {
    auto lease = pool.acquire();
    if (!lease)
        return -1;
    const std::string sql =
        "SELECT count(*) FROM device_inventory_store." + table + " WHERE agent_id = $1";
    auto res = yuzu::server::pg::exec_params(lease.get(), sql.c_str(),
                                             std::vector<std::string>{agent_id});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1)
        return -1;
    return std::atoll(PQgetvalue(res.get(), 0, 0));
}

// Removal-feed tombstones one agent has (direct COUNT; -1 on any failure).
long long removal_rows(yuzu::server::pg::PgPool& pool, const std::string& agent_id) {
    auto lease = pool.acquire();
    if (!lease)
        return -1;
    auto res = yuzu::server::pg::exec_params(
        lease.get(), "SELECT count(*) FROM device_inventory_store.device_removal WHERE agent_id = $1",
        std::vector<std::string>{agent_id});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1)
        return -1;
    return std::atoll(PQgetvalue(res.get(), 0, 0));
}

// Populate one agent across the eight seeded stores (the Guardian census is seeded separately).
// `tag` distinguishes the target agent from the bystander so the assertions can prove
// agent-scoping.
void seed_agent(const std::string& agent_id, yuzu::server::InventoryStore& inv,
                yuzu::server::SoftwareInventoryStore& soft,
                yuzu::server::AppPerfDailyStore& perf,
                yuzu::server::DeviceInventoryStore& dev,
                yuzu::server::SoftwareLicensingStore& lic,
                yuzu::server::AppUsageStore& usage,
                yuzu::server::OfflineEndpointStore& presence) {
    using yuzu::server::AgentLicenseRow;
    using yuzu::server::AppPerfDailyRow;
    using yuzu::server::DeviceCiRecord;
    using yuzu::server::InventoryIngestOutcome;
    using yuzu::server::SoftwareEntry;

    // Generic inventory (a non-typed source; typed ones are filtered from its reads).
    inv.upsert(agent_id, "hardware_info", R"({"seed":"1"})", 1000);

    // Typed installed-software projection.
    std::vector<SoftwareEntry> sw = {{"Chrome", "119", "Google", "2026-01-01"}};
    const std::string sh = yuzu::server::SoftwareInventoryStore::canonical_hash(sw);
    REQUIRE(soft.apply_installed_software(agent_id, sh, sw, 1000) ==
            InventoryIngestOutcome::kStored);

    // Per-device app-perf daily.
    const std::int64_t day = today_utc_midnight() - 86400; // completed day, within retention
    std::vector<AppPerfDailyRow> pr = {{.app_name = "chrome.exe",
                                        .version = "119.0.0.0",
                                        .day = day,
                                        .samples = 100,
                                        .instances_max = 8,
                                        .cpu_avg = 15.0,
                                        .cpu_max = 60.0,
                                        .ws_avg_bytes = 1000,
                                        .ws_max_bytes = 2000}};
    REQUIRE(perf.apply_daily(agent_id, pr));

    // Device-CI (1:1 per agent) — a v2 record carrying one row of EVERY list kind plus the
    // three status-only sections, so the cascade is proven to reach every child table
    // through the device_ci FK (ON DELETE CASCADE), not just the parent row.
    DeviceCiRecord ci;
    ci.hostname = "host-" + agent_id;
    ci.system_uuid = "uuid-" + agent_id;
    ci.blob_version = 2;
    ci.content_hash = "cihash-" + agent_id;
    ci.chassis_serial = "CHS-" + agent_id; // placeholder serials only
    for (const auto& d : yuzu::server::kDeviceCiSections) {
        yuzu::server::DeviceCiSection sec;
        sec.kind = d.section;
        sec.level = "ok";
        if (d.table != nullptr)
            sec.rows.push_back(std::vector<std::string>(static_cast<std::size_t>(d.n_fields), "-"));
        ci.sections.push_back(std::move(sec));
    }
    REQUIRE(dev.apply_device_ci(agent_id, "cihash-" + agent_id,
                                std::optional<DeviceCiRecord>{ci}, 1000) ==
            InventoryIngestOutcome::kStored);

    // Detected licences — carrying the Decision-11 per-user `user_ref` row that
    // is the reason the cascade must reach this store.
    AgentLicenseRow lr;
    lr.product = "Office 365 ProPlus";
    lr.state = "licensed";
    lr.user_scope = "user";
    lr.user_ref = "a1b2c3d4e5f60718"; // keyed-HMAC pseudonym — personal data (Recital 26)
    REQUIRE(lic.replace_agent_licenses(agent_id, {lr}, "lichash-" + agent_id, "hash"));

    // Per-executable last-used app-usage row (Wave 7 PR7.2) — the sixth store.
    using yuzu::server::AgentLastUsedRow;
    AgentLastUsedRow ur;
    ur.exe_key = "chrome.exe";
    ur.first_seen = 1000;
    ur.last_seen = 2000;
    ur.run_count_30d = 5;
    ur.total_seconds_30d = 600;
    REQUIRE(usage.replace_agent_last_used(agent_id, {ur}, "usagehash-" + agent_id, 2000));

    // Presence row (#5682) with a live session, as a connected agent leaves it.
    REQUIRE(presence.upsert(agent_id, "host-" + agent_id, "linux", now_ms(), 0, "1.0.0", "x86_64",
                            "sess-" + agent_id));
}

bool presence_row_exists(yuzu::server::OfflineEndpointStore& presence, const std::string& id) {
    auto stale = presence.query_stale_within(std::chrono::hours(24 * 365));
    REQUIRE(stale.has_value());
    for (const auto& e : stale->rows)
        if (e.agent_id == id)
            return true;
    return false;
}

bool presence_live(yuzu::server::OfflineEndpointStore& presence, const std::string& id) {
    auto live = presence.query_live_ids(std::chrono::hours(1));
    REQUIRE(live.has_value());
    for (const auto& p : *live)
        if (p.agent_id == id)
            return true;
    return false;
}

// #5675: one Guardian rule, and a census row for an agent through the real ingest path.
yuzu::server::GuaranteedStateRuleRow gs_rule(const std::string& rule_id) {
    yuzu::server::GuaranteedStateRuleRow r;
    r.rule_id = rule_id;
    r.name = "guard-" + rule_id;
    r.yaml_source = "apiVersion: yuzu.io/v1alpha1\nkind: GuaranteedStateRule\n";
    r.version = 1;
    r.enabled = true;
    r.enforcement_mode = "enforce";
    r.severity = "high";
    r.os_target = "windows";
    r.scope_expr = "tag:workstations";
    r.created_at = "2026-04-19T12:00:00Z";
    r.updated_at = "2026-04-19T12:00:00Z";
    r.created_by = "alice";
    r.updated_by = "alice";
    return r;
}

void seed_census(yuzu::server::GuaranteedStateStore& gs, const std::string& agent_id,
                 const std::string& rule_id, const std::string& event_type) {
    yuzu::server::GuaranteedStateEventRow e;
    e.event_id = "evt-" + agent_id + "-" + rule_id;
    e.rule_id = rule_id;
    e.agent_id = agent_id;
    e.event_type = event_type;
    e.severity = "high";
    e.guard_type = "registry";
    e.guard_category = "event";
    e.timestamp = "2026-04-19T12:00:00Z";
    e.agent_ns = 1'700'000'000'000'000'000LL;
    e.received_ns = 1'700'000'000'000'000'000LL;
    REQUIRE(gs.insert_event_classified(e).outcome == yuzu::server::EventInsertOutcome::Inserted);
}

// #6352: management-group memberships. The root group is created by ServerImpl at boot, not by
// the store migration, so a bare store has none; bootstrap it the way server.cpp does.
struct MembershipSeed {
    std::string root;
    std::string shared;      // agent-del and agent-bystander
    std::string only_del;    // agent-del only (static)
    std::string dynamic_del; // agent-del only (dynamic)
    std::vector<std::string> bystander_groups;
};

std::vector<std::string> sorted(std::vector<std::string> v) {
    std::sort(v.begin(), v.end());
    return v;
}

MembershipSeed seed_memberships(yuzu::server::ManagementGroupStore& mg) {
    using yuzu::server::ManagementGroup;
    using yuzu::server::ManagementGroupStore;
    ManagementGroup root;
    root.id = ManagementGroupStore::kRootGroupId;
    root.name = "All Devices";
    root.membership_type = "dynamic";
    root.scope_expression = "*";
    root.created_by = "system";
    REQUIRE(mg.create_group(root).has_value());
    auto make = [&](const char* name, const char* type) {
        ManagementGroup g;
        g.name = name;
        g.membership_type = type;
        auto id = mg.create_group(g);
        REQUIRE(id.has_value());
        return *id;
    };
    MembershipSeed out;
    out.root = ManagementGroupStore::kRootGroupId;
    out.shared = make("Shared", "static");
    out.only_del = make("Only del", "static");
    out.dynamic_del = make("Dynamic del", "dynamic");
    REQUIRE(mg.add_member(out.root, "agent-del").has_value());
    REQUIRE(mg.add_member(out.shared, "agent-del").has_value());
    REQUIRE(mg.add_member(out.only_del, "agent-del").has_value());
    mg.refresh_dynamic_membership(out.dynamic_del, {"agent-del"});
    REQUIRE(mg.add_member(out.root, "agent-bystander").has_value());
    REQUIRE(mg.add_member(out.shared, "agent-bystander").has_value());
    out.bystander_groups = {out.root, out.shared};
    return out;
}

void exec_ddl(const std::string& dsn, const std::string& sql) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(conn.get(), sql.c_str())};
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.ok());
}

} // namespace

TEST_CASE("AgentDecommission erases an agent from every real store; a bystander survives",
          "[pg][decommission][software_licensing]") {
    YUZU_REQUIRE_PG_DB_TPL(db, decommission_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    REQUIRE(pool.valid());

    yuzu::server::InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());

    yuzu::server::SoftwareInventoryStore software_inventory{pool};
    yuzu::server::AppPerfDailyStore app_perf_daily{pool};
    yuzu::server::DeviceInventoryStore device_inventory{pool};
    yuzu::server::SoftwareLicensingStore software_licensing{pool};
    yuzu::server::AppUsageStore app_usage{pool};
    yuzu::server::OfflineEndpointStore offline_endpoint{pool};
    yuzu::server::CertificateInventoryStore certificate_inventory{pool};
    yuzu::server::ProtectionStore protection{pool};
    yuzu::server::SoftwareLifecycleStore software_lifecycle{pool};
    yuzu::server::GuaranteedStateStore guaranteed_state{pool};
    yuzu::server::ManagementGroupStore management_groups{pool};
    REQUIRE(management_groups.is_open());
    REQUIRE(guaranteed_state.is_open());
    REQUIRE(certificate_inventory.is_open());
    REQUIRE(protection.is_open());
    REQUIRE(software_inventory.is_open());
    REQUIRE(app_perf_daily.is_open());
    REQUIRE(device_inventory.is_open());
    REQUIRE(software_licensing.is_open());
    REQUIRE(app_usage.is_open());
    REQUIRE(offline_endpoint.is_open());

    seed_agent("agent-del", inventory, software_inventory, app_perf_daily, device_inventory,
               software_licensing, app_usage, offline_endpoint);
    seed_agent("agent-bystander", inventory, software_inventory, app_perf_daily, device_inventory,
               software_licensing, app_usage, offline_endpoint);
    REQUIRE(presence_row_exists(offline_endpoint, "agent-del"));

    // AM-12: a protection record for each agent (one product row each).
    yuzu::server::ProtectionReport protection_report;
    for (auto& sec : protection_report.sections)
        sec.level = "ok";
    protection_report.av_products = {{"Acme Guard", "active"}};
    REQUIRE(protection.replace_report("agent-del", "h-del", protection_report));
    REQUIRE(protection.replace_report("agent-bystander", "h-by", protection_report));

    // The support-end date each agent's OS declared.
    REQUIRE(software_lifecycle.is_open());
    REQUIRE(software_lifecycle.upsert_declared(
        {{"agent-del", "os:ubuntu", "24.04", yuzu::server::LifecycleEvent::end_of_support,
          "2029-04-01", 100},
         {"agent-bystander", "os:ubuntu", "24.04", yuzu::server::LifecycleEvent::end_of_support,
          "2029-04-01", 100}}));

    // #5675: the Guardian census. An errored row for the target and a compliant one for the
    // bystander, on two rules, so the delete is proven agent-scoped and not rule-scoped.
    REQUIRE(guaranteed_state.create_rule(gs_rule("r1")));
    REQUIRE(guaranteed_state.create_rule(gs_rule("r2")));
    seed_census(guaranteed_state, "agent-del", "r1", "guard.unhealthy");
    seed_census(guaranteed_state, "agent-del", "r2", "guard.unhealthy");
    seed_census(guaranteed_state, "agent-bystander", "r1", "guard.compliant");
    REQUIRE(guaranteed_state.agent_rule_statuses_for_agent("agent-del").value().size() == 2);

    // #6352: management-group memberships. agent-del is in the root group, two static groups
    // (one shared with the bystander) and one dynamic group; the bystander is in the shared group
    // and the root group. The seed is shared with the fan-out assertions below.
    const MembershipSeed groups = seed_memberships(management_groups);

    AgentDecommission cascade{AgentDecommissionStores{
        .inventory = &inventory,
        .software_inventory = &software_inventory,
        .app_perf_daily = &app_perf_daily,
        .device_inventory = &device_inventory,
        .software_licensing = &software_licensing,
        .app_usage = &app_usage,
        .offline_endpoint = &offline_endpoint,
        .certificate_inventory = &certificate_inventory,
        .guaranteed_state = &guaranteed_state,
        .protection = &protection,
        .software_lifecycle = &software_lifecycle,
        .management_group_memberships = &management_groups,
    }};

    const auto result = cascade.decommission("agent-del");

    // One decommission call fanned to all twelve stores, all Deleted.
    CHECK(result.deleted == 12);
    CHECK(result.skipped == 0);
    CHECK(result.failed == 0);
    CHECK(result.ok());
    const auto* sl = find_store(result, "software_licensing");
    REQUIRE(sl != nullptr);
    CHECK(sl->outcome == DecommissionOutcome::Deleted); // the SLE store IS included
    const auto* au = find_store(result, "app_usage");
    REQUIRE(au != nullptr);
    CHECK(au->outcome == DecommissionOutcome::Deleted); // the app_usage store IS included
    const auto* oe = find_store(result, "offline_endpoint");
    REQUIRE(oe != nullptr);
    CHECK(oe->outcome == DecommissionOutcome::Deleted); // the presence store IS included
    const auto* ci = find_store(result, "certificate_inventory");
    REQUIRE(ci != nullptr);
    CHECK(ci->outcome == DecommissionOutcome::Deleted); // the certificate store IS included
    const auto* gs = find_store(result, "guaranteed_state");
    REQUIRE(gs != nullptr);
    CHECK(gs->outcome == DecommissionOutcome::Deleted); // the Guardian census store IS included
    const auto* pr = find_store(result, "protection");
    REQUIRE(pr != nullptr);
    CHECK(pr->outcome == DecommissionOutcome::Deleted); // the protection store IS included
    const auto* mg = find_store(result, "management_group_memberships");
    REQUIRE(mg != nullptr);
    CHECK(mg->outcome == DecommissionOutcome::Deleted); // the membership store IS included

    // Re-read the table: agent-del is in no group at all (static, dynamic and root alike), and the
    // bystander keeps its exact set. A Deleted outcome alone would pass an empty-bodied delete_agent.
    auto del_groups = management_groups.get_agent_groups("agent-del");
    REQUIRE(del_groups.has_value());
    CHECK(del_groups->empty());
    CHECK(sorted(management_groups.get_agent_groups("agent-bystander").value()) ==
          sorted(groups.bystander_groups));
    // The result names WHICH groups the agent left, sorted, as `<n>:<ids>`.
    CHECK(mg->detail ==
          yuzu::server::format_group_evidence(
              {groups.root, groups.shared, groups.only_del, groups.dynamic_del}));
    // Only the membership store reports evidence.
    for (const auto& st : result.stores)
        if (st.store != "management_group_memberships")
            CHECK(st.detail.empty());

    // Re-read the table: a Deleted outcome alone would pass an empty-bodied delete_agent.
    auto census_del = guaranteed_state.agent_rule_statuses_for_agent("agent-del");
    REQUIRE(census_del.has_value());
    CHECK(census_del->empty());
    auto census_by = guaranteed_state.agent_rule_statuses_for_agent("agent-bystander");
    REQUIRE(census_by.has_value());
    CHECK(census_by->size() == 1);

    // agent-del is gone from EVERY store.
    auto inv_del = inventory.get_agent_inventory("agent-del", std::nullopt);
    REQUIRE(inv_del.has_value()); // store open + query OK → empty value, not a degrade
    CHECK(inv_del->empty());

    auto soft_del = software_inventory.get_agent_software("agent-del");
    REQUIRE(soft_del.has_value()); // store open + query OK → empty value, not a degrade
    CHECK(soft_del->empty());

    auto perf_del = app_perf_daily.get_agent_app_perf("agent-del");
    REQUIRE(perf_del.has_value());
    CHECK(perf_del->empty());

    auto ci_del = device_inventory.get_device_ci("agent-del");
    REQUIRE(ci_del.has_value());        // no read degrade
    CHECK_FALSE(ci_del->has_value());   // record absent

    // The v2 children went with the parent: nothing readable, and every child table is empty
    // for the target (a direct COUNT, so a missed table cannot hide behind the read path).
    auto ci_secs_del = device_inventory.get_device_ci_sections("agent-del");
    REQUIRE(ci_secs_del.has_value());
    CHECK(ci_secs_del->empty());
    CHECK(child_rows(pool, "device_ci_section", "agent-del") == 0);
    for (const auto& d : yuzu::server::kDeviceCiSections)
        if (d.table != nullptr)
            CHECK(child_rows(pool, d.table, "agent-del") == 0);

    auto lic_del = software_licensing.agent_licenses("agent-del");
    REQUIRE(lic_del.has_value());
    CHECK(lic_del->empty());
    auto lic_hash = software_licensing.stored_hash("agent-del");
    REQUIRE(lic_hash.has_value());
    CHECK_FALSE(lic_hash->has_value()); // state row gone

    // The removal feed: the cascade left exactly one tombstone for the target (the device store's
    // delete is the writer, so the store count and kCascadeStoreCount do not move) and none for the
    // bystander.
    CHECK(removal_rows(pool, "agent-del") == 1);
    CHECK(removal_rows(pool, "agent-bystander") == 0);

    // The bystander is untouched in EVERY store (agent-scoped deletes).
    auto inv_by = inventory.get_agent_inventory("agent-bystander", std::nullopt);
    REQUIRE(inv_by.has_value());
    CHECK_FALSE(inv_by->empty());

    auto soft_by = software_inventory.get_agent_software("agent-bystander");
    REQUIRE(soft_by.has_value());
    CHECK(soft_by->size() == 1);

    auto perf_by = app_perf_daily.get_agent_app_perf("agent-bystander");
    REQUIRE(perf_by.has_value());
    CHECK(perf_by->size() == 1);

    auto ci_by = device_inventory.get_device_ci("agent-bystander");
    REQUIRE(ci_by.has_value());
    CHECK(ci_by->has_value());
    auto ci_secs_by = device_inventory.get_device_ci_sections("agent-bystander");
    REQUIRE(ci_secs_by.has_value());
    CHECK(ci_secs_by->size() == yuzu::server::kDeviceCiSectionCount); // every section survives
    for (const auto& d : yuzu::server::kDeviceCiSections)
        if (d.table != nullptr)
            CHECK(child_rows(pool, d.table, "agent-bystander") == 1);

    auto lic_by = software_licensing.agent_licenses("agent-bystander");
    REQUIRE(lic_by.has_value());
    CHECK(lic_by->size() == 1);

    auto usage_del = app_usage.get_agent_last_used("agent-del");
    REQUIRE(usage_del.has_value());
    CHECK(usage_del->empty());
    auto usage_hash = app_usage.stored_hash("agent-del");
    REQUIRE(usage_hash.has_value());
    CHECK_FALSE(usage_hash->has_value()); // state row gone

    auto usage_by = app_usage.get_agent_last_used("agent-bystander");
    REQUIRE(usage_by.has_value());
    CHECK(usage_by->size() == 1);

    // The declared fact is gone for the target and untouched for the bystander.
    const auto facts = software_lifecycle.declared_for(
        {{"os:ubuntu", "24.04", "agent-del"}, {"os:ubuntu", "24.04", "agent-bystander"}});
    REQUIRE(facts.has_value());
    REQUIRE(facts->size() == 1);
    CHECK(facts->front().agent_id == "agent-bystander");

    // The protection record is gone for the target and untouched for the bystander.
    const auto prot_del = protection.snapshot("agent-del");
    REQUIRE_FALSE(prot_del.has_value());
    CHECK(prot_del.error() == yuzu::server::ProtectionReadError::kNotFound);
    const auto prot_by = protection.snapshot("agent-bystander");
    REQUIRE(prot_by.has_value());
    CHECK(prot_by->report.av_products.size() == 1);

    // The presence row (hostname included) is gone despite its live session_id;
    // the bystander's row survives.
    CHECK_FALSE(presence_row_exists(offline_endpoint, "agent-del"));
    CHECK_FALSE(presence_live(offline_endpoint, "agent-del"));
    CHECK(presence_row_exists(offline_endpoint, "agent-bystander"));
    CHECK(presence_live(offline_endpoint, "agent-bystander"));
}

TEST_CASE("AgentDecommission over real stores skips an unconfigured store, still erases the rest",
          "[pg][decommission][software_licensing]") {
    YUZU_REQUIRE_PG_DB_TPL(db, decommission_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    REQUIRE(pool.valid());

    yuzu::server::SoftwareLicensingStore software_licensing{pool};
    REQUIRE(software_licensing.is_open());

    yuzu::server::AgentLicenseRow lr;
    lr.product = "Office";
    lr.state = "licensed";
    lr.user_scope = "user";
    lr.user_ref = "deadbeefdeadbeef";
    REQUIRE(software_licensing.replace_agent_licenses("agent-del", {lr}, "h", "hash"));

    // A deployment with ONLY the licensing store configured (e.g. the other
    // per-agent stores are absent): every null store is skipped, the live one is
    // still erased, and the fan-out reports ok().
    AgentDecommission cascade{AgentDecommissionStores{
        .software_licensing = &software_licensing,
    }};

    const auto result = cascade.decommission("agent-del");
    CHECK(result.deleted == 1);
    CHECK(result.skipped == 11);
    CHECK(result.failed == 0);
    CHECK(result.ok());

    auto post = software_licensing.agent_licenses("agent-del");
    REQUIRE(post.has_value());
    CHECK(post->empty());
}

// #5675: a census store whose DELETE fails is reported Failed (never Deleted) while every other
// store still erases, so the Art.17 evidence stays truthful and the re-issue completes it.
TEST_CASE("AgentDecommission reports a failing Guardian census delete as Failed, others Deleted",
          "[pg][decommission]") {
    YUZU_REQUIRE_PG_DB_TPL(db, decommission_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    REQUIRE(pool.valid());

    yuzu::server::InventoryStore inventory{pool};
    yuzu::server::SoftwareInventoryStore software_inventory{pool};
    yuzu::server::AppPerfDailyStore app_perf_daily{pool};
    yuzu::server::DeviceInventoryStore device_inventory{pool};
    yuzu::server::SoftwareLicensingStore software_licensing{pool};
    yuzu::server::AppUsageStore app_usage{pool};
    yuzu::server::OfflineEndpointStore offline_endpoint{pool};
    yuzu::server::CertificateInventoryStore certificate_inventory{pool};
    yuzu::server::ProtectionStore protection{pool};
    yuzu::server::SoftwareLifecycleStore software_lifecycle{pool};
    yuzu::server::GuaranteedStateStore guaranteed_state{pool};
    yuzu::server::ManagementGroupStore management_groups{pool};
    REQUIRE(management_groups.is_open());
    REQUIRE(inventory.is_open());
    REQUIRE(guaranteed_state.is_open());

    seed_agent("agent-del", inventory, software_inventory, app_perf_daily, device_inventory,
               software_licensing, app_usage, offline_endpoint);
    REQUIRE(guaranteed_state.create_rule(gs_rule("r1")));
    seed_census(guaranteed_state, "agent-del", "r1", "guard.unhealthy");

    exec_ddl(db.dsn(), "CREATE FUNCTION guaranteed_state_store.yuzu_test_decom_fail() RETURNS "
                       "trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'forced census "
                       "delete failure' USING ERRCODE = 'XX000'; END $$");
    exec_ddl(db.dsn(), "CREATE TRIGGER yuzu_test_decom_fail BEFORE DELETE ON "
                       "guaranteed_state_store.guardian_agent_rule_status FOR EACH ROW EXECUTE "
                       "FUNCTION guaranteed_state_store.yuzu_test_decom_fail()");

    AgentDecommission cascade{AgentDecommissionStores{
        .inventory = &inventory,
        .software_inventory = &software_inventory,
        .app_perf_daily = &app_perf_daily,
        .device_inventory = &device_inventory,
        .software_licensing = &software_licensing,
        .app_usage = &app_usage,
        .offline_endpoint = &offline_endpoint,
        .certificate_inventory = &certificate_inventory,
        .guaranteed_state = &guaranteed_state,
        .protection = &protection,
        .software_lifecycle = &software_lifecycle,
        .management_group_memberships = &management_groups,
    }};

    const auto result = cascade.decommission("agent-del");
    CHECK(result.failed == 1);
    CHECK(result.deleted == 11);
    CHECK_FALSE(result.ok());
    for (const auto& st : result.stores) {
        if (st.store == "guaranteed_state")
            CHECK(st.outcome == DecommissionOutcome::Failed);
        else
            CHECK(st.outcome == DecommissionOutcome::Deleted);
    }
    // The failed erasure left the census row in place.
    CHECK(guaranteed_state.agent_rule_statuses_for_agent("agent-del").value().size() == 1);
    // A failing OTHER store does not undo the device store's tombstone: the removal signal stands
    // while the cascade is incomplete.
    CHECK(removal_rows(pool, "agent-del") == 1);

    // Operator fixes the cause and re-issues: idempotent, completes the erasure.
    exec_ddl(db.dsn(), "DROP TRIGGER yuzu_test_decom_fail ON "
                       "guaranteed_state_store.guardian_agent_rule_status");
    const auto retry = cascade.decommission("agent-del");
    CHECK(retry.ok());
    CHECK(retry.deleted == 12);
    CHECK(guaranteed_state.agent_rule_statuses_for_agent("agent-del").value().empty());
    // The retry re-ran the device store's delete, which appended a second tombstone for the same
    // agent_id (harmless: the feed's consumers erase idempotently).
    CHECK(removal_rows(pool, "agent-del") == 2);
}

TEST_CASE("AgentDecommission records a failing lifecycle delete as Failed, never Deleted",
          "[pg][decommission]") {
    YUZU_REQUIRE_PG_DB_TPL(db, decommission_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    yuzu::server::SoftwareLifecycleStore software_lifecycle{pool};
    REQUIRE(software_lifecycle.is_open());
    exec_ddl(db.dsn(), "DROP TABLE software_lifecycle_store.lifecycle_declared");

    AgentDecommission cascade{
        AgentDecommissionStores{.software_lifecycle = &software_lifecycle}};
    const auto result = cascade.decommission("agent-del");
    CHECK(result.failed == 1);
    CHECK(result.deleted == 0);
    const auto* lc = find_store(result, "software_lifecycle");
    REQUIRE(lc != nullptr);
    CHECK(lc->outcome == DecommissionOutcome::Failed);
}

// #6352: a membership store whose DELETE fails is reported Failed (never Deleted), the other eleven
// stores still erase, the membership rows are still present, and the re-issue completes the
// erasure.
// The membership store is registered last, so this proves the Failed aggregation, not that the loop
// continues AFTER it; the generic continuation tests above cover that property.
TEST_CASE("AgentDecommission reports a failing membership delete as Failed, others Deleted",
          "[pg][decommission][management_group]") {
    YUZU_REQUIRE_PG_DB_TPL(db, decommission_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    REQUIRE(pool.valid());

    yuzu::server::InventoryStore inventory{pool};
    yuzu::server::SoftwareInventoryStore software_inventory{pool};
    yuzu::server::AppPerfDailyStore app_perf_daily{pool};
    yuzu::server::DeviceInventoryStore device_inventory{pool};
    yuzu::server::SoftwareLicensingStore software_licensing{pool};
    yuzu::server::AppUsageStore app_usage{pool};
    yuzu::server::OfflineEndpointStore offline_endpoint{pool};
    yuzu::server::CertificateInventoryStore certificate_inventory{pool};
    yuzu::server::ProtectionStore protection{pool};
    yuzu::server::SoftwareLifecycleStore software_lifecycle{pool};
    yuzu::server::GuaranteedStateStore guaranteed_state{pool};
    yuzu::server::ManagementGroupStore management_groups{pool};
    REQUIRE(inventory.is_open());
    REQUIRE(management_groups.is_open());

    seed_agent("agent-del", inventory, software_inventory, app_perf_daily, device_inventory,
               software_licensing, app_usage, offline_endpoint);
    const MembershipSeed groups = seed_memberships(management_groups);

    exec_ddl(db.dsn(), "CREATE FUNCTION management_group_store.yuzu_test_decom_fail() RETURNS "
                       "trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'forced membership "
                       "delete failure' USING ERRCODE = 'XX000'; END $$");
    exec_ddl(db.dsn(), "CREATE TRIGGER yuzu_test_decom_fail BEFORE DELETE ON "
                       "management_group_store.management_group_members FOR EACH ROW EXECUTE "
                       "FUNCTION management_group_store.yuzu_test_decom_fail()");

    AgentDecommission cascade{AgentDecommissionStores{
        .inventory = &inventory,
        .software_inventory = &software_inventory,
        .app_perf_daily = &app_perf_daily,
        .device_inventory = &device_inventory,
        .software_licensing = &software_licensing,
        .app_usage = &app_usage,
        .offline_endpoint = &offline_endpoint,
        .certificate_inventory = &certificate_inventory,
        .guaranteed_state = &guaranteed_state,
        .protection = &protection,
        .software_lifecycle = &software_lifecycle,
        .management_group_memberships = &management_groups,
    }};

    const auto result = cascade.decommission("agent-del");
    CHECK(result.failed == 1);
    CHECK(result.deleted == 11);
    CHECK_FALSE(result.ok());
    for (const auto& st : result.stores) {
        if (st.store == "management_group_memberships") {
            CHECK(st.outcome == DecommissionOutcome::Failed);
            CHECK(st.detail.empty()); // no evidence for a delete that did not commit
        } else {
            CHECK(st.outcome == DecommissionOutcome::Deleted);
        }
    }
    // The failed delete rolled back: every membership is still there.
    CHECK(sorted(management_groups.get_agent_groups("agent-del").value()) ==
          sorted({groups.root, groups.shared, groups.only_del, groups.dynamic_del}));

    // Operator fixes the cause and re-issues: idempotent, completes the erasure.
    exec_ddl(db.dsn(), "DROP TRIGGER yuzu_test_decom_fail ON "
                       "management_group_store.management_group_members");
    const auto retry = cascade.decommission("agent-del");
    CHECK(retry.ok());
    CHECK(retry.deleted == 12);
    CHECK(management_groups.get_agent_groups("agent-del").value().empty());
    CHECK(sorted(management_groups.get_agent_groups("agent-bystander").value()) ==
          sorted(groups.bystander_groups));
}

// #8703: a membership row held by another transaction ends the membership delete at its lock
// bound, so the cascade records the store Failed with the "not confirmed" text, keeps the rows
// (the whole delete rolled back), and the idempotent re-issue succeeds once the lock clears.
TEST_CASE("AgentDecommission records a membership lock timeout as Failed and the re-issue succeeds",
          "[pg][decommission][management_group]") {
    using namespace std::chrono_literals;
    YUZU_REQUIRE_PG_DB_TPL(db, decommission_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    yuzu::MetricsRegistry metrics; // before the store, which holds a pointer to it
    yuzu::server::ManagementGroupStore management_groups{pool};
    REQUIRE(management_groups.is_open());
    management_groups.set_metrics(&metrics);
    management_groups.set_member_timeouts_for_test(300ms, 5000ms);
    const MembershipSeed groups = seed_memberships(management_groups);

    AgentDecommission cascade{
        AgentDecommissionStores{.management_group_memberships = &management_groups}};

    {
        // Another transaction holds one of the device's membership rows.
        auto lease = pool.try_acquire_for(2s);
        REQUIRE(lease);
        yuzu::server::pg::PgResult begin{PQexec(lease.get(), "BEGIN")};
        REQUIRE(begin.ok());
        yuzu::server::pg::PgResult hold{PQexec(
            lease.get(), ("SELECT 1 FROM management_group_store.management_group_members "
                          "WHERE group_id = '" +
                          groups.only_del + "' AND agent_id = 'agent-del' FOR UPDATE")
                             .c_str())};
        REQUIRE(hold.ok());

        const auto result = cascade.decommission("agent-del");
        CHECK(result.failed == 1);
        CHECK(result.deleted == 0);
        const auto* mg = find_store(result, "management_group_memberships");
        REQUIRE(mg != nullptr);
        CHECK(mg->outcome == DecommissionOutcome::Failed);
        CHECK(mg->detail.empty());
        CHECK(mg->error == "delete_agent reported failure (delete not confirmed committed)");
        CHECK(metrics
                  .counter("yuzu_server_mgmt_group_member_write_fault_total",
                           {{"method", "delete_agent"}, {"reason", "lock_timeout"}})
                  .value() == 1.0);
        yuzu::server::pg::PgResult end{PQexec(lease.get(), "ROLLBACK")};
        CHECK(end.ok());
    }
    // The delete rolled back as a whole: every membership is still there.
    CHECK(sorted(management_groups.get_agent_groups("agent-del").value()) ==
          sorted({groups.root, groups.shared, groups.only_del, groups.dynamic_del}));

    const auto retry = cascade.decommission("agent-del");
    CHECK(retry.ok());
    CHECK(retry.deleted == 1);
    CHECK(management_groups.get_agent_groups("agent-del").value().empty());
    CHECK(sorted(management_groups.get_agent_groups("agent-bystander").value()) ==
          sorted(groups.bystander_groups));
}

// The evidence text is pure: ids sorted, a count prefix, and a bounded list for one audit row.
TEST_CASE("format_group_evidence sorts, counts and bounds the group id list",
          "[decommission][management_group]") {
    using yuzu::server::format_group_evidence;
    CHECK(format_group_evidence({}) == "0:");
    CHECK(format_group_evidence({"b2", "a1"}) == "2:a1,b2");

    std::vector<std::string> many;
    for (std::size_t i = 0; i < yuzu::server::kMaxGroupEvidenceIds + 7; ++i) {
        char buf[16];
        std::snprintf(buf, sizeof buf, "g%04zu", i);
        many.emplace_back(buf);
    }
    const auto text = format_group_evidence(many);
    CHECK(text.rfind(std::to_string(many.size()) + ":g0000,", 0) == 0);
    CHECK(text.size() >= 2);
    CHECK(text.substr(text.size() - 3) == ",+7"); // the rest are counted, not listed

    // Boundaries: exactly the cap lists everything with no suffix; one over adds `,+1`; the sort
    // is by value, not input order.
    std::vector<std::string> cap(many.begin(), many.begin() + yuzu::server::kMaxGroupEvidenceIds);
    std::reverse(cap.begin(), cap.end());
    const auto at_cap = format_group_evidence(cap);
    CHECK(at_cap.rfind("100:g0000,g0001,", 0) == 0);
    CHECK(at_cap.find(",+") == std::string::npos);
    cap.push_back(many[yuzu::server::kMaxGroupEvidenceIds]);
    const auto over = format_group_evidence(cap);
    CHECK(over.substr(over.size() - 3) == ",+1");
    CHECK(text.find("g0099") != std::string::npos); // the 100th id is listed
    CHECK(text.find("g0100") == std::string::npos); // the 101st is only counted
}

// Evidence for a store that committed its delete but could not copy the ids (out of memory): the
// count is still true, the ids are never invented, and a complete list formats as before.
TEST_CASE("format_group_evidence with a count never claims ids it does not have",
          "[decommission][management_group]") {
    using yuzu::server::format_group_evidence;
    CHECK(format_group_evidence({"b2", "a1"}, 2) == "2:a1,b2");
    CHECK(format_group_evidence({}, 0) == "0:");
    CHECK(format_group_evidence({}, 3) == "3:unrecorded");       // ids lost after the commit
    CHECK(format_group_evidence({"a1"}, 3) == "3:unrecorded");   // partial list is never reported
}

// The `add_store_with_detail` contract: evidence a deleter fills is kept only when the delete
// committed, and never survives a false return or a throw.
TEST_CASE("AgentDecommission drops store evidence unless the delete committed",
          "[decommission]") {
    AgentDecommission cascade;
    cascade.add_store_with_detail("fills_then_commits", [](std::string_view, std::string& d) {
        d = "kept";
        return true;
    });
    cascade.add_store_with_detail("fills_then_fails", [](std::string_view, std::string& d) {
        d = "must-not-survive";
        return false;
    });
    cascade.add_store_with_detail("fills_then_throws", [](std::string_view, std::string& d) -> bool {
        d = "must-not-survive";
        throw std::runtime_error("boom");
    });
    cascade.add_store_with_detail("fills_then_throws_non_std", [](std::string_view, std::string& d) -> bool {
        d = "must-not-survive";
        throw 42; // the catch (...) arm
    });
    const auto result = cascade.decommission("agent-x");
    REQUIRE(result.stores.size() == 4);
    CHECK(result.stores[0].outcome == DecommissionOutcome::Deleted);
    CHECK(result.stores[0].detail == "kept");
    CHECK(result.stores[3].outcome == DecommissionOutcome::Failed);
    CHECK(result.stores[3].detail.empty());
    CHECK(result.stores[1].outcome == DecommissionOutcome::Failed);
    CHECK(result.stores[1].detail.empty());
    CHECK(result.stores[2].outcome == DecommissionOutcome::Failed);
    CHECK(result.stores[2].detail.empty());
}

// A NUL-bearing id through the cascade: the membership store refuses it (Failed, nothing deleted),
// it never truncates onto the agent whose id is the prefix.
TEST_CASE("AgentDecommission reports a NUL-bearing id as Failed for the membership store",
          "[pg][decommission][management_group]") {
    YUZU_REQUIRE_PG_DB_TPL(db, decommission_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    yuzu::server::ManagementGroupStore management_groups{pool};
    REQUIRE(management_groups.is_open());
    const MembershipSeed groups = seed_memberships(management_groups);

    AgentDecommission cascade{
        AgentDecommissionStores{.management_group_memberships = &management_groups}};
    const auto result = cascade.decommission(std::string("agent-del\0x", 11));
    CHECK(result.failed == 1);
    CHECK(result.deleted == 0);
    CHECK(sorted(management_groups.get_agent_groups("agent-del").value()) ==
          sorted({groups.root, groups.shared, groups.only_del, groups.dynamic_del}));

    // An id the store never saw is a successful no-op through the cascade.
    const auto unknown = cascade.decommission("never-seen");
    CHECK(unknown.ok());
    CHECK(unknown.deleted == 1);
}

// #5682: unlike the session-guarded remove_if_session, delete_agent removes the
// row whatever its session_id, including a blank one remove_if_session can never match.
TEST_CASE("OfflineEndpointStore::delete_agent erases regardless of session and is idempotent",
          "[pg][decommission][offline]") {
    YUZU_REQUIRE_PG_DB_TPL(db, decommission_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    yuzu::server::OfflineEndpointStore presence{pool};
    REQUIRE(presence.is_open());

    const auto t = now_ms();
    REQUIRE(presence.upsert("agent-live", "host-live", "linux", t, 0, "1.0.0", "x86_64",
                            "sess-live"));
    REQUIRE(presence.upsert("agent-blank", "host-blank", "linux", t, 0, "", "", ""));
    REQUIRE(presence.upsert("agent-bystander", "host-by", "linux", t, 0, "", "", "sess-by"));

    CHECK_FALSE(presence.delete_agent(""));
    CHECK(presence_row_exists(presence, "agent-live"));

    CHECK_FALSE(presence.remove_if_session("agent-blank", ""));
    CHECK(presence.delete_agent("agent-blank"));
    CHECK_FALSE(presence_row_exists(presence, "agent-blank"));

    CHECK(presence_live(presence, "agent-live")); // positive control for the CHECK_FALSE below
    CHECK(presence.delete_agent("agent-live"));
    CHECK_FALSE(presence_row_exists(presence, "agent-live"));
    CHECK_FALSE(presence_live(presence, "agent-live"));

    CHECK(presence.delete_agent("agent-live")); // zero rows still commits
    CHECK(presence_row_exists(presence, "agent-bystander"));
}

// A degraded presence store must be reported Failed by the cascade, never
// Deleted; the re-issued decommission then erases the row.
TEST_CASE("AgentDecommission reports a degraded presence store as Failed then erases on retry",
          "[pg][decommission][offline]") {
    YUZU_REQUIRE_PG_DB_TPL(db, decommission_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2, .lock_timeout_ms = 100}};
    REQUIRE(pool.valid());
    yuzu::server::OfflineEndpointStore presence{pool};
    REQUIRE(presence.is_open());
    REQUIRE(presence.upsert("agent-del", "host-del", "linux", now_ms(), 0, "", "", "sess-del"));

    AgentDecommission cascade{AgentDecommissionStores{.offline_endpoint = &presence}};

    yuzu::server::pg::PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(yuzu::server::pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);
    REQUIRE(yuzu::server::pg::exec_params(
                locker.get(), "LOCK TABLE endpoint_state.endpoints IN ACCESS EXCLUSIVE MODE",
                std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    const auto degraded = cascade.decommission("agent-del");
    CHECK_FALSE(degraded.ok());
    CHECK(degraded.failed == 1);
    CHECK(degraded.deleted == 0);
    const auto* oe = find_store(degraded, "offline_endpoint");
    REQUIRE(oe != nullptr);
    CHECK(oe->outcome == DecommissionOutcome::Failed);

    REQUIRE(yuzu::server::pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);
    CHECK(presence_row_exists(presence, "agent-del")); // the failed delete did not happen

    const auto retried = cascade.decommission("agent-del");
    CHECK(retried.ok());
    CHECK(retried.deleted == 1);
    const auto* oe2 = find_store(retried, "offline_endpoint");
    REQUIRE(oe2 != nullptr);
    CHECK(oe2->outcome == DecommissionOutcome::Deleted);
    CHECK_FALSE(presence_row_exists(presence, "agent-del"));
}

// I3: when the pool cannot lease a connection in time, delete_agent must answer
// false — and the cascade Failed — never true/Deleted for an erasure that did
// not happen. Kills: the no-lease arm of delete_agent returning true. Two failing
// acquires, each bounded by the pool's saturated fast-fail (default 500 ms, at most
// kQueryAcquireTimeout), so ~1 s in total. [slow] is a label only.
TEST_CASE("AgentDecommission reports an exhausted presence pool as Failed then erases on retry",
          "[pg][decommission][offline][slow]") {
    YUZU_REQUIRE_PG_DB_TPL(db, decommission_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    REQUIRE(pool.valid());
    yuzu::server::OfflineEndpointStore presence{pool};
    REQUIRE(presence.is_open());
    REQUIRE(presence.upsert("agent-del", "host-del", "linux", now_ms(), 0, "", "", "sess-del"));

    AgentDecommission cascade{AgentDecommissionStores{.offline_endpoint = &presence}};

    {
        auto held = pool.acquire(); // exhaust the single-connection pool
        REQUIRE(static_cast<bool>(held));

        const auto start_ms = now_ms();
        CHECK_FALSE(presence.delete_agent("agent-del"));
        const auto degraded = cascade.decommission("agent-del");
        CHECK(now_ms() - start_ms < 60'000); // bounded, not a hang

        CHECK_FALSE(degraded.ok());
        CHECK(degraded.failed == 1);
        CHECK(degraded.deleted == 0);
        const auto* oe = find_store(degraded, "offline_endpoint");
        REQUIRE(oe != nullptr);
        CHECK(oe->outcome == DecommissionOutcome::Failed);
    } // lease released

    CHECK(presence_row_exists(presence, "agent-del")); // the failed delete did not happen

    const auto retried = cascade.decommission("agent-del");
    CHECK(retried.ok());
    CHECK(retried.deleted == 1);
    const auto* oe2 = find_store(retried, "offline_endpoint");
    REQUIRE(oe2 != nullptr);
    CHECK(oe2->outcome == DecommissionOutcome::Deleted);
    CHECK_FALSE(presence_row_exists(presence, "agent-del"));
}

// I3: a store that never opened must answer false (cascade Failed), never
// true/Deleted. Kills: the !open_ guard of delete_agent returning true. No
// live database needed — a malformed conninfo never connects (PgPool::valid()
// is false), mirroring test_access_review_store.cpp's unreachable-pool case.
TEST_CASE("AgentDecommission reports a closed presence store as Failed", "[decommission][offline]") {
    yuzu::server::pg::PgPool pool{{.conninfo = "=quohth4eeQu5 garbage =", .size = 1}};
    REQUIRE_FALSE(pool.valid());
    yuzu::server::OfflineEndpointStore presence{pool};
    REQUIRE_FALSE(presence.is_open());

    CHECK_FALSE(presence.delete_agent("x"));

    AgentDecommission cascade{AgentDecommissionStores{.offline_endpoint = &presence}};
    const auto result = cascade.decommission("x");
    CHECK_FALSE(result.ok());
    CHECK(result.failed == 1);
    CHECK(result.deleted == 0);
    const auto* oe = find_store(result, "offline_endpoint");
    REQUIRE(oe != nullptr);
    CHECK(oe->outcome == DecommissionOutcome::Failed);
}

// ─────────────────────────── DRIFT GUARD (the root cause) ───────────────────────
//
// The erasure route's authorization gate is now the single, fixed securable
// `Decommission:Delete` (ADR-3018 Decision 9, amended Wave 7 PR7.2) — it does not
// change as stores are added, which is the whole point of the promotion. But the
// securable being fixed does NOT mean the blast radius is: adding a
// store still widens what ONE Decommission:Delete grant destroys, so this test
// ties the store list to the documented radius instead of to a conjunction.
//
// This test is the tie. It fails the moment a store joins AgentDecommissionStores,
// forcing whoever adds it to answer: is the new store's governing securable's READ
// listed in the blast-radius docs (sle_routes.hpp/.cpp, rest_api_v1.cpp's delete
// block, ADR-3018 Decisions 9/11, rest-api.md)?
//
// If you are here because this test failed:
//   1. Update kCascadeStoreCount below.
//   2. Add the store to the blast-radius lists in sle_routes.hpp/.cpp,
//      agent_decommission.hpp, the OpenAPI `delete` block in rest_api_v1.cpp, and
//      ADR-3018 Decisions 9/11 — naming the securable that governs its READ.
//   3. The gate itself (`Decommission:Delete`) does NOT change — that is the
//      reversal this promotion delivered.
TEST_CASE("decommission cascade: store list is pinned to the DELETE route's documented radius",
          "[decommission][authz]") {
    // Every store null → all registered targets report Skipped, so target_count()
    // is the cascade's registered-store count without needing a live store.
    AgentDecommission cascade{AgentDecommissionStores{}};

    constexpr std::size_t kCascadeStoreCount = 12; // inventory, software_inventory,
                                                   // app_perf_daily, device_inventory,
                                                   // software_licensing, app_usage,
                                                   // offline_endpoint, certificate_inventory,
                                                   // guaranteed_state, protection,
                                                   // software_lifecycle,
                                                   // management_group_memberships
    CHECK(cascade.target_count() == kCascadeStoreCount);

    const auto result = cascade.decommission("agent-x");
    CHECK(result.skipped == kCascadeStoreCount);
    CHECK(result.deleted == 0);
    CHECK(result.failed == 0);
}

// ── The tombstone follows software erasure (device removals feed, PR 2) ──────────────────────

// Kills: reordering the cascade so `device_inventory` (which appends the removal tombstone) runs
// BEFORE `software_inventory`. A consumer that acts on a tombstone erases what it holds, then
// re-walks the software inventory to reconcile; if the tombstone were visible while the software
// rows were still in the store, that walk would resurrect them. The tombstone must therefore follow
// software erasure, and the only thing that guarantees it is this registration order.
TEST_CASE("decommission cascade: software_inventory is registered BEFORE device_inventory (the tombstone "
          "follows software erasure)",
          "[decommission][removals]") {
    AgentDecommission cascade{AgentDecommissionStores{}};
    const auto result = cascade.decommission("agent-x");
    std::ptrdiff_t software = -1;
    std::ptrdiff_t device = -1;
    for (std::size_t i = 0; i < result.stores.size(); ++i) {
        if (result.stores[i].store == "software_inventory")
            software = static_cast<std::ptrdiff_t>(i);
        if (result.stores[i].store == "device_inventory")
            device = static_cast<std::ptrdiff_t>(i);
    }
    REQUIRE(software >= 0);
    REQUIRE(device >= 0);
    CHECK(software < device);
}

// Kills: a paused device store that still appends a tombstone (it would announce a removal whose
// device_ci row was never deleted), and a cascade that reports the paused store as anything but
// Failed. The software rows are already gone at that point (the order above), which is the recorded
// partial-cascade residual: no tombstone until a retry after the repair.
TEST_CASE("AgentDecommission: a paused device store writes no tombstone and reports Failed, write_paused",
          "[pg][decommission][removals]") {
    YUZU_REQUIRE_PG_DB_TPL(db, decommission_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    REQUIRE(pool.valid());
    // Declared BEFORE the store that borrows it, so it is destroyed AFTER it.
    std::atomic<yuzu::server::pg::CollationGate> gate{yuzu::server::pg::CollationGate::Mismatch};
    yuzu::server::InventoryStore inventory{pool};
    yuzu::server::SoftwareInventoryStore software_inventory{pool};
    yuzu::server::AppPerfDailyStore app_perf_daily{pool};
    yuzu::server::DeviceInventoryStore device_inventory{pool};
    yuzu::server::SoftwareLicensingStore software_licensing{pool};
    yuzu::server::AppUsageStore app_usage{pool};
    yuzu::server::OfflineEndpointStore offline_endpoint{pool};
    REQUIRE(inventory.is_open());
    REQUIRE(software_inventory.is_open());
    REQUIRE(app_perf_daily.is_open());
    REQUIRE(device_inventory.is_open());
    REQUIRE(software_licensing.is_open());
    REQUIRE(app_usage.is_open());
    REQUIRE(offline_endpoint.is_open());
    seed_agent("agent-del", inventory, software_inventory, app_perf_daily, device_inventory,
               software_licensing, app_usage, offline_endpoint);

    device_inventory.set_write_gate(&gate);
    REQUIRE(device_inventory.writes_deferred());

    AgentDecommission cascade{AgentDecommissionStores{
        .inventory = &inventory,
        .software_inventory = &software_inventory,
        .app_perf_daily = &app_perf_daily,
        .device_inventory = &device_inventory,
        .software_licensing = &software_licensing,
        .app_usage = &app_usage,
        .offline_endpoint = &offline_endpoint,
    }};
    const auto result = cascade.decommission("agent-del");

    const auto* sw = find_store(result, "software_inventory");
    const auto* dev = find_store(result, "device_inventory");
    REQUIRE(sw != nullptr);
    REQUIRE(dev != nullptr);
    CHECK(sw->outcome == DecommissionOutcome::Deleted); // the software rows are already gone
    CHECK(dev->outcome == DecommissionOutcome::Failed);
    CHECK(dev->write_paused);
    CHECK(removal_rows(pool, "agent-del") == 0);                  // no tombstone
    CHECK(child_rows(pool, "device_ci", "agent-del") == 1);       // the CI row was not deleted

    // After the repair a retry deletes the CI row and appends exactly one tombstone.
    gate.store(yuzu::server::pg::CollationGate::Trusted);
    const auto retry = cascade.decommission("agent-del");
    CHECK(find_store(retry, "device_inventory")->outcome == DecommissionOutcome::Deleted);
    CHECK(removal_rows(pool, "agent-del") == 1);
    CHECK(child_rows(pool, "device_ci", "agent-del") == 0);
}
