/**
 * test_removals_epoch_bump.cpp - the device removals feed's operator epoch bump: the pure request
 * and result helpers (device_removals_epoch_bump.hpp), the store method
 * `DeviceInventoryStore::bump_removals_epoch`, the REST route
 * `POST /api/v1/inventory/removals/epoch-bump` (HardwareRoutes) and its MCP twin
 * `bump_device_removals_epoch`.
 *
 * Both transports are driven through RbacRoleHarness (test_rbac_admin_surface_harness.hpp), so they
 * run off the SAME RbacStore / AuthDB / ApprovalManager and over a REAL DeviceInventoryStore on the
 * harness database. A case that has to make the store fail swaps the bump or the epoch closure.
 * The post-bump consumer refusal over the real feed route is in test_device_removals_feed_pg.cpp.
 *
 * The helper tests need no database. Every other test is PG-gated: it skips when
 * YUZU_TEST_POSTGRES_DSN is unset and fails when set but broken.
 */

#include "device_inventory_store.hpp"
#include "device_removals_epoch_bump.hpp"
#include "device_removals_page_model.hpp"
#include "hardware_routes.hpp"
#include "mcp_jsonrpc.hpp"
#include "mcp_tool_deps.hpp"
#include "pg/pg_exec.hpp"
#include "rbac_admin_predicate.hpp" // kRbacAdminGate*AuditReason
#include "revocation_source_admin_gate.hpp"

#include "test_rbac_admin_surface_harness.hpp" // AuditRecord, RbacRoleHarness

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <libpq-fe.h>

#include <chrono>
#include <cstdlib>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <regex>
#include <string>
#include <thread>
#include <vector>

using namespace yuzu::server;
using nlohmann::json;
namespace eb = yuzu::server::device_removals_epoch_bump;

namespace {

constexpr const char* kRoute = "/api/v1/inventory/removals/epoch-bump";
constexpr const char* kTool = "bump_device_removals_epoch";
constexpr const char* kEpochShape = "^e1:[0-9a-f]{16}$";

json ack_body() { return {{"acknowledge_consumers_rebaseline", true}}; }

// The harness plus a real DeviceInventoryStore on its database and the HardwareRoutes bump route
// registered on the harness's sink. The closures forward to the store unless a test overrides one.
struct BumpHarness : RbacRoleHarness {
    DeviceInventoryStore store;
    HardwareRoutes routes;
    int bump_calls{0};
    int epoch_reads{0};
    // The RbacStore the administrator decision asks; null reproduces a gate that cannot be confirmed.
    RbacStore* gate_rbac{nullptr};
    std::function<std::expected<RemovalsEpochBump, EpochBumpError>()> bump_override;
    std::function<std::optional<std::string>()> epoch_override;
    // The service-scoped refusal's counter hook (the optional Dep): every call is recorded.
    std::vector<std::string> service_scope_denied_calls;

    BumpHarness() : RbacRoleHarness(GuardianStores::kNone), store(auth_db.pool()) {
        REQUIRE(store.is_open());
        gate_rbac = rbac.get();

        const auto bump_fn = [this]() -> std::expected<RemovalsEpochBump, EpochBumpError> {
            ++bump_calls;
            return bump_override ? bump_override() : store.bump_removals_epoch();
        };
        const auto epoch_fn = [this]() -> std::optional<std::string> {
            ++epoch_reads;
            return epoch_override ? epoch_override() : store.database_epoch();
        };

        HardwareRoutes::Deps d;
        d.auth_fn = [this](const httplib::Request&, httplib::Response&) -> std::optional<auth::Session> {
            if (!auth_enabled)
                return std::nullopt;
            return rest_session();
        };
        d.audit_fn = [this](const httplib::Request&, const std::string& action, const std::string& result,
                            const std::string& target_type, const std::string& target_id,
                            const std::string& detail) -> bool {
            audit_log.push_back({action, result, target_id, detail, target_type});
            return audit_persists(result);
        };
        d.removals_epoch_fn = epoch_fn;
        d.removals_epoch_bump_fn = bump_fn;
        d.service_scope_denied_fn = [this](const std::string& permission) {
            service_scope_denied_calls.push_back(permission);
        };
        d.admin_fn = [this](const auth::Session& session, bool is_write) {
            return revocation_source::decide_admin(session, auth_db.get(), gate_rbac,
                                                   RbacAdminSurface::kRest, is_write);
        };
        d.step_up_fn = [this](const httplib::Request& req, httplib::Response& res,
                              const auth::Session& session, const std::string& action) -> bool {
            step_up_actions.push_back(action);
            return !step_up || step_up(req, res, session, action);
        };
        d.write_gate = WriteGate{[this](const httplib::Request&) -> std::optional<auth::Session> {
                                     return rest_session();
                                 },
                                 {}};
        routes.register_routes(sink, std::move(d));

        mcp::ToolDeps td;
        td.removals_epoch_fn = epoch_fn;
        td.removals_epoch_bump_fn = bump_fn;
        mcp.set_tool_deps(std::move(td));
    }

    void admin() { make_caller_admin(/*rbac_on=*/false); }

    std::string epoch() {
        const auto e = store.database_epoch();
        REQUIRE(e.has_value());
        return *e;
    }

    auto bump_rest(const std::string& body = ack_body().dump()) { return sink.Post(kRoute, body); }

    std::vector<AuditRecord> bump_rows() const {
        std::vector<AuditRecord> out;
        for (const auto& a : audit_log)
            if (a.action == eb::kAuditAction)
                out.push_back(a);
        return out;
    }
    bool has_row(const std::string& result) const {
        for (const auto& a : bump_rows())
            if (a.result == result)
                return true;
        return false;
    }

    void run_sql(const char* sql) {
        auto lease = auth_db.pool().acquire();
        REQUIRE(lease);
        pg::PgResult r = pg::exec_params(lease.get(), sql, std::vector<std::string>{});
        INFO(PQresultErrorMessage(r.get()));
        REQUIRE(r.status() == PGRES_COMMAND_OK);
    }
    // The stored nonce, or nullopt when the row is absent.
    std::optional<std::string> nonce() {
        auto lease = auth_db.pool().acquire();
        REQUIRE(lease);
        pg::PgResult r = pg::exec_params(
            lease.get(),
            "SELECT value FROM device_inventory_store.retention_meta WHERE key = 'removals_epoch_nonce'",
            std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        if (PQntuples(r.get()) == 0)
            return std::nullopt;
        return std::string(PQgetvalue(r.get(), 0, 0));
    }
};

// True when a `denied` row of the bump verb carries a detail that STARTS with `prefix` (the
// service-scoped row appends "; cid=<id>").
bool has_denied_detail(const BumpHarness& h, const std::string& prefix) {
    for (const auto& a : h.bump_rows())
        if (a.result == "denied" && a.detail.rfind(prefix, 0) == 0)
            return true;
    return false;
}

// Follows previous_epoch -> epoch from `base` through `results` and returns how many bumps the chain
// visits, or -1 when two bumps claim to have replaced the same epoch. `last` is where the chain ends.
int chain_steps(const std::string& base, const std::vector<RemovalsEpochBump>& results,
                std::string& last) {
    std::map<std::string, std::string> next; // previous_epoch -> epoch
    for (const auto& r : results)
        if (!next.emplace(r.previous_epoch, r.epoch).second)
            return -1;
    std::string cursor = base;
    int steps = 0;
    for (auto it = next.find(cursor); it != next.end() && steps <= static_cast<int>(results.size());
         it = next.find(cursor)) {
        cursor = it->second;
        ++steps;
    }
    last = cursor;
    return steps;
}

// The bump's advisory lock as pg_locks shows it: a granted holder or an ungranted waiter. pg_locks is
// cluster-wide, so the rows are scoped to THIS test's database (a concurrent test on another clone takes
// the same key).
constexpr const char* kBumpLockRowsSql =
    "SELECT count(*) FROM pg_locks l WHERE l.locktype = 'advisory' AND l.objsubid = 1 AND "
    "l.database = (SELECT oid FROM pg_database WHERE datname = current_database()) AND "
    "((l.classid::bigint << 32) | l.objid::bigint) = hashtextextended('device_removals_epoch_bump', 0) "
    "AND l.granted = $1::boolean";

} // namespace

// -- the pure helpers ---------------------------------------------------------------------

TEST_CASE("epoch bump request: only the acknowledgement set to the JSON boolean true is accepted",
          "[removals][epoch-bump][parse]") {
    CHECK(eb::parse_request(ack_body()).has_value());
    for (const char* bad : {"{}", R"({"acknowledge_consumers_rebaseline":false})",
                            R"({"acknowledge_consumers_rebaseline":"true"})",
                            R"({"acknowledge_consumers_rebaseline":1})",
                            R"({"acknowledge_consumers_rebaseline":null})",
                            R"({"acknowledge_consumers_rebaseline":true,"extra":1})",
                            R"({"other":true})", "[]", "true", "\"x\"", "null", "5"}) {
        INFO("body=" << bad);
        const auto r = eb::parse_request(json::parse(bad));
        REQUIRE_FALSE(r.has_value());
        CHECK_FALSE(r.error().empty());
    }
}

TEST_CASE("epoch bump request: refusal text never echoes a request value and has no control bytes",
          "[removals][epoch-bump][parse]") {
    const auto r = eb::parse_request(json{{"acknowledge_consumers_rebaseline", true}, {"secret-key", 1}});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().find("secret-key") == std::string::npos);
    for (const auto& bad : {eb::parse_request(json::parse("{}")).error(), r.error(),
                            eb::parse_request(json::parse("[]")).error()})
        for (const unsigned char c : bad)
            CHECK(c >= 0x20);
}

TEST_CASE("epoch bump result and audit text carry only epoch tokens and fixed words",
          "[removals][epoch-bump][parse]") {
    const std::string prev = "e1:0123456789abcdef";
    const std::string next = "e1:fedcba9876543210";
    CHECK(eb::result_json(prev, next) == json{{"epoch", next}, {"previous_epoch", prev}});
    CHECK(eb::attempted_detail(prev) == "previous_epoch=e1:0123456789abcdef");
    CHECK(eb::success_detail(prev, next) ==
          "previous_epoch=e1:0123456789abcdef; epoch=e1:fedcba9876543210");
    CHECK(eb::failure_detail(prev, EpochBumpError::kFailed).find("unconfirmed") != std::string::npos);
    CHECK(eb::failure_detail(prev, EpochBumpError::kPoolTimeout).find("nothing was written") !=
          std::string::npos);
    CHECK(eb::failure_detail(prev, EpochBumpError::kRolledBack).find("rolled back") != std::string::npos);
    CHECK(eb::failure_detail(prev, EpochBumpError::kRolledBack).find("unconfirmed") == std::string::npos);
    CHECK(eb::failure_remediation(EpochBumpError::kFailed).find("read the feed's epoch") !=
          std::string::npos);
}

TEST_CASE("epoch bump failures: ONE retry classifier, shared by REST and MCP",
          "[removals][epoch-bump][parse]") {
    // A pool timeout and a rolled-back transaction changed nothing: retry after 5 s. An unconfirmed
    // commit and a closed store advertise no delay.
    CHECK(eb::retry_after_ms(EpochBumpError::kPoolTimeout) == 5000);
    CHECK(eb::retry_after_ms(EpochBumpError::kRolledBack) == 5000);
    CHECK(eb::retry_after_ms(EpochBumpError::kFailed) == -1);
    CHECK(eb::retry_after_ms(EpochBumpError::kNotOpen) == -1);
    // The texts: a closed store does not claim a retryable outage, and only a rollback or a closed
    // store say the epoch was not changed in their own words.
    CHECK(eb::failure_message(EpochBumpError::kNotOpen).find("store is closed") != std::string::npos);
    CHECK(eb::failure_message(EpochBumpError::kNotOpen).find("unavailable") == std::string::npos);
    CHECK(eb::failure_message(EpochBumpError::kPoolTimeout).find("database is unavailable") !=
          std::string::npos);
    CHECK(eb::failure_message(EpochBumpError::kFailed).find("unconfirmed") != std::string::npos);
    // A closed store lasts until a restart: the remediation does not promise it will come back.
    const std::string closed = eb::failure_remediation(EpochBumpError::kNotOpen);
    CHECK(closed.find("restart") != std::string::npos);
    CHECK(closed.find("retry once") == std::string::npos);
}

// -- the store method ---------------------------------------------------------------------

TEST_CASE("bump_removals_epoch: the new epoch is what database_epoch reads next, every bump is a new "
          "one, and there is exactly one nonce row",
          "[pg][removals][epoch-bump][store]") {
    BumpHarness h;
    const std::string base = h.epoch();
    CHECK_FALSE(h.nonce().has_value());

    const auto first = h.store.bump_removals_epoch();
    REQUIRE(first.has_value());
    CHECK(std::regex_match(first->epoch, std::regex(kEpochShape)));
    CHECK(first->epoch != base);
    CHECK(first->previous_epoch == base);
    CHECK(h.store.database_epoch() == first->epoch);
    REQUIRE(h.nonce().has_value());
    CHECK(h.nonce()->size() == 36); // a UUID in text form

    const auto second = h.store.bump_removals_epoch();
    REQUIRE(second.has_value());
    CHECK(second->epoch != first->epoch);
    CHECK(second->epoch != base);
    CHECK(second->previous_epoch == first->epoch);
    CHECK(h.store.database_epoch() == second->epoch);
}

TEST_CASE("bump_removals_epoch: concurrent bumps form one chain, each previous_epoch is the epoch the "
          "bump before it left",
          "[pg][removals][epoch-bump][store]") {
    BumpHarness h;
    const std::string base = h.epoch();
    constexpr int kThreads = 4;
    constexpr int kPerThread = 5;
    std::vector<RemovalsEpochBump> results(kThreads * kPerThread);
    std::vector<char> ok(kThreads * kPerThread, 0);
    std::vector<std::thread> workers;
    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&, t] {
            for (int i = 0; i < kPerThread; ++i) {
                const auto r = h.store.bump_removals_epoch();
                const int slot = t * kPerThread + i;
                if (r) {
                    results[slot] = *r;
                    ok[slot] = 1;
                }
            }
        });
    }
    for (auto& w : workers)
        w.join();
    for (char c : ok)
        REQUIRE(c == 1);

    // One linear chain from the base: every previous_epoch is used by exactly one bump, and following
    // previous -> epoch from the base visits every bump once and ends at the database's epoch.
    std::map<std::string, std::string> next; // previous_epoch -> epoch
    for (const auto& r : results) {
        CHECK(r.epoch != r.previous_epoch);
        const bool first_to_replace = next.emplace(r.previous_epoch, r.epoch).second;
        CHECK(first_to_replace); // no two bumps replaced the same epoch
    }
    std::string cursor = base;
    std::size_t steps = 0;
    while (next.count(cursor) != 0 && steps <= results.size()) {
        cursor = next[cursor];
        ++steps;
    }
    CHECK(steps == results.size());
    CHECK(cursor == h.epoch());
}

TEST_CASE("bump_removals_epoch: a bump whose statement fails changes neither the nonce nor the epoch",
          "[pg][removals][epoch-bump][store]") {
    BumpHarness h;
    const auto good = h.store.bump_removals_epoch();
    REQUIRE(good.has_value());
    const auto nonce_before = h.nonce();
    REQUIRE(nonce_before.has_value());

    // A trigger that refuses the nonce upsert stands in for a read-only or failing database.
    h.run_sql("CREATE FUNCTION device_inventory_store.yuzu_test_refuse_nonce() RETURNS trigger "
              "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$");
    h.run_sql("CREATE TRIGGER yuzu_test_refuse_nonce BEFORE INSERT OR UPDATE ON "
              "device_inventory_store.retention_meta FOR EACH ROW EXECUTE FUNCTION "
              "device_inventory_store.yuzu_test_refuse_nonce()");
    const auto failed = h.store.bump_removals_epoch();
    REQUIRE_FALSE(failed.has_value());
    CHECK(failed.error() == EpochBumpError::kRolledBack);
    h.run_sql("DROP TRIGGER yuzu_test_refuse_nonce ON device_inventory_store.retention_meta");
    CHECK(h.nonce() == nonce_before);
    CHECK(h.store.database_epoch() == good->epoch);
}

TEST_CASE("bump_removals_epoch: a bump that cannot read the epoch it replaces writes nothing",
          "[pg][removals][epoch-bump][store]") {
    BumpHarness h;
    // No removal table: the epoch is NULL (a standby's WAL function raising reads the same way), so
    // the previous-epoch read fails before the nonce is written.
    h.run_sql("DROP TABLE device_inventory_store.device_removal");
    const auto failed = h.store.bump_removals_epoch();
    REQUIRE_FALSE(failed.has_value());
    CHECK(failed.error() == EpochBumpError::kRolledBack);
    CHECK_FALSE(h.nonce().has_value());
}

TEST_CASE("bump_removals_epoch: a bump that cannot name its NEW epoch rolls the nonce back",
          "[pg][removals][epoch-bump][store]") {
    BumpHarness h;
    const auto good = h.store.bump_removals_epoch();
    REQUIRE(good.has_value());
    const auto nonce_before = h.nonce();
    REQUIRE(nonce_before.has_value());
    // The previous-epoch read succeeds; a trigger on the nonce upsert then drops the removal table
    // (DDL is transactional), so the NEW epoch reads NULL and the whole transaction, nonce included,
    // must roll back, table drop included.
    h.run_sql("CREATE FUNCTION device_inventory_store.yuzu_test_drop_removal() RETURNS trigger "
              "LANGUAGE plpgsql AS $$ BEGIN DROP TABLE device_inventory_store.device_removal; "
              "RETURN NEW; END $$");
    h.run_sql("CREATE TRIGGER yuzu_test_drop_removal AFTER INSERT OR UPDATE ON "
              "device_inventory_store.retention_meta FOR EACH ROW EXECUTE FUNCTION "
              "device_inventory_store.yuzu_test_drop_removal()");
    const auto failed = h.store.bump_removals_epoch();
    REQUIRE_FALSE(failed.has_value());
    CHECK(failed.error() == EpochBumpError::kRolledBack);
    h.run_sql("DROP TRIGGER yuzu_test_drop_removal ON device_inventory_store.retention_meta");
    CHECK(h.nonce() == nonce_before);
    CHECK(h.store.database_epoch() == good->epoch); // the table is back and the epoch is unchanged
}

TEST_CASE("bump_removals_epoch: the production statement text is the one the method runs",
          "[pg][removals][epoch-bump][store]") {
    BumpHarness h;
    const std::string text = DeviceInventoryStore::removals_epoch_bump_sql();
    CHECK(text.find("removals_epoch_nonce") != std::string::npos);
    CHECK(text.find("gen_random_uuid()") != std::string::npos);
    CHECK(text.find("ON CONFLICT (key) DO UPDATE") != std::string::npos);
    const std::string before = h.epoch();
    h.run_sql(DeviceInventoryStore::removals_epoch_bump_sql());
    CHECK(h.epoch() != before);
}

// -- chaos scenarios (Gate 5) -------------------------------------------------------------

TEST_CASE("chaos CH-1: killing the lock holder with waiters queued drains them as one exact chain",
          "[pg][removals][epoch-bump][store][chaos]") {
    BumpHarness h;
    const std::string base = h.epoch();
    constexpr int kWaiters = 6;
    // A pool big enough for every waiter plus the monitor, on the same database.
    pg::PgPool pool(pg::PgPool::Options{.conninfo = h.auth_db.dsn(), .size = kWaiters + 4});
    REQUIRE(pool.valid());
    DeviceInventoryStore store(pool);
    REQUIRE(store.is_open());

    // The holder: a raw connection that takes the bump lock and never commits.
    pg::PgConn holder{PQconnectdb(h.auth_db.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    {
        pg::PgResult b = pg::exec_params(holder.get(), "BEGIN", std::vector<std::string>{});
        REQUIRE(b.status() == PGRES_COMMAND_OK);
        pg::PgResult l = pg::exec_params(
            holder.get(), "SELECT pg_advisory_xact_lock(hashtextextended('device_removals_epoch_bump', 0))",
            std::vector<std::string>{});
        REQUIRE(l.status() == PGRES_TUPLES_OK);
    }
    const int holder_pid = PQbackendPID(holder.get());

    const auto lock_rows = [&](bool granted) -> int {
        auto lease = h.auth_db.pool().acquire();
        if (!lease)
            return -1;
        pg::PgResult r = pg::exec_params(lease.get(), kBumpLockRowsSql,
                                         std::vector<std::string>{granted ? "true" : "false"});
        if (r.status() != PGRES_TUPLES_OK || PQntuples(r.get()) != 1)
            return -1;
        return std::atoi(PQgetvalue(r.get(), 0, 0));
    };
    CHECK(lock_rows(true) == 1); // the holder

    std::vector<RemovalsEpochBump> results(kWaiters);
    std::vector<char> ok(kWaiters, 0);
    std::vector<std::thread> workers;
    for (int i = 0; i < kWaiters; ++i) {
        workers.emplace_back([&, i] {
            const auto r = store.bump_removals_epoch();
            if (r) {
                results[i] = *r;
                ok[i] = 1;
            }
        });
    }
    // Wait (no assertion, so the workers are always joined) until every waiter is queued behind the
    // holder, well inside the 5 s statement timeout.
    bool all_queued = false;
    for (int i = 0; i < 200 && !all_queued; ++i) {
        all_queued = lock_rows(false) == kWaiters;
        if (!all_queued)
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    // Kill the holder from another connection: its transaction ends and the lock goes to the queue.
    bool killed = false;
    {
        auto lease = h.auth_db.pool().acquire();
        if (lease) {
            pg::PgResult k = pg::exec_params(lease.get(), "SELECT pg_terminate_backend($1::int)",
                                             std::vector<std::string>{std::to_string(holder_pid)});
            killed = k.status() == PGRES_TUPLES_OK && PQntuples(k.get()) == 1 &&
                     std::string(PQgetvalue(k.get(), 0, 0)) == "t";
        }
    }
    for (auto& w : workers)
        w.join();

    INFO("queued waiters seen before the kill: " << (all_queued ? "all six" : "fewer than six"));
    CHECK(killed);
    CHECK(all_queued);
    for (char c : ok)
        CHECK(c == 1);
    std::string last;
    CHECK(chain_steps(base, results, last) == kWaiters);
    CHECK(last == h.epoch());
    CHECK(pool.in_use() == 0);
    CHECK(lock_rows(true) == 0);
    CHECK(lock_rows(false) == 0);
    const auto nonce = h.nonce();
    REQUIRE(nonce.has_value());
    CHECK(nonce->size() == 36);
}

TEST_CASE("chaos CH-5: under a repeatable read default a concurrent bump fails loud and never reports a "
          "stale previous_epoch",
          "[pg][removals][epoch-bump][store][chaos]") {
    BumpHarness h;
    const std::string base = h.epoch();
    // New connections of this database default to REPEATABLE READ; a fresh pool picks that up.
    h.run_sql("DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET default_transaction_isolation = "
              "''repeatable read''', current_database()); END $$");
    pg::PgPool pool(pg::PgPool::Options{.conninfo = h.auth_db.dsn(), .size = 8});
    REQUIRE(pool.valid());
    DeviceInventoryStore store(pool);
    REQUIRE(store.is_open());
    {
        // The premise: a connection of this pool really runs under REPEATABLE READ. Without it the test
        // below would be a copy of the read-committed chain test and could pass vacuously.
        auto lease = pool.acquire();
        REQUIRE(lease);
        pg::PgResult iso =
            pg::exec_params(lease.get(), "SHOW default_transaction_isolation", std::vector<std::string>{});
        REQUIRE(iso.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(iso.get()) == 1);
        REQUIRE(std::string(PQgetvalue(iso.get(), 0, 0)) == "repeatable read");
    }

    constexpr int kThreads = 4;
    constexpr int kPerThread = 3;
    constexpr int kTotal = kThreads * kPerThread;
    std::vector<RemovalsEpochBump> results(kTotal);
    std::vector<char> state(kTotal, 0); // 1 = ok, 2 = failed
    std::vector<EpochBumpError> errors(kTotal, EpochBumpError::kFailed);
    std::vector<std::thread> workers;
    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&, t] {
            for (int i = 0; i < kPerThread; ++i) {
                const int slot = t * kPerThread + i;
                const auto r = store.bump_removals_epoch();
                if (r) {
                    results[slot] = *r;
                    state[slot] = 1;
                } else {
                    errors[slot] = r.error();
                    state[slot] = 2;
                }
            }
        });
    }
    for (auto& w : workers)
        w.join();

    std::vector<RemovalsEpochBump> succeeded;
    int failed = 0;
    for (int i = 0; i < kTotal; ++i) {
        REQUIRE(state[i] != 0);
        if (state[i] == 1) {
            succeeded.push_back(results[i]);
        } else {
            ++failed;
            // Loud and clean: a serialization failure rolls back, it is never an unconfirmed commit.
            CHECK(errors[i] == EpochBumpError::kRolledBack);
        }
    }
    INFO("succeeded=" << succeeded.size() << " failed=" << failed);
    CHECK_FALSE(succeeded.empty());
    // Whatever succeeded is one exact chain: no stale previous_epoch is ever reported. This pins the
    // loud-failure classification under REPEATABLE READ (first-updater-wins gives 40001, a rollback);
    // it is not coverage of the advisory lock, which a read-committed run (CH-1 and the chain test) pins.
    std::string last;
    CHECK(chain_steps(base, succeeded, last) == static_cast<int>(succeeded.size()));
    CHECK(last == h.epoch());
}

// -- the REST route -----------------------------------------------------------------------

TEST_CASE("epoch bump REST: an administrator bumps the epoch; the response, the store and both audit "
          "rows agree",
          "[pg][removals][epoch-bump][rest]") {
    BumpHarness h;
    h.admin();
    const std::string before = h.epoch();

    const auto res = h.bump_rest();
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Cache-Control") == "no-store, private");
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());
    const auto body = json::parse(res->body);
    CHECK(body["meta"]["api_version"] == "v1");
    const auto& data = body["data"];
    CHECK(data["previous_epoch"] == before);
    CHECK(data["epoch"] != before);
    CHECK(data["epoch"] == h.epoch());
    CHECK_FALSE(data.contains("audit_persisted"));
    CHECK(std::regex_match(data["epoch"].get<std::string>(), std::regex(kEpochShape)));

    const auto rows = h.bump_rows();
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[0].detail == eb::attempted_detail(before));
    CHECK(rows[1].result == "success");
    CHECK(rows[1].detail == eb::success_detail(before, data["epoch"].get<std::string>()));
    CHECK(rows[0].target_type == device_removals_page::kAuditTargetType);
    CHECK(rows[0].target_id == device_removals_page::kAuditTargetId);
    // The MFA step-up ran under the label the kStepUpPolicy row carries.
    REQUIRE(h.step_up_actions.size() == 1);
    CHECK(h.step_up_actions[0] == "POST /api/v1/inventory/removals/epoch-bump");
}

TEST_CASE("epoch bump REST: a second bump is a further new epoch and names the first as previous",
          "[pg][removals][epoch-bump][rest]") {
    BumpHarness h;
    h.admin();
    const auto a = json::parse(h.bump_rest()->body)["data"];
    const auto b = json::parse(h.bump_rest()->body)["data"];
    CHECK(b["previous_epoch"] == a["epoch"]);
    CHECK(b["epoch"] != a["epoch"]);
    CHECK(b["epoch"] == h.epoch());
}

TEST_CASE("epoch bump REST: the response and the outcome row name the epoch the bump replaced, not the "
          "pre-read",
          "[pg][removals][epoch-bump][rest]") {
    BumpHarness h;
    h.admin();
    const std::string before = h.epoch();
    // Another bump lands between the pre-read and this bump: the pre-read goes stale.
    bool fired = false;
    std::string interloper_epoch;
    h.epoch_override = [&]() -> std::optional<std::string> {
        const auto e = h.store.database_epoch();
        REQUIRE(e.has_value());
        if (!fired) {
            fired = true;
            const auto interloper = h.store.bump_removals_epoch();
            REQUIRE(interloper.has_value());
            interloper_epoch = interloper->epoch;
        }
        return e;
    };
    const auto res = h.bump_rest();
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto data = json::parse(res->body)["data"];
    CHECK(fired);
    CHECK(data["previous_epoch"] == interloper_epoch); // the epoch this bump replaced, not the pre-read
    CHECK(data["previous_epoch"] != before);
    CHECK(data["epoch"] == h.epoch());
    const auto rows = h.bump_rows();
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].detail == eb::attempted_detail(before));
    CHECK(rows[1].detail ==
          eb::success_detail(data["previous_epoch"].get<std::string>(), data["epoch"].get<std::string>()));
}

TEST_CASE("epoch bump REST: a caller who is not a durable administrator is refused with no mutation "
          "and the denied row names the specific reason",
          "[pg][removals][epoch-bump][rest]") {
    BumpHarness h;
    const std::string before = h.epoch();
    // The denied row's detail, as a prefix: the service-scoped row appends "; cid=<id>".
    std::string reason_prefix{kRbacAdminGateDeniedAuditReason};

    SECTION("a plain user, RBAC off") {
        REQUIRE(h.auth_db->upsert_user("plainuser", "hash", "salt", auth::Role::user).has_value());
        h.session_user = "plainuser";
    }
    SECTION("a role granted without the durable Administrator role, RBAC on") {
        h.rbac->set_rbac_enabled(true);
        REQUIRE(h.auth_db->upsert_user("operator1", "hash", "salt", auth::Role::user).has_value());
        REQUIRE(h.rbac->assign_role({"user", "operator1", "Operator"}).has_value());
        h.session_user = "operator1";
    }
    SECTION("an Administrator held only through a group, RBAC on") {
        h.rbac->set_rbac_enabled(true);
        REQUIRE(h.auth_db->upsert_user("groupmember", "hash", "salt", auth::Role::user).has_value());
        REQUIRE(h.rbac->assign_role({"group", "admins-group", "Administrator"}).has_value());
        // The user really is a member of the group, so the refusal is the predicate's, not the
        // absence of a membership.
        REQUIRE(h.rbac->create_group({.name = "admins-group", .description = "d", .source = "local"})
                    .has_value());
        REQUIRE(h.rbac->add_group_member("admins-group", "groupmember").has_value());
        h.session_user = "groupmember";
    }
    SECTION("a service-scoped token held by an administrator") {
        h.admin();
        h.session_token_scope_service = "some-service";
        reason_prefix = "service-scoped token blocked from the removals feed epoch bump";
    }
    SECTION("an engine session") {
        h.admin();
        h.session_principal_kind = "engine";
        reason_prefix = "engine_session_denied";
    }
    SECTION("an MCP-tier token on the REST route") {
        h.admin();
        h.rest_session_mcp_tier = "supervised";
        reason_prefix = "MCP token blocked from admin route (mcp_tier='supervised')";
    }

    const auto res = h.bump_rest();
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.bump_calls == 0);
    CHECK(h.epoch() == before);
    CHECK(h.has_row("denied"));
    CHECK_FALSE(h.has_row("attempted"));
    CHECK_FALSE(h.has_row("success"));
    CHECK(h.step_up_actions.empty()); // refused before the step-up
    // The default-denied counter hook fires exactly once for the service-scoped refusal and for no
    // other credential class.
    CHECK(h.service_scope_denied_calls.size() ==
          (reason_prefix.rfind("service-scoped token blocked", 0) == 0 ? 1u : 0u));
    // Exactly one row, and its detail is the credential class's own reason, not the generic one.
    const auto rows = h.bump_rows();
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.rfind(reason_prefix, 0) == 0);
    CHECK(rows[0].target_type == device_removals_page::kAuditTargetType);
    CHECK(rows[0].target_id == device_removals_page::kAuditTargetId);
}

TEST_CASE("epoch bump REST: an administrator the store cannot confirm is a 503 with a retry hint",
          "[pg][removals][epoch-bump][rest]") {
    BumpHarness h;
    h.admin();
    h.gate_rbac = nullptr;
    const std::string before = h.epoch();
    const auto res = h.bump_rest();
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(json::parse(res->body)["error"]["retry_after_ms"] == 5000);
    CHECK(h.bump_calls == 0);
    CHECK(h.epoch() == before);
    CHECK(h.has_row("denied"));
    CHECK_FALSE(h.has_row("attempted"));
}

TEST_CASE("epoch bump REST: a stale MFA proof is the step-up's 401 and nothing changes",
          "[pg][removals][epoch-bump][rest]") {
    BumpHarness h;
    h.admin();
    h.step_up = [](const httplib::Request&, httplib::Response& res, const auth::Session&,
                   const std::string&) {
        res.status = 401;
        res.set_content(R"({"error":{"message":"step-up required"}})", "application/json");
        return false;
    };
    const std::string before = h.epoch();
    const auto res = h.bump_rest();
    REQUIRE(res);
    CHECK(res->status == 401);
    CHECK(h.bump_calls == 0);
    CHECK(h.epoch() == before);
    CHECK_FALSE(h.has_row("attempted"));
    // The step-up decides BEFORE the body is read: an invalid body on the same request is still
    // the 401, and no body-parse denied row is written.
    const auto bad = h.bump_rest("not json");
    REQUIRE(bad);
    CHECK(bad->status == 401);
    CHECK(h.bump_rows().empty());
}

TEST_CASE("epoch bump REST: a cookie session from another site is refused after the gates and before "
          "the body",
          "[pg][removals][epoch-bump][rest]") {
    BumpHarness h;
    h.admin();
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};
    const std::string before = h.epoch();
    const auto res = h.bump_rest();
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.bump_calls == 0);
    CHECK(h.epoch() == before);
    bool csrf = false;
    for (const auto& a : h.audit_log)
        csrf = csrf || a.action == "csrf.denied";
    CHECK(csrf);
    CHECK_FALSE(h.has_row("attempted"));
    // The step-up ran once (before the cross-site refusal), and the refusal precedes the body: an
    // invalid body from the other site is the same 403, with no 400 and no denied-invalid row.
    CHECK(h.step_up_actions.size() == 1);
    const auto bad = h.bump_rest("not json");
    REQUIRE(bad);
    CHECK(bad->status == 403);
    for (const auto& a : h.bump_rows())
        CHECK(a.detail.find("invalid request") == std::string::npos);
}

TEST_CASE("epoch bump REST: a body without the acknowledgement, a malformed one and an oversized one "
          "change nothing",
          "[pg][removals][epoch-bump][rest]") {
    BumpHarness h;
    h.admin();
    const std::string before = h.epoch();

    for (const char* bad : {"", "not json", "{}", R"({"acknowledge_consumers_rebaseline":false})",
                            R"({"acknowledge_consumers_rebaseline":"yes"})",
                            R"({"acknowledge_consumers_rebaseline":true,"extra":1})", "[true]"}) {
        INFO("body=" << bad);
        const auto res = h.bump_rest(bad);
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    const auto big = h.bump_rest(std::string(eb::kBodyMaxBytes + 1, ' '));
    REQUIRE(big);
    CHECK(big->status == 413);

    CHECK(h.bump_calls == 0);
    CHECK(h.epoch() == before);
    CHECK(h.has_row("denied"));
    CHECK_FALSE(h.has_row("attempted"));
}

TEST_CASE("epoch bump REST: a failed read of the current epoch is a 503 and writes no audit row",
          "[pg][removals][epoch-bump][rest]") {
    BumpHarness h;
    h.admin();
    h.epoch_override = []() -> std::optional<std::string> { return std::nullopt; };
    const auto res = h.bump_rest();
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(json::parse(res->body)["error"]["retry_after_ms"] == 5000);
    CHECK(h.bump_calls == 0);
    CHECK(h.bump_rows().empty());
    CHECK_FALSE(h.nonce().has_value());
}

TEST_CASE("epoch bump REST: when the attempted audit row cannot be stored the bump is refused and the "
          "epoch is unchanged",
          "[pg][removals][epoch-bump][rest][audit_failclose]") {
    BumpHarness h;
    h.admin();
    const std::string before = h.epoch();
    h.audit_fail_result = "attempted";
    const auto res = h.bump_rest();
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(json::parse(res->body)["error"]["retry_after_ms"] == 5000);
    CHECK(h.bump_calls == 0);
    h.audit_fail_result.clear();
    CHECK(h.epoch() == before);
    CHECK_FALSE(h.nonce().has_value());
}

TEST_CASE("epoch bump REST: when only the outcome row cannot be stored the answer is 200 with "
          "audit_persisted false, because the bump took effect",
          "[pg][removals][epoch-bump][rest][audit_failclose]") {
    BumpHarness h;
    h.admin();
    const std::string before = h.epoch();
    h.audit_fail_result = "success";
    const auto res = h.bump_rest();
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    const auto data = json::parse(res->body)["data"];
    CHECK(data["audit_persisted"] == false);
    CHECK(data["previous_epoch"] == before);
    h.audit_fail_result.clear();
    CHECK(data["epoch"] == h.epoch());
    CHECK(h.has_row("attempted"));
}

TEST_CASE("epoch bump REST: a store failure is a 503, an unconfirmed outcome advertises no retry, and a "
          "failure row follows the attempted row",
          "[pg][removals][epoch-bump][rest]") {
    BumpHarness h;
    h.admin();

    SECTION("nothing was written: retryable") {
        h.bump_override = []() -> std::expected<RemovalsEpochBump, EpochBumpError> {
            return std::unexpected(EpochBumpError::kPoolTimeout);
        };
        const auto res = h.bump_rest();
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(json::parse(res->body)["error"]["retry_after_ms"] == 5000);
    }
    SECTION("a statement failed and the transaction rolled back: retryable, not unconfirmed") {
        h.bump_override = []() -> std::expected<RemovalsEpochBump, EpochBumpError> {
            return std::unexpected(EpochBumpError::kRolledBack);
        };
        const auto res = h.bump_rest();
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(json::parse(res->body)["error"]["retry_after_ms"] == 5000);
        CHECK(res->body.find("unconfirmed") == std::string::npos);
        const auto rows = h.bump_rows();
        REQUIRE(rows.size() == 2);
        CHECK(rows[1].detail.find("rolled back") != std::string::npos);
    }
    SECTION("the commit did not confirm: the outcome is unconfirmed, no retry hint, the remediation names the read") {
        h.bump_override = []() -> std::expected<RemovalsEpochBump, EpochBumpError> {
            return std::unexpected(EpochBumpError::kFailed);
        };
        const auto res = h.bump_rest();
        REQUIRE(res);
        CHECK(res->status == 503);
        const auto err = json::parse(res->body)["error"];
        CHECK((!err.contains("retry_after_ms") || err["retry_after_ms"].is_null()));
        CHECK(err["remediation"].get<std::string>().find("read the feed's epoch") != std::string::npos);
    }
    const auto rows = h.bump_rows();
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "failure");
    CHECK(h.bump_calls == 1);
}

// -- the MCP twin -------------------------------------------------------------------------

TEST_CASE("MCP bump_device_removals_epoch: the first call mints an approval ticket and changes nothing",
          "[pg][removals][epoch-bump][mcp]") {
    BumpHarness h;
    h.admin();
    const std::string before = h.epoch();
    const auto res = h.mcp_call_tool(kTool, ack_body());
    REQUIRE(res);
    const auto body = json::parse(res->body);
    REQUIRE(body.contains("error"));
    CHECK(body["error"]["code"] == mcp::kApprovalRequired);
    CHECK(h.appr->pending_count() == 1);
    CHECK(h.bump_calls == 0);
    CHECK(h.epoch() == before);
    CHECK_FALSE(h.has_row("attempted"));
}

TEST_CASE("MCP bump_device_removals_epoch: an administrator with an approved ticket bumps the epoch; "
          "the result, the store and the audit rows agree",
          "[pg][removals][epoch-bump][mcp]") {
    BumpHarness h;
    h.admin();
    const std::string before = h.epoch();

    const auto res = h.mcp_call_tool_approved(kTool, ack_body());
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto body = json::parse(res->body);
    REQUIRE_FALSE(body.contains("error"));
    const auto sc = body["result"]["structuredContent"];
    CHECK(sc["previous_epoch"] == before);
    CHECK(sc["epoch"] != before);
    CHECK(sc["epoch"] == h.epoch());
    CHECK_FALSE(sc.contains("audit_persisted"));

    const auto rows = h.bump_rows();
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[0].detail == eb::attempted_detail(before));
    CHECK(rows[1].result == "success");
    CHECK(rows[1].detail == eb::success_detail(before, sc["epoch"].get<std::string>()));
    CHECK(h.bump_calls == 1);
}

TEST_CASE("MCP bump_device_removals_epoch: the result and the success row name the epoch the bump "
          "replaced, not the pre-read",
          "[pg][removals][epoch-bump][mcp]") {
    BumpHarness h;
    h.admin();
    const std::string before = h.epoch();
    // Another bump lands between the pre-read and this bump: the pre-read goes stale.
    bool fired = false;
    std::string interloper_epoch;
    h.epoch_override = [&]() -> std::optional<std::string> {
        const auto e = h.store.database_epoch();
        REQUIRE(e.has_value());
        if (!fired) {
            fired = true;
            const auto interloper = h.store.bump_removals_epoch();
            REQUIRE(interloper.has_value());
            interloper_epoch = interloper->epoch;
        }
        return e;
    };
    const auto res = h.mcp_call_tool_approved(kTool, ack_body());
    REQUIRE(res);
    const auto body = json::parse(res->body);
    REQUIRE_FALSE(body.contains("error"));
    const auto sc = body["result"]["structuredContent"];
    CHECK(fired);
    CHECK(sc["previous_epoch"] == interloper_epoch);
    CHECK(sc["previous_epoch"] != before);
    CHECK(sc["epoch"] == h.epoch());
    const auto rows = h.bump_rows();
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].detail == eb::attempted_detail(before));
    CHECK(rows[1].detail ==
          eb::success_detail(sc["previous_epoch"].get<std::string>(), sc["epoch"].get<std::string>()));
}

TEST_CASE("MCP bump_device_removals_epoch: a non-administrator, an engine session, a service-scoped "
          "token and an empty-tier caller are each denied with no mutation",
          "[pg][removals][epoch-bump][mcp]") {
    BumpHarness h;
    const std::string before = h.epoch();

    SECTION("non-administrator") {
        REQUIRE(h.auth_db->upsert_user("plainuser", "hash", "salt", auth::Role::user).has_value());
        h.session_user = "plainuser";
        const auto res = h.mcp_call_tool_approved(kTool, ack_body());
        REQUIRE(res);
        const auto body = json::parse(res->body);
        REQUIRE(body.contains("error"));
        CHECK(body["error"]["code"] == mcp::kPermissionDenied);
        bool found = false;
        for (const auto& a : h.bump_rows())
            found = found || (a.result == "denied" && a.detail == std::string(kRbacAdminGateDeniedAuditReason));
        CHECK(found);
    }
    SECTION("role granted without the durable Administrator role, RBAC on") {
        h.rbac->set_rbac_enabled(true);
        REQUIRE(h.auth_db->upsert_user("operator1", "hash", "salt", auth::Role::user).has_value());
        REQUIRE(h.rbac->assign_role({"user", "operator1", "Operator"}).has_value());
        h.session_user = "operator1";
        const auto res = h.mcp_call_tool_approved(kTool, ack_body());
        REQUIRE(res);
        const auto body = json::parse(res->body);
        REQUIRE(body.contains("error"));
        CHECK(body["error"]["code"] == mcp::kPermissionDenied);
        CHECK(has_denied_detail(h, std::string(kRbacAdminGateDeniedAuditReason)));
    }
    SECTION("engine session") {
        h.admin();
        h.session_principal_kind = "engine";
        const auto res = h.mcp_call_tool_approved(kTool, ack_body());
        REQUIRE(res);
        const auto body = json::parse(res->body);
        REQUIRE(body.contains("error"));
        CHECK(body["error"]["code"] == mcp::kPermissionDenied);
        // The MCP predicate treats an engine as any non-administrator: the generic reason, not the
        // REST route's engine-specific one (REST refuses the engine class before the predicate).
        CHECK(has_denied_detail(h, std::string(kRbacAdminGateDeniedAuditReason)));
    }
    SECTION("service-scoped token: denied before any ticket is minted") {
        h.admin();
        h.session_token_scope_service = "some-service";
        const auto res = h.mcp_call_tool(kTool, ack_body());
        REQUIRE(res);
        const auto body = json::parse(res->body);
        REQUIRE(body.contains("error"));
        CHECK(body["error"]["code"] == mcp::kPermissionDenied);
        // Refused by the generic service-scope default-deny gate before the handler runs: that
        // gate's message, and no row of the bump verb (the handler never ran).
        CHECK(body["error"]["message"] == "service-scoped tokens cannot call this tool");
        CHECK(h.bump_rows().empty());
        CHECK(h.appr->pending_count() == 0);
    }
    SECTION("empty mcp_tier is denied outright, with an audit row") {
        h.admin();
        h.session_mcp_tier = "";
        const auto res = h.mcp_call_tool(kTool, ack_body());
        REQUIRE(res);
        const auto body = json::parse(res->body);
        REQUIRE(body.contains("error"));
        CHECK(body["error"]["code"] == mcp::kPermissionDenied);
        CHECK(res->body.find("requires an MCP-tier bearer token") != std::string::npos);
        bool found = false;
        for (const auto& a : h.bump_rows())
            found = found || (a.result == "denied" && a.detail.find("empty mcp_tier") != std::string::npos);
        CHECK(found);
    }

    CHECK(h.bump_calls == 0);
    CHECK(h.epoch() == before);
    CHECK_FALSE(h.has_row("attempted"));
    CHECK_FALSE(h.has_row("success"));
}

TEST_CASE("MCP bump_device_removals_epoch: when the attempted audit row cannot be stored the call fails "
          "with audit_persisted=false and the epoch is unchanged",
          "[pg][removals][epoch-bump][mcp][audit_failclose]") {
    BumpHarness h;
    h.admin();
    const std::string before = h.epoch();
    const std::string approval_id = h.mcp_mint_and_approve(kTool, ack_body());
    h.audit_fail_result = "attempted";
    json args = ack_body();
    args["approval_id"] = approval_id;

    const auto res = h.mcp_call_tool(kTool, args);
    REQUIRE(res);
    const auto body = json::parse(res->body);
    REQUIRE(body.contains("error"));
    CHECK(body["error"]["data"]["audit_persisted"] == false);
    CHECK(h.bump_calls == 0);
    h.audit_fail_result.clear();
    CHECK(h.epoch() == before);
    CHECK_FALSE(h.has_row("success"));
}

TEST_CASE("MCP bump_device_removals_epoch: when only the outcome row cannot be stored the result is a "
          "success carrying audit_persisted=false, never an error that invites a repeat",
          "[pg][removals][epoch-bump][mcp][audit_failclose]") {
    BumpHarness h;
    h.admin();
    const std::string before = h.epoch();
    const std::string approval_id = h.mcp_mint_and_approve(kTool, ack_body());
    h.audit_fail_result = "success";
    json args = ack_body();
    args["approval_id"] = approval_id;

    const auto res = h.mcp_call_tool(kTool, args);
    REQUIRE(res);
    const auto body = json::parse(res->body);
    REQUIRE_FALSE(body.contains("error"));
    const auto sc = body["result"]["structuredContent"];
    CHECK(sc["audit_persisted"] == false);
    CHECK(sc["previous_epoch"] == before);
    h.audit_fail_result.clear();
    CHECK(sc["epoch"] == h.epoch());
}

TEST_CASE("MCP bump_device_removals_epoch: a failed read of the current epoch refuses with no audit row "
          "and a store failure leaves a failure row",
          "[pg][removals][epoch-bump][mcp]") {
    BumpHarness h;
    h.admin();

    SECTION("the current epoch cannot be read") {
        h.epoch_override = []() -> std::optional<std::string> { return std::nullopt; };
        const auto res = h.mcp_call_tool_approved(kTool, ack_body());
        REQUIRE(res);
        CHECK(json::parse(res->body).contains("error"));
        CHECK(h.bump_calls == 0);
        CHECK(h.bump_rows().empty());
    }
    SECTION("the bump fails and its outcome is unconfirmed: no retry hint") {
        h.bump_override = []() -> std::expected<RemovalsEpochBump, EpochBumpError> {
            return std::unexpected(EpochBumpError::kFailed);
        };
        const auto res = h.mcp_call_tool_approved(kTool, ack_body());
        REQUIRE(res);
        const auto body = json::parse(res->body);
        REQUIRE(body.contains("error"));
        CHECK(body["error"]["data"]["retry_after_ms"].is_null());
        CHECK(h.has_row("attempted"));
        CHECK(h.has_row("failure"));
        CHECK_FALSE(h.has_row("success"));
    }
    SECTION("a pool timeout changed nothing: retry after 5000 ms") {
        h.bump_override = []() -> std::expected<RemovalsEpochBump, EpochBumpError> {
            return std::unexpected(EpochBumpError::kPoolTimeout);
        };
        const auto res = h.mcp_call_tool_approved(kTool, ack_body());
        REQUIRE(res);
        const auto body = json::parse(res->body);
        REQUIRE(body.contains("error"));
        CHECK(body["error"]["data"]["retry_after_ms"] == 5000);
        CHECK(h.has_row("failure"));
        CHECK_FALSE(h.has_row("success"));
    }
    SECTION("a rolled-back transaction changed nothing: retry after 5000 ms") {
        h.bump_override = []() -> std::expected<RemovalsEpochBump, EpochBumpError> {
            return std::unexpected(EpochBumpError::kRolledBack);
        };
        const auto res = h.mcp_call_tool_approved(kTool, ack_body());
        REQUIRE(res);
        const auto body = json::parse(res->body);
        REQUIRE(body.contains("error"));
        CHECK(body["error"]["data"]["retry_after_ms"] == 5000);
        CHECK(h.has_row("failure"));
        CHECK_FALSE(h.has_row("success"));
    }
}

TEST_CASE("MCP bump_device_removals_epoch: advertised in tools/list as a destructive, non-idempotent "
          "write with a closed input schema",
          "[pg][removals][epoch-bump][mcp]") {
    BumpHarness h;
    const auto res = h.mcp_call(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const auto body = json::parse(res->body, nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(body.is_discarded());
    const json* tool = nullptr;
    for (const auto& t : body.at("result").at("tools"))
        if (t.is_object() && t.contains("name") && t.at("name") == kTool)
            tool = &t;
    REQUIRE(tool != nullptr);
    const json& annotations = tool->at("annotations");
    CHECK(annotations.at("destructiveHint") == true);
    CHECK(annotations.at("idempotentHint") == false);
    CHECK(annotations.at("readOnlyHint") == false);
    CHECK(annotations.at("openWorldHint") == false);
    const json& schema = tool->at("inputSchema");
    CHECK(schema.at("additionalProperties") == false);
    CHECK(schema.at("required") == json::array({"acknowledge_consumers_rebaseline"}));
    CHECK(schema.at("properties").at("acknowledge_consumers_rebaseline").at("enum") ==
          json::array({true}));
    const json& out = tool->at("outputSchema");
    CHECK(out.at("required") == json::array({"epoch", "previous_epoch"}));
    const std::string description = tool->at("description").get<std::string>();
    CHECK(description.find("NOT idempotent") != std::string::npos);
    // The description says which failures are retryable and which are an unconfirmed commit.
    CHECK(description.find("retry_after_ms 5000 means nothing changed") != std::string::npos);
    CHECK(description.find("NO retry_after_ms means the commit did not confirm") != std::string::npos);
    // The ticket id is a bounded string, like the other supervised tools'.
    CHECK(schema.at("properties").at("approval_id").at("maxLength") == 128);
}

TEST_CASE("MCP bump_device_removals_epoch: a missing or false acknowledgement is refused by the input "
          "schema before any ticket is minted",
          "[pg][removals][epoch-bump][mcp]") {
    BumpHarness h;
    h.admin();
    for (const json& args : {json::object(), json{{"acknowledge_consumers_rebaseline", false}},
                             json{{"acknowledge_consumers_rebaseline", "true"}},
                             json{{"acknowledge_consumers_rebaseline", true}, {"extra", 1}}}) {
        INFO("args=" << args.dump());
        const auto res = h.mcp_call_tool(kTool, args);
        REQUIRE(res);
        CHECK(json::parse(res->body).contains("error"));
    }
    CHECK(h.appr->pending_count() == 0);
    CHECK(h.bump_calls == 0);
}

TEST_CASE("epoch bump REST: an unwired step-up closure refuses the route, it never skips the step-up",
          "[removals][epoch-bump][rest]") {
    yuzu::server::test::TestRouteSink sink;
    sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://yuzu.test"}};
    int bump_calls = 0;
    HardwareRoutes routes;
    HardwareRoutes::Deps d;
    d.auth_fn = [](const httplib::Request&, httplib::Response&) -> std::optional<auth::Session> {
        auth::Session s;
        s.username = "admin1";
        return s;
    };
    d.audit_fn = [](const httplib::Request&, const std::string&, const std::string&,
                    const std::string&, const std::string&, const std::string&) { return true; };
    d.removals_epoch_fn = []() -> std::optional<std::string> { return "e1:0123456789abcdef"; };
    d.removals_epoch_bump_fn = [&bump_calls]() -> std::expected<RemovalsEpochBump, EpochBumpError> {
        ++bump_calls;
        return std::unexpected(EpochBumpError::kFailed);
    };
    d.admin_fn = [](const auth::Session&, bool) {
        return revocation_source::AdminDecision{revocation_source::AdminDecision::Outcome::kAdmin, {}, {}};
    };
    // step_up_fn deliberately left empty.
    routes.register_routes(sink, std::move(d));

    const auto res = sink.Post(kRoute, ack_body().dump());
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(bump_calls == 0);
}
