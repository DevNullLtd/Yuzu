/**
 * test_four_eyes_state.cpp - four-eyes P1 (ADR-1009 ruling (c)): the durable four-eyes state.
 *
 * Pure: the boot rule (`decide_four_eyes_boot`), the enforcing rule with its 180 s stale bound
 * (`decide_four_eyes_mode`), and the flag names/defaults (server_four_eyes_options.hpp).
 * Postgres (YUZU_REQUIRE_PG_DB, real database): every transition and refusal the plan lists,
 * against the real approval schema (migration v5) and the real audit store.
 */

#include "approval_manager.hpp"
#include "audit_store.hpp"
#include "four_eyes_critical_audit.hpp"
#include "four_eyes_state.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "server_four_eyes_options.hpp"
#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>

#include <yuzu/metrics.hpp>

#include <atomic>
#include <chrono>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using namespace yuzu::server;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

namespace {

/// A steady clock the test moves by hand.
struct FakeClock {
    std::shared_ptr<std::atomic<Clock::rep>> ticks =
        std::make_shared<std::atomic<Clock::rep>>(Clock::duration(1000s).count());
    FourEyesState::SteadyNowFn fn() const {
        auto t = ticks;
        return [t] { return Clock::time_point{Clock::duration{t->load()}}; };
    }
    void advance(Clock::duration d) const { ticks->fetch_add(d.count()); }
};

std::string scalar(pg::PgPool& pool, const char* sql) {
    auto lease = pool.acquire();
    auto r = pg::exec_params(lease.get(), sql, std::vector<std::string>{});
    REQUIRE(r.ok());
    if (PQntuples(r.get()) == 0)
        return "<none>";
    return PQgetvalue(r.get(), 0, 0);
}

void exec(pg::PgPool& pool, const char* sql) {
    auto lease = pool.acquire();
    auto r = pg::exec_params(lease.get(), sql, std::vector<std::string>{});
    INFO(sql << " -> " << PQerrorMessage(lease.get()));
    REQUIRE(r.ok());
}

std::string row_state(pg::PgPool& pool) {
    return scalar(pool, "SELECT enforcing::text FROM approval_manager.four_eyes_state WHERE id = 1");
}

int audit_rows(pg::PgPool& pool, const char* action) {
    const std::string sql =
        std::string("SELECT count(*) FROM audit_store.audit_events WHERE action = '") + action + "'";
    return std::stoi(scalar(pool, sql.c_str()));
}

double critical_count(yuzu::MetricsRegistry& m, FourEyesCriticalEvent e) {
    return m.counter("yuzu_four_eyes_critical_events_total", {{"event", std::string(to_string(e))}})
        .value();
}

/// One database with the approval schema (v5) and the audit schema.
struct Fx {
    pg::PgPool pool;
    AuditStore audit;
    ApprovalManager approvals;
    explicit Fx(const std::string& dsn)
        : pool{{.conninfo = dsn, .size = 6}}, audit{pool}, approvals{pool} {
        REQUIRE(audit.is_open());
        REQUIRE(approvals.is_open());
    }
    std::unique_ptr<FourEyesState> make(bool flag, bool ack, yuzu::MetricsRegistry* m,
                                        FourEyesState::SteadyNowFn clock = {}) {
        return std::make_unique<FourEyesState>(
            pool, &audit, m,
            FourEyesState::Options{.flag_on = flag, .acknowledge_disable = ack, .build = "test"},
            std::move(clock));
    }
};

} // namespace

TEST_CASE("four-eyes state: the boot rule", "[server][four_eyes]") {
    using D = FourEyesBootDecision;
    // (flag, ack, readable, row_on)
    CHECK(decide_four_eyes_boot(false, false, false, false) == D::RefuseUnreadable);
    CHECK(decide_four_eyes_boot(true, true, false, true) == D::RefuseUnreadable);
    CHECK(decide_four_eyes_boot(true, false, true, false) == D::TurnOn);
    CHECK(decide_four_eyes_boot(true, true, true, false) == D::TurnOn);
    CHECK(decide_four_eyes_boot(true, false, true, true) == D::Serve);
    CHECK(decide_four_eyes_boot(true, true, true, true) == D::Serve); // ack ignored with the flag
    CHECK(decide_four_eyes_boot(false, false, true, true) == D::RefuseRowOn);
    CHECK(decide_four_eyes_boot(false, true, true, true) == D::TurnOff);
    CHECK(decide_four_eyes_boot(false, false, true, false) == D::Serve);
    CHECK(decide_four_eyes_boot(false, true, true, false) == D::Serve); // ack does nothing
}

TEST_CASE("four-eyes state: the enforcing rule and its stale bound", "[server][four_eyes]") {
    constexpr auto stale = FourEyesState::kStaleAfter;
    CHECK(decide_four_eyes_mode(true, false, std::nullopt, stale) == FourEyesMode::Enforcing);
    CHECK(decide_four_eyes_mode(false, true, 10min, stale) == FourEyesMode::Enforcing);
    CHECK(decide_four_eyes_mode(false, false, 0s, stale) == FourEyesMode::NotEnforcing);
    CHECK(decide_four_eyes_mode(false, false, stale, stale) == FourEyesMode::NotEnforcing);
    CHECK(decide_four_eyes_mode(false, false, stale + 1s, stale) == FourEyesMode::StateUnknown);
    CHECK(decide_four_eyes_mode(false, false, std::nullopt, stale) == FourEyesMode::StateUnknown);
    CHECK(FourEyesState::kRefreshEvery == 60s);
    CHECK(FourEyesState::kStaleAfter == 180s);
}

TEST_CASE("four-eyes state: flag names, env spellings and defaults", "[server][four_eyes]") {
    CHECK(kFourEyesMandatoryFlag == "--four-eyes-mandatory");
    CHECK(kFourEyesMandatoryEnv == "YUZU_FOUR_EYES_MANDATORY");
    CHECK(kFourEyesAcknowledgeDisableFlag == "--four-eyes-acknowledge-disable");
    CHECK(kFourEyesAcknowledgeDisableEnv == "YUZU_FOUR_EYES_ACKNOWLEDGE_DISABLE");
    Config cfg;
    CHECK_FALSE(cfg.four_eyes_mandatory);
    CHECK_FALSE(cfg.four_eyes_acknowledge_disable);
    {
        CLI::App app;
        Config c;
        register_four_eyes_options(app, c);
        const char* argv[] = {"yuzu-server"};
        app.parse(1, argv);
        CHECK_FALSE(c.four_eyes_mandatory);
        CHECK_FALSE(c.four_eyes_acknowledge_disable);
    }
    {
        CLI::App app;
        Config c;
        register_four_eyes_options(app, c);
        const char* argv[] = {"yuzu-server", "--four-eyes-mandatory",
                              "--four-eyes-acknowledge-disable"};
        app.parse(3, argv);
        CHECK(c.four_eyes_mandatory);
        CHECK(c.four_eyes_acknowledge_disable);
    }
}

TEST_CASE("four-eyes state: flag on writes the row and one critical audit row, once",
          "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    yuzu::MetricsRegistry m;
    auto a = fx.make(true, false, &m);
    CHECK(row_state(fx.pool) == "<none>");
    REQUIRE_FALSE(a->boot().has_value());
    CHECK(a->mode() == FourEyesMode::Enforcing);
    CHECK(row_state(fx.pool) == "true");
    CHECK(audit_rows(fx.pool, "four_eyes.enabled") == 1);
    CHECK(critical_count(m, FourEyesCriticalEvent::Enabled) == 1);
    CHECK(m.gauge("yuzu_four_eyes_mandatory").value() == 1);
    CHECK(m.gauge("yuzu_four_eyes_state_mismatch").value() == 0);
    // A second start with the flag on writes nothing more.
    auto b = fx.make(true, false, &m);
    REQUIRE_FALSE(b->boot().has_value());
    a->refresh();
    CHECK(audit_rows(fx.pool, "four_eyes.enabled") == 1);
    CHECK(critical_count(m, FourEyesCriticalEvent::Enabled) == 1);
}

TEST_CASE("four-eyes state: flag off against a row that is on refuses to start, naming the "
          "option",
          "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    REQUIRE_FALSE(fx.make(true, false, nullptr)->boot().has_value());
    yuzu::MetricsRegistry m;
    auto off = fx.make(false, false, &m);
    const auto refusal = off->boot();
    REQUIRE(refusal.has_value());
    CHECK(refusal->find("--four-eyes-acknowledge-disable") != std::string::npos);
    CHECK(refusal->find("YUZU_FOUR_EYES_ACKNOWLEDGE_DISABLE") != std::string::npos);
    CHECK(row_state(fx.pool) == "true");
    CHECK(off->mode() == FourEyesMode::Enforcing); // what it read, had it served
    CHECK(m.gauge("yuzu_four_eyes_state_mismatch").value() == 1);
}

TEST_CASE("four-eyes state: the acknowledge option turns the row off with a critical row",
          "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    REQUIRE_FALSE(fx.make(true, false, nullptr)->boot().has_value());
    yuzu::MetricsRegistry m;
    auto ack = fx.make(false, true, &m);
    REQUIRE_FALSE(ack->boot().has_value());
    CHECK(ack->mode() == FourEyesMode::NotEnforcing);
    CHECK(row_state(fx.pool) == "false");
    CHECK(audit_rows(fx.pool, "four_eyes.disabled") == 1);
    CHECK(critical_count(m, FourEyesCriticalEvent::Disabled) == 1);
    // The option does nothing when the row is already off.
    yuzu::MetricsRegistry m2;
    REQUIRE_FALSE(fx.make(false, true, &m2)->boot().has_value());
    CHECK(audit_rows(fx.pool, "four_eyes.disabled") == 1);
    CHECK(critical_count(m2, FourEyesCriticalEvent::Disabled) == 0);
    // And a plain flag-off start now serves.
    REQUIRE_FALSE(fx.make(false, false, nullptr)->boot().has_value());
}

TEST_CASE("four-eyes state: a failed audit row on the acknowledge path keeps the row on and "
          "refuses to start",
          "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    REQUIRE_FALSE(fx.make(true, false, nullptr)->boot().has_value());
    // A real insert failure: refuse exactly the disable row.
    exec(fx.pool, "CREATE FUNCTION audit_store.yuzu_test_refuse() RETURNS trigger LANGUAGE plpgsql AS "
                  "$$BEGIN IF NEW.action = 'four_eyes.disabled' THEN RAISE EXCEPTION 'refused'; "
                  "END IF; RETURN NEW; END$$");
    exec(fx.pool, "CREATE TRIGGER yuzu_test_refuse BEFORE INSERT ON audit_store.audit_events "
                  "FOR EACH ROW EXECUTE FUNCTION audit_store.yuzu_test_refuse()");
    yuzu::MetricsRegistry m;
    auto ack = fx.make(false, true, &m);
    const auto refusal = ack->boot();
    REQUIRE(refusal.has_value());
    CHECK(row_state(fx.pool) == "true");
    CHECK(audit_rows(fx.pool, "four_eyes.disabled") == 0);
    CHECK(critical_count(m, FourEyesCriticalEvent::Disabled) == 0);
    // A second, ordinary flag-off start still refuses.
    CHECK(fx.make(false, false, nullptr)->boot().has_value());
}

TEST_CASE("four-eyes state: a flag-off server enforces once another turns the row on",
          "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    auto off = fx.make(false, false, nullptr);
    REQUIRE_FALSE(off->boot().has_value());
    CHECK(off->mode() == FourEyesMode::NotEnforcing);
    REQUIRE_FALSE(fx.make(true, false, nullptr)->boot().has_value());
    off->refresh();
    CHECK(off->mode() == FourEyesMode::Enforcing);
}

TEST_CASE("four-eyes state: failed re-reads keep the last-known value, then enforce, then "
          "recover",
          "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    FakeClock clock;
    yuzu::MetricsRegistry m;
    auto off = fx.make(false, false, &m, clock.fn());
    REQUIRE_FALSE(off->boot().has_value());
    const auto break_reads = [&] {
        exec(fx.pool, "ALTER TABLE approval_manager.four_eyes_state RENAME TO yuzu_test_hidden");
    };
    const auto mend_reads = [&] {
        exec(fx.pool, "ALTER TABLE approval_manager.yuzu_test_hidden RENAME TO four_eyes_state");
    };

    SECTION("last known off: not enforcing up to 180 s, then four_eyes_state_unknown") {
        break_reads();
        clock.advance(60s);
        off->refresh();
        CHECK(off->mode() == FourEyesMode::NotEnforcing);
        clock.advance(120s); // 180 s since the last good read
        off->refresh();
        CHECK(off->mode() == FourEyesMode::NotEnforcing);
        clock.advance(1s);
        CHECK(off->mode() == FourEyesMode::StateUnknown);
        CHECK(m.gauge("yuzu_four_eyes_mandatory").value() == 0); // set at the last refresh
        off->refresh();
        CHECK(m.gauge("yuzu_four_eyes_mandatory").value() == 1);
        CHECK(m.gauge("yuzu_four_eyes_state_stale").value() >= 181);
        mend_reads();
        off->refresh();
        CHECK(off->mode() == FourEyesMode::NotEnforcing);
        CHECK(m.gauge("yuzu_four_eyes_state_stale").value() == 0);
    }
    SECTION("last known on: keeps enforcing") {
        REQUIRE_FALSE(fx.make(true, false, nullptr)->boot().has_value());
        off->refresh();
        REQUIRE(off->mode() == FourEyesMode::Enforcing);
        break_reads();
        clock.advance(10min);
        off->refresh();
        CHECK(off->mode() == FourEyesMode::Enforcing);
        mend_reads();
    }
}

TEST_CASE("four-eyes state: an unreadable row at boot refuses to start", "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    exec(fx.pool, "ALTER TABLE approval_manager.four_eyes_state RENAME TO yuzu_test_hidden");
    for (const bool flag : {false, true}) {
        INFO("flag=" << flag);
        auto s = fx.make(flag, false, nullptr);
        CHECK(s->boot().has_value());
    }
}

TEST_CASE("four-eyes state: two racing starts leave one value and one audit row",
          "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    yuzu::MetricsRegistry m;
    std::vector<std::unique_ptr<FourEyesState>> states;
    for (int i = 0; i < 4; ++i)
        states.push_back(fx.make(true, false, &m));
    std::atomic<int> refused{0};
    std::vector<std::thread> threads;
    for (auto& s : states)
        threads.emplace_back([&s, &refused] {
            if (s->boot())
                refused.fetch_add(1);
        });
    for (auto& t : threads)
        t.join();
    CHECK(refused.load() == 0);
    CHECK(row_state(fx.pool) == "true");
    CHECK(audit_rows(fx.pool, "four_eyes.enabled") == 1);
    CHECK(critical_count(m, FourEyesCriticalEvent::Enabled) == 1);
}

TEST_CASE("four-eyes state: no audit store means no transition", "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    FourEyesState s{fx.pool, nullptr, nullptr, FourEyesState::Options{.flag_on = true}};
    REQUIRE_FALSE(s.boot().has_value()); // the flag is on, so it serves and enforces
    CHECK(s.mode() == FourEyesMode::Enforcing);
    CHECK(row_state(fx.pool) == "<none>");
}
