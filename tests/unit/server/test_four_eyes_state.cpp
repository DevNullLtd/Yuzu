/**
 * test_four_eyes_state.cpp - four-eyes P1 (ADR-1009 ruling (c)): the durable four-eyes state.
 *
 * Pure: the boot rule (`decide_four_eyes_boot`), the enforcing rule with its 180 s stale bound
 * (`decide_four_eyes_mode`), and the flag names (four_eyes_state.hpp) and defaults
 * (server_four_eyes_options.hpp).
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
#include <cstdlib>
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
    std::unique_ptr<FourEyesState> make_with(FourEyesState::Options options, yuzu::MetricsRegistry* m) {
        return std::make_unique<FourEyesState>(pool, &audit, m, std::move(options));
    }
    std::unique_ptr<FourEyesState> make(bool flag, bool ack, yuzu::MetricsRegistry* m,
                                        FourEyesState::SteadyNowFn clock = {}) {
        return std::make_unique<FourEyesState>(
            pool, &audit, m,
            FourEyesState::Options{.flag_on = flag, .acknowledge_disable = ack, .build = "test"},
            std::move(clock));
    }
};

/// Sets an environment variable for one scope (the CLI11 env path reads the process environment).
struct ScopedEnv {
    std::string name;
    ScopedEnv(std::string n, const std::string& value) : name(std::move(n)) {
#ifdef _WIN32
        _putenv_s(name.c_str(), value.c_str());
#else
        ::setenv(name.c_str(), value.c_str(), 1);
#endif
    }
    ~ScopedEnv() {
#ifdef _WIN32
        _putenv_s(name.c_str(), "");
#else
        ::unsetenv(name.c_str());
#endif
    }
};

/// A thread-bound refresh with a short period, so a test sees it act within a bounded wait.
FourEyesState::Options fast_options(bool flag) {
    FourEyesState::Options o;
    o.flag_on = flag;
    o.build = "test";
    o.refresh_every = 20ms;
    o.retry_after_failure = 20ms;
    return o;
}

/// Polls up to five seconds for the state to enforce.
bool enforces_within_5s(FourEyesState& s) {
    const auto deadline = Clock::now() + 5s;
    while (Clock::now() < deadline) {
        if (s.mode() == FourEyesMode::Enforcing)
            return true;
        std::this_thread::sleep_for(10ms);
    }
    return s.mode() == FourEyesMode::Enforcing;
}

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
    CHECK(FourEyesState::kRetryAfterFailure == 10s);
}

TEST_CASE("four-eyes state: the wait before the next read", "[server][four_eyes]") {
    // (last read ok, refresh_every, retry_after_failure)
    CHECK(decide_next_wait(true, 60s, 10s) == 60s);
    CHECK(decide_next_wait(false, 60s, 10s) == 10s);
    // The retry period is never longer than the normal one.
    CHECK(decide_next_wait(false, 5s, 10s) == 5s);
    CHECK(decide_next_wait(true, 5s, 10s) == 5s);
    FourEyesState::Options defaults;
    CHECK(defaults.refresh_every == 60s);
    CHECK(defaults.retry_after_failure == 10s);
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

TEST_CASE("four-eyes state: an environment value of 0 or false leaves the flag off, 1 turns it on",
          "[server][four_eyes]") {
    const auto parse_with_env = [](const std::string& value) {
        ScopedEnv mandatory{std::string(kFourEyesMandatoryEnv), value};
        ScopedEnv acknowledge{std::string(kFourEyesAcknowledgeDisableEnv), value};
        CLI::App app;
        Config c;
        register_four_eyes_options(app, c);
        const char* argv[] = {"yuzu-server"};
        app.parse(1, argv);
        return std::pair{c.four_eyes_mandatory, c.four_eyes_acknowledge_disable};
    };
    for (const char* off : {"0", "false"}) {
        INFO("value=" << off);
        const auto [mandatory, acknowledge] = parse_with_env(off);
        CHECK_FALSE(mandatory);
        CHECK_FALSE(acknowledge);
    }
    const auto [mandatory, acknowledge] = parse_with_env("1");
    CHECK(mandatory);
    CHECK(acknowledge);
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

TEST_CASE("four-eyes state: transition(on) answers AlreadySet when another server turned the row on "
          "first",
          "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    auto a = fx.make(false, false, nullptr);
    REQUIRE_FALSE(a->boot().has_value()); // A booted with the row absent: it serves, not enforcing
    CHECK(a->mode() == FourEyesMode::NotEnforcing);
    auto b = fx.make(true, false, nullptr);
    REQUIRE_FALSE(b->boot().has_value()); // B turns the row on
    REQUIRE(row_state(fx.pool) == "true");
    // A has not re-read yet; its own transition finds the row already on, writes nothing, and its
    // view is in step with the row.
    CHECK(a->transition(true, "test") == FourEyesTransitionResult::AlreadySet);
    CHECK(a->mode() == FourEyesMode::Enforcing);
    CHECK(audit_rows(fx.pool, "four_eyes.enabled") == 1);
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

TEST_CASE("four-eyes state: transition answers Changed, AlreadySet or Failed",
          "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    yuzu::MetricsRegistry m;
    auto s = fx.make(false, false, &m);
    // An absent row already reads as off.
    CHECK(s->transition(false, "test") == FourEyesTransitionResult::AlreadySet);
    CHECK(row_state(fx.pool) == "<none>");
    CHECK(audit_rows(fx.pool, "four_eyes.disabled") == 0);
    CHECK(s->transition(true, "test") == FourEyesTransitionResult::Changed);
    CHECK(row_state(fx.pool) == "true");
    CHECK(s->transition(true, "test") == FourEyesTransitionResult::AlreadySet);
    CHECK(audit_rows(fx.pool, "four_eyes.enabled") == 1);
    CHECK(s->transition(false, "test") == FourEyesTransitionResult::Changed);
    CHECK(row_state(fx.pool) == "false");
    CHECK(s->transition(false, "test") == FourEyesTransitionResult::AlreadySet);
    // AlreadySet and Changed both leave the in-memory view in step with the row.
    CHECK(s->mode() == FourEyesMode::StateUnknown); // no read has ever succeeded on this object
    // A failed audit row is a Failed transition and the row is unchanged.
    exec(fx.pool, "CREATE FUNCTION audit_store.yuzu_test_refuse() RETURNS trigger LANGUAGE plpgsql AS "
                  "$$BEGIN IF NEW.action = 'four_eyes.enabled' THEN RAISE EXCEPTION 'refused'; "
                  "END IF; RETURN NEW; END$$");
    exec(fx.pool, "CREATE TRIGGER yuzu_test_refuse BEFORE INSERT ON audit_store.audit_events "
                  "FOR EACH ROW EXECUTE FUNCTION audit_store.yuzu_test_refuse()");
    CHECK(s->transition(true, "test") == FourEyesTransitionResult::Failed);
    CHECK(row_state(fx.pool) == "false");
    // No audit store at all is Failed too.
    FourEyesState none{fx.pool, nullptr, nullptr, FourEyesState::Options{}};
    CHECK(none.transition(true, "test") == FourEyesTransitionResult::Failed);
}

TEST_CASE("four-eyes state: a failed enable audit row at boot still serves and enforces, and the "
          "next refresh turns the row on",
          "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    exec(fx.pool, "CREATE FUNCTION audit_store.yuzu_test_refuse() RETURNS trigger LANGUAGE plpgsql AS "
                  "$$BEGIN IF NEW.action = 'four_eyes.enabled' THEN RAISE EXCEPTION 'refused'; "
                  "END IF; RETURN NEW; END$$");
    exec(fx.pool, "CREATE TRIGGER yuzu_test_refuse BEFORE INSERT ON audit_store.audit_events "
                  "FOR EACH ROW EXECUTE FUNCTION audit_store.yuzu_test_refuse()");
    yuzu::MetricsRegistry m;
    auto s = fx.make(true, false, &m);
    CHECK_FALSE(s->boot().has_value()); // serves
    CHECK(s->mode() == FourEyesMode::Enforcing);
    CHECK(row_state(fx.pool) == "<none>");
    CHECK(audit_rows(fx.pool, "four_eyes.enabled") == 0);
    CHECK(critical_count(m, FourEyesCriticalEvent::Enabled) == 0);
    // The audit store recovers; the next refresh writes the row and its one audit row.
    exec(fx.pool, "DROP TRIGGER yuzu_test_refuse ON audit_store.audit_events");
    s->refresh();
    CHECK(row_state(fx.pool) == "true");
    CHECK(audit_rows(fx.pool, "four_eyes.enabled") == 1);
    CHECK(critical_count(m, FourEyesCriticalEvent::Enabled) == 1);
    s->refresh();
    CHECK(audit_rows(fx.pool, "four_eyes.enabled") == 1);
}

TEST_CASE("four-eyes state: a failed read says why, in one bounded line", "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    auto s = fx.make(false, false, nullptr);
    const auto good = s->read_row();
    CHECK(good.readable);
    CHECK(good.error.empty());
    exec(fx.pool, "ALTER TABLE approval_manager.four_eyes_state RENAME TO yuzu_test_hidden");
    const auto bad = s->read_row();
    REQUIRE_FALSE(bad.readable);
    CHECK_FALSE(bad.error.empty());
    CHECK(bad.error.find('\n') == std::string::npos);
    CHECK(bad.error.size() <= 200);
    // The boot refusal carries it.
    const auto refusal = s->boot();
    REQUIRE(refusal.has_value());
    CHECK(refusal->find("could not be read (") != std::string::npos);
    CHECK(refusal->find("four_eyes_state") != std::string::npos);
}

TEST_CASE("four-eyes state: start and stop are idempotent and restartable", "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    auto other = fx.make(true, false, nullptr);
    auto s = fx.make_with(fast_options(false), nullptr);
    REQUIRE_FALSE(s->boot().has_value());
    s->stop(); // stop before start: nothing to join
    s->start();
    s->start(); // a second start does nothing
    s->stop();
    s->stop(); // a second stop does nothing
    CHECK(s->mode() == FourEyesMode::NotEnforcing);
    // Restart after stop: the thread runs again and reads the row.
    REQUIRE_FALSE(other->boot().has_value()); // the row is now on
    s->start();
    CHECK(enforces_within_5s(*s));
    s->stop();
}

TEST_CASE("four-eyes state: the destructor joins a running thread", "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    auto s = fx.make_with(fast_options(false), nullptr);
    REQUIRE_FALSE(s->boot().has_value());
    s->start();
    s.reset(); // must return, with the thread joined (a missed join would terminate the process)
    SUCCEED();
}

TEST_CASE("four-eyes state: the thread re-reads the row and picks up another server's turn-on",
          "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    auto s = fx.make_with(fast_options(false), nullptr);
    REQUIRE_FALSE(s->boot().has_value());
    CHECK(s->mode() == FourEyesMode::NotEnforcing);
    s->start();
    auto other = fx.make(true, false, nullptr);
    REQUIRE_FALSE(other->boot().has_value());
    CHECK(enforces_within_5s(*s));
    s->stop();
}

TEST_CASE("four-eyes state: after a failed read the thread retries on the short period",
          "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    // The normal period is an hour, the retry period 20 ms: only the retry period can make the
    // thread read again within the test.
    auto options = fast_options(false);
    options.refresh_every = std::chrono::hours{1};
    auto s = fx.make_with(options, nullptr);
    REQUIRE_FALSE(s->boot().has_value());
    exec(fx.pool, "ALTER TABLE approval_manager.four_eyes_state RENAME TO yuzu_test_hidden");
    s->refresh(); // a failed read: the thread's next wait is the retry period
    exec(fx.pool, "ALTER TABLE approval_manager.yuzu_test_hidden RENAME TO four_eyes_state");
    auto other = fx.make(true, false, nullptr);
    REQUIRE_FALSE(other->boot().has_value());
    CHECK(s->mode() == FourEyesMode::NotEnforcing); // not read yet
    s->start();
    CHECK(enforces_within_5s(*s));
    s->stop();
}

TEST_CASE("four-eyes state: the thread reads once at once, not after a full period",
          "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    // Both periods are an hour: only a read made at thread start can move the state in the test.
    // No boot() here, so no read has succeeded and the state reads as unknown.
    auto options = fast_options(false);
    options.refresh_every = std::chrono::hours{1};
    options.retry_after_failure = std::chrono::hours{1};
    auto s = fx.make_with(options, nullptr);
    REQUIRE(s->mode() == FourEyesMode::StateUnknown);
    s->start();
    const auto deadline = Clock::now() + 5s;
    while (Clock::now() < deadline && s->mode() == FourEyesMode::StateUnknown)
        std::this_thread::sleep_for(10ms);
    CHECK(s->mode() == FourEyesMode::NotEnforcing); // the row is absent, so off
    s->stop();
}

TEST_CASE("four-eyes state: a refresh after stop writes nothing", "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    auto s = fx.make(true, false, nullptr);
    s->stop(); // a stop was requested: a refresh that is already running must not start a write
    s->refresh();
    CHECK(row_state(fx.pool) == "<none>");
    CHECK(audit_rows(fx.pool, "four_eyes.enabled") == 0);
}

namespace {

/// Runs one statement on a connection and reports whether it succeeded (no REQUIRE: the guard
/// tests expect refusals).
bool try_exec(PGconn* conn, const char* sql) {
    auto r = pg::exec_params(conn, sql, std::vector<std::string>{});
    return r.ok();
}

/// The SQLSTATE of a failed statement, or an empty string when it succeeded.
std::string failed_sqlstate(PGconn* conn, const char* sql) {
    auto r = pg::exec_params(conn, sql, std::vector<std::string>{});
    if (r.ok())
        return {};
    const char* s = PQresultErrorField(r.get(), PG_DIAG_SQLSTATE);
    return s != nullptr ? s : "?";
}

/// integrity_constraint_violation: what the guard raises.
constexpr const char* kGuardSqlState = "23000";

} // namespace

TEST_CASE("four-eyes state: the database guard refuses a direct SQL turn-off, delete and truncate",
          "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    CHECK(scalar(fx.pool, "SELECT count(*) FROM pg_trigger WHERE tgrelid = "
                          "'approval_manager.four_eyes_state'::regclass AND NOT tgisinternal") == "2");
    yuzu::MetricsRegistry m;
    auto s = fx.make(true, false, &m);
    REQUIRE_FALSE(s->boot().has_value());
    REQUIRE(row_state(fx.pool) == "true");

    auto lease = fx.pool.acquire();
    PGconn* c = lease.get();
    // A turn-off, a delete and a truncate that do not go through the transition are refused, and
    // the row is unchanged.
    CHECK(failed_sqlstate(c, "UPDATE approval_manager.four_eyes_state SET enforcing = false") ==
          kGuardSqlState);
    CHECK(failed_sqlstate(c, "DELETE FROM approval_manager.four_eyes_state") == kGuardSqlState);
    CHECK(failed_sqlstate(c, "TRUNCATE approval_manager.four_eyes_state") == kGuardSqlState);
    CHECK(row_state(fx.pool) == "true");
    // The same statements with some other setting value are refused too.
    CHECK(try_exec(c, "BEGIN"));
    CHECK(try_exec(c, "SELECT set_config('yuzu.four_eyes_transition', 'something_else', true)"));
    CHECK_FALSE(try_exec(c, "UPDATE approval_manager.four_eyes_state SET enforcing = false"));
    CHECK(try_exec(c, "ROLLBACK"));
    CHECK(row_state(fx.pool) == "true");
    // An on-to-on write is allowed.
    CHECK(try_exec(c, "UPDATE approval_manager.four_eyes_state SET build = 'edited'"));
    CHECK(scalar(fx.pool, "SELECT build FROM approval_manager.four_eyes_state WHERE id = 1") == "edited");
    // The transition setting is transaction-local: setting it in one transaction (here an allowed
    // on-to-on write) does not carry over to the next statement on the same connection.
    CHECK(try_exec(c, "BEGIN"));
    CHECK(try_exec(c, "SELECT set_config('yuzu.four_eyes_transition', 'four_eyes_state', true)"));
    CHECK(try_exec(c, "UPDATE approval_manager.four_eyes_state SET build = 'edited-again'"));
    CHECK(try_exec(c, "COMMIT"));
    CHECK_FALSE(try_exec(c, "UPDATE approval_manager.four_eyes_state SET enforcing = false"));
    CHECK(row_state(fx.pool) == "true");
    // A truncate is refused even with the setting.
    CHECK(try_exec(c, "BEGIN"));
    CHECK(try_exec(c, "SELECT set_config('yuzu.four_eyes_transition', 'four_eyes_state', true)"));
    CHECK_FALSE(try_exec(c, "TRUNCATE approval_manager.four_eyes_state"));
    CHECK(try_exec(c, "ROLLBACK"));
    CHECK(row_state(fx.pool) == "true");
    lease = {};

    // The server's own transition still turns it off, with its audit row.
    CHECK(s->transition(false, "test") == FourEyesTransitionResult::Changed);
    CHECK(row_state(fx.pool) == "false");
    CHECK(audit_rows(fx.pool, "four_eyes.disabled") == 1);
    // And on again, then off again through a boot with the acknowledge option.
    CHECK(s->transition(true, "test") == FourEyesTransitionResult::Changed);
    CHECK(row_state(fx.pool) == "true");
    yuzu::MetricsRegistry m2;
    auto ack = fx.make(false, true, &m2);
    REQUIRE_FALSE(ack->boot().has_value());
    CHECK(row_state(fx.pool) == "false");
    CHECK(audit_rows(fx.pool, "four_eyes.disabled") == 2);
}

TEST_CASE("four-eyes state: the database guard allows a write that does not turn the row off",
          "[pg][store][four_eyes]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx{db.dsn()};
    // An absent row: a delete finds nothing and is allowed.
    exec(fx.pool, "DELETE FROM approval_manager.four_eyes_state");
    // An insert and an off row: an off-to-on write and a delete of an off row are allowed.
    exec(fx.pool, "INSERT INTO approval_manager.four_eyes_state (id, enforcing, since_ms) "
                  "VALUES (1, false, 1)");
    exec(fx.pool, "DELETE FROM approval_manager.four_eyes_state"); // an off row may be deleted
    CHECK(row_state(fx.pool) == "<none>");
    exec(fx.pool, "INSERT INTO approval_manager.four_eyes_state (id, enforcing, since_ms) "
                  "VALUES (1, false, 1)");
    exec(fx.pool, "UPDATE approval_manager.four_eyes_state SET enforcing = true");
    CHECK(row_state(fx.pool) == "true");
    exec(fx.pool, "UPDATE approval_manager.four_eyes_state SET enforcing = true, build = 'x'");
}
