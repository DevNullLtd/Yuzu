/**
 * test_schedule_runner.cpp — Unit tests for the recurring-schedule poller
 * (ScheduleRunner, #1191).
 *
 * Strategy: real ScheduleEngine/ExecutionTracker/ApprovalManager (Postgres,
 * ADR-0065, schema-per-store on one shared ephemeral database — the
 * production shape now that InstructionDbPool is deleted and all three
 * are independent Postgres stores), a real InstructionStore on the same
 * database, and a FAKE `enqueue_fn` (WS-3 3.3) that records each
 * OutboxEnqueueRequest and returns a controllable OutboxEnqueueOutcome —
 * replacing the former inline dispatch_fn now that ScheduleRunner commits a
 * durable outbox occurrence instead of dispatching to agents directly.
 * Due-ness is driven by creating schedules with next_execution_at in the
 * past (create_schedule honors an explicit value), so no clock injection is
 * needed.
 */

#include "account_person_store.hpp"
#include "approval_manager.hpp"
#include "audit_store.hpp"
#include "execution_tracker.hpp"
#include "instruction_store.hpp"
#include "leader_elector.hpp"
#include "schedule_engine.hpp"
#include "schedule_params_parsers.hpp"
#include "schedule_arming_check.hpp"
#include "schedule_runner.hpp"
#include "yuzu/server/scim_store.hpp"

#include "../test_helpers.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <libpq-fe.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <future>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

using namespace yuzu::server;

namespace {

// WS-3 3.3: what the fake `enqueue_fn` records for each fire — the shape of
// OutboxEnqueueRequest that matters to these tests, not the whole struct.
struct EnqueueRecord {
    std::string occurrence_id;
    std::string plugin;
    std::string action;
    std::string scope;
    std::string execution_id;
    std::string principal;
    std::string approval_id; // non-empty iff this occurrence cleared an approval gate
    std::string params;      // raw OutboxEnqueueRequest::parameters (canonical JSON)
    std::optional<std::int64_t> fence_epoch; // the term the claim is fenced on (approval fires)
};

// InstructionStore is now a migrated Postgres store (ADR-0058). ADR-0065
// migration-programme PR 5 grew this same template/database (ADR-0008
// schema-per-store-on-one-connection) across all 3 commits — this key has
// exactly one caller in the whole test tree (this file), so growing its
// setup function was safe under the PgTestTemplate replay-fingerprint rule
// (no other TU shares this key, so there's no divergent setup to conflict
// with). Now covers all 4 stores, plus the leader_elector schema the fenced refusal retire reads.
yuzu::test::PgTestTemplate schedrunner_instr_tpl{
    "schedrunnerinstr", [](const std::string& dsn) {
        yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        InstructionStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("schedrunner instruction template: store failed to migrate");
        ScheduleEngine engine{pool};
        if (!engine.is_open())
            throw std::runtime_error("schedrunner schedule engine template: store failed to migrate");
        ApprovalManager approvals{pool};
        if (!approvals.is_open())
            throw std::runtime_error("schedrunner approval manager template: store failed to migrate");
        ExecutionTracker tracker{pool};
        if (!tracker.is_open())
            throw std::runtime_error("schedrunner execution tracker template: store failed to migrate");
        // The person-mapping refusal retire is epoch-fenced, and the fence reads
        // leader_elector.leader_state: migrate that schema too (no leadership is taken here;
        // each Harness seeds its own leader row).
        yuzu::server::LeaderElector le{
            yuzu::server::LeaderElector::Config{.dsn = dsn, .holder_id = "template"}};
        if (!le.is_open())
            throw std::runtime_error("schedrunner leader elector template: failed to migrate");
    }};

// The leader epoch every Harness seeds into leader_state and hands the runner's fence seam.
constexpr std::int64_t kHarnessLeaderEpoch = 7;

// A trivial first-declared Harness member whose sole purpose is running the
// YUZU_REQUIRE_PG_DB_TPL skip-check BEFORE the non-movable PostgresTestDb/
// PgPool members below it construct (both delete their move ctor, so they
// cannot be built elsewhere and relocated in). SKIP() works correctly here
// because we're still within the dynamic extent of the TEST_CASE that
// constructs Harness — Catch2's macros don't care about call depth, only
// about running inside a live test case (Harness's own constructor body
// already relies on this same fact for its REQUIRE calls, below). Keeping
// every one of the 19 existing `Harness h;` / `Harness h(...)` call sites
// unchanged is the whole point of gating this way instead of threading a
// pg::PgPool& through the constructor.
struct PgSkipGate {
    PgSkipGate() {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
    }
};

struct Harness {
    PgSkipGate pg_gate_; // MUST stay the first declared member — see its own doc comment.
    yuzu::test::PostgresTestDb instr_db{schedrunner_instr_tpl};
    yuzu::server::pg::PgPool instr_pool{{.conninfo = instr_db.dsn(), .size = 2}};

    // ADR-0065 (migration-programme PR 5): all four stores built on
    // instr_pool (one ephemeral Postgres database, schema-per-store) — the
    // production shape now that InstructionDbPool is deleted.
    ScheduleEngine engine{instr_pool};
    ExecutionTracker tracker{instr_pool};
    ApprovalManager approvals{instr_pool};
    InstructionStore is{instr_pool};

    std::vector<EnqueueRecord> enqueues;
    // WS-3 3.3: the outcome the fake enqueue_fn returns — controls whether
    // fire()/fire_with_approval() advance the schedule (Enqueued/
    // AlreadyEnqueued) or leave it due for retry (FencedOut/Degraded).
    OutboxEnqueueOutcome enqueue_result{OutboxEnqueueOutcome::Enqueued};
    // qa-1 regression coverage: when set, the fake enqueue_fn throws (models a
    // create_execution/entropy failure) so the exec-row-cancel-on-throw path is
    // exercised.
    bool throw_on_enqueue{false};
    // #3495: settable AFTER construction (mirrors enqueue_result above) so
    // existing call sites are unaffected — Deps::should_stop wraps a lambda
    // that reads this field live rather than the field's value at
    // construction time, since Deps is copied into the runner once and
    // there's no other way to change should_stop's behavior per-test.
    std::function<bool()> should_stop_hook;
    // WP06 F53: the arming-hold clock (epoch seconds); unset = the real clock.
    std::function<std::int64_t()> now_hook;
    // #6096: when set, the fake enqueue_fn models the real outbox's idempotence on the
    // occurrence key (a repeat is AlreadyEnqueued and adds no row). `outbox_rows` is then the
    // number of durable occurrences, i.e. the number of times the schedule actually RAN.
    bool model_outbox{false};
    // occurrence_id -> approval_id of the durable outbox rows (the spent-ticket ledger).
    std::map<std::string, std::string> outbox_rows;
    // Error injection for the ledger reads (the runner must HOLD, never read it as empty).
    bool outbox_read_error{false};
    bool outbox_read_throws{false};
    bool outbox_exists_error{false};              // only the occurrence_exists read fails
    std::set<std::string> outbox_error_ids;       // only the ledger read for these approval ids fails
    std::map<std::string, int> ledger_calls;      // ledger reads per approval id
    int exists_calls{0};
    // Runs inside the ledger read, i.e. AFTER the runner took its ticket snapshot (races a
    // concurrent settle in deterministically).
    std::function<void(const std::string&)> on_ledger_read;
    // Runs inside enqueue_fn, i.e. AFTER the runner took its ticket snapshot.
    std::function<void()> on_enqueue_hook;
    // Four-eyes P2: the refusal the runner's seam answers; unset = not refused.
    yuzu::server::FourEyesRefusalFn four_eyes_hook;
    // The epoch the runner's leader fence seam answers (nullopt = not the leader). The seeded
    // leader_state row holds kHarnessLeaderEpoch, so any other value is a stale ex-leader.
    std::optional<std::int64_t> leader_epoch{kHarnessLeaderEpoch};
    bool leader_fence_throws{false}; // the fence seam throws (the runner must hold)

    ScheduleRunner runner;

    // D7 (PLAN-003): default arming_check allows every fire, matching every
    // pre-D7 test's assumption that the schedule fires whenever nothing else
    // blocks it. D7-specific test cases pass `false` or an explicitly empty
    // ScheduleRunner::ArmingCheckFn{} to prove the deny/unset paths.
    explicit Harness(
        ScheduleRunner::ArmingCheckFn arming =
            [](const std::string&, const std::string&, const std::string&,
               const std::unordered_map<std::string, std::string>&) { return true; },
        AuditStore* audit = nullptr, yuzu::MetricsRegistry* metrics_reg = nullptr,
        InstructionStore* instruction_store_override = nullptr)
        : runner(ScheduleRunner::Deps{
              .schedule_engine = &engine,
              .instruction_store = instruction_store_override ? instruction_store_override : &is,
              .execution_tracker = &tracker,
              .approval_manager = &approvals,
              .audit_store = audit,
              .metrics = metrics_reg,
              // WS-3 3.3: records the durable-occurrence request instead of
              // dispatching inline, and returns the test-controlled outcome.
              .enqueue_fn = [this](const yuzu::server::OutboxEnqueueRequest& req)
                  -> yuzu::server::OutboxEnqueueOutcome {
                  // Models the claim's epoch fence: a claim fenced on a term that is no longer
                  // the current one (leader_epoch) is fenced out and writes nothing.
                  if (req.fence_epoch && (!leader_epoch || *req.fence_epoch != *leader_epoch))
                      return yuzu::server::OutboxEnqueueOutcome::FencedOut;
                  enqueues.push_back({req.occurrence_id, req.plugin, req.action, req.scope_expr,
                                     req.execution_id, req.principal, req.approval_id,
                                     req.parameters, req.fence_epoch});
                  if (on_enqueue_hook)
                      on_enqueue_hook();
                  if (throw_on_enqueue)
                      throw std::runtime_error("enqueue boom");
                  if (model_outbox) {
                      return outbox_rows.emplace(req.occurrence_id, req.approval_id).second
                                 ? yuzu::server::OutboxEnqueueOutcome::Enqueued
                                 : yuzu::server::OutboxEnqueueOutcome::AlreadyEnqueued;
                  }
                  return enqueue_result;
              },
              .arming_check = std::move(arming),
              .outbox_occurrences_fn = [this](const std::string& approval_id)
                  -> std::expected<std::vector<std::string>, std::string> {
                  ++ledger_calls[approval_id];
                  if (on_ledger_read)
                      on_ledger_read(approval_id);
                  if (outbox_read_throws)
                      throw std::runtime_error("ledger boom");
                  if (outbox_read_error || outbox_error_ids.contains(approval_id))
                      return std::unexpected("ledger unavailable");
                  std::vector<std::string> out;
                  for (const auto& [occ, appr] : outbox_rows)
                      if (appr == approval_id)
                          out.push_back(occ);
                  return out;
              },
              .outbox_exists_fn =
                  [this](const std::string& occurrence_id) -> std::expected<bool, std::string> {
                  ++exists_calls;
                  if (outbox_read_throws)
                      throw std::runtime_error("ledger boom");
                  if (outbox_read_error || outbox_exists_error)
                      return std::unexpected("ledger unavailable");
                  return outbox_rows.contains(occurrence_id);
              },
              .leader_fence_fn = [this]() -> std::optional<yuzu::server::ScheduleRetireFence> {
                  if (leader_fence_throws)
                      throw std::runtime_error("fence boom");
                  if (!leader_epoch)
                      return std::nullopt;
                  return yuzu::server::ScheduleRetireFence{
                      .lock_name = yuzu::server::kServerBackgroundLeaderLock,
                      .epoch = *leader_epoch};
              },
              .four_eyes_refusal = [this](const std::string& plugin, const std::string& action)
                  -> std::optional<yuzu::server::detail::DispatchDenialReason> {
                  return four_eyes_hook ? four_eyes_hook(plugin, action) : std::nullopt;
              },
              .should_stop = [this] { return should_stop_hook && should_stop_hook(); },
              .now_epoch_fn = [this]() -> std::int64_t {
                  if (now_hook)
                      return now_hook();
                  return std::chrono::duration_cast<std::chrono::seconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                      .count();
              },
          }) {
        INFO("[schedrunner instr] fixture status (blank == database came up OK): "
             << instr_db.error());
        REQUIRE(instr_db.available());
        tracker.create_tables();
        approvals.create_tables();
        exec_sql(std::string("INSERT INTO leader_elector.leader_state (lock_key, "
                             "current_leader_epoch, holder_id) VALUES ('") +
                 yuzu::server::kServerBackgroundLeaderLock + "', " +
                 std::to_string(kHarnessLeaderEpoch) + ", 'harness')");

        InstructionDefinition d;
        d.id = "test.def";
        d.name = "test.def";
        d.version = "1.0.0";
        d.type = "question";
        d.plugin = "procs";
        d.action = "list";
        d.enabled = true;
        REQUIRE(is.create_definition(d).has_value());

        InstructionDefinition gated = d;
        gated.id = "test.gated";
        gated.name = "test.gated";
        gated.approval_mode = "always";
        REQUIRE(is.create_definition(gated).has_value());
    }

    // A schedule that is due NOW (next_execution_at forced into the past).
    std::string make_due(const std::string& def_id, const std::string& freq,
                         bool requires_approval = false,
                         const std::string& parameters_json = "",
                         const std::string& creator = "admin") {
        InstructionSchedule s;
        s.name = "sched-" + def_id + "-" + freq;
        s.definition_id = def_id;
        s.frequency_type = freq;
        s.interval_minutes = 60;
        s.scope_expression = "";
        s.requires_approval = requires_approval;
        s.enabled = true;
        s.created_by = creator;
        s.next_execution_at = 1; // long past — due immediately
        s.parameter_values = parameters_json;
        auto id = engine.create_schedule(s);
        REQUIRE(id.has_value());
        return *id;
    }

    InstructionSchedule get(const std::string& id) {
        for (const auto& s : engine.query_schedules())
            if (s.id == id)
                return s;
        FAIL("schedule not found: " + id);
        return {};
    }

    // Overwrite a schedule's stored parameter text with arbitrary text (bypassing create-time
    // canonicalisation).
    void set_stored_parameters(const std::string& id, const std::string& text) {
        yuzu::server::pg::PgConn conn{PQconnectdb(instr_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        const char* values[2] = {text.c_str(), id.c_str()};
        yuzu::server::pg::PgResult res{PQexecParams(
            conn.get(), "UPDATE schedule_engine.schedules SET parameter_values = $1 WHERE id = $2", 2,
            nullptr, values, nullptr, nullptr, 0)};
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    // Force an already-advanced schedule due again (a "next occurrence").
    // ScheduleEngine now lives in Postgres (instr_pool) — poke it via a
    // second raw connection, same as the interval-floor test below.
    void force_due(const std::string& id) {
        yuzu::server::pg::PgConn conn{PQconnectdb(instr_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        auto sql =
            "UPDATE schedule_engine.schedules SET next_execution_at = 1 WHERE id = '" + id + "'";
        yuzu::server::pg::PgResult res{PQexec(conn.get(), sql.c_str())};
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    // Run raw SQL on a second connection (fixtures that put rows at chosen stamps, and the
    // trigger that makes the retire UPDATE fail while every read still works).
    void exec_sql(const std::string& sql) {
        yuzu::server::pg::PgConn conn{PQconnectdb(instr_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult res{PQexec(conn.get(), sql.c_str())};
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    // #6096: occurrence N is due with a DISTINCT stamp, because the outbox key is
    // `schedule_id:next_execution_at` and force_due()'s constant 1 would collide.
    void force_due_at(const std::string& id, int64_t t) {
        exec_sql("UPDATE schedule_engine.schedules SET next_execution_at = " + std::to_string(t) +
                 " WHERE id = '" + id + "'");
    }
    // Skew fixtures: there is no clock-injection seam, so move the stamps in the tables.
    void set_submitted_at(const std::string& approval_id, int64_t v) {
        exec_sql("UPDATE approval_manager.approvals SET submitted_at = " + std::to_string(v) +
                 " WHERE id = '" + approval_id + "'");
    }
    void set_last_executed_at(const std::string& id, int64_t v) {
        exec_sql("UPDATE schedule_engine.schedules SET last_executed_at = " + std::to_string(v) +
                 " WHERE id = '" + id + "'");
    }
    // Make every UPDATE of consumed_at fail (reads keep working): a retire store failure.
    void block_retire() {
        exec_sql("CREATE FUNCTION approval_manager.test_block_retire() RETURNS trigger AS $$ "
                 "BEGIN RAISE EXCEPTION 'retire blocked'; END $$ LANGUAGE plpgsql;"
                 "CREATE TRIGGER test_block_retire BEFORE UPDATE OF consumed_at ON "
                 "approval_manager.approvals FOR EACH ROW EXECUTE FUNCTION "
                 "approval_manager.test_block_retire();");
    }
    void unblock_retire() {
        exec_sql("DROP TRIGGER test_block_retire ON approval_manager.approvals");
    }
    // Like block_retire(), but lets the ledger-spent settle through: fails every settle whose
    // consumed_by is not the `schedule:ledger-spent:` form (so the SECOND retire of a tick fails).
    void block_retire_except_ledger() {
        exec_sql("CREATE FUNCTION approval_manager.test_block_retire() RETURNS trigger AS $$ "
                 "BEGIN IF NEW.consumed_by NOT LIKE 'schedule:ledger-spent:%' THEN "
                 "RAISE EXCEPTION 'retire blocked'; END IF; RETURN NEW; END $$ LANGUAGE plpgsql;"
                 "CREATE TRIGGER test_block_retire BEFORE UPDATE OF consumed_at ON "
                 "approval_manager.approvals FOR EACH ROW EXECUTE FUNCTION "
                 "approval_manager.test_block_retire();");
    }
    // Make the schedule's advance (the UPDATE of last_executed_at) fail.
    void block_advance() {
        exec_sql("CREATE FUNCTION schedule_engine.test_block_advance() RETURNS trigger AS $$ "
                 "BEGIN RAISE EXCEPTION 'advance blocked'; END $$ LANGUAGE plpgsql;"
                 "CREATE TRIGGER test_block_advance BEFORE UPDATE OF last_executed_at ON "
                 "schedule_engine.schedules FOR EACH ROW EXECUTE FUNCTION "
                 "schedule_engine.test_block_advance();");
    }
    void unblock_advance() {
        exec_sql("DROP TRIGGER test_block_advance ON schedule_engine.schedules");
    }
    // The single pending ticket (REQUIREd) for the schedule's current ask.
    std::string only_pending() {
        auto pending = approvals.query({.status = "pending"});
        REQUIRE(pending.size() == 1);
        return pending[0].id;
    }
    int enqueue_count_for(const std::string& approval_id) const {
        int n = 0;
        for (const auto& e : enqueues)
            if (e.approval_id == approval_id)
                ++n;
        return n;
    }

    // Age an approval's review stamp by `seconds` (negative = into the future), directly in
    // the table: the sweep and liveness check run on database time, so a fixture row is the
    // only way to put a ticket at a chosen age.
    void age_review(const std::string& approval_id, int64_t seconds) {
        yuzu::server::pg::PgConn conn{PQconnectdb(instr_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        auto sql = "UPDATE approval_manager.approvals SET reviewed_at = reviewed_at - (" +
                   std::to_string(seconds) + ") WHERE id = '" + approval_id + "'";
        yuzu::server::pg::PgResult res{PQexec(conn.get(), sql.c_str())};
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }
};

} // namespace

TEST_CASE("ScheduleRunner: due interval schedule fires once and advances", "[schedule][runner][pg]") {
    Harness h;
    auto id = h.make_due("test.def", "interval");

    h.runner.tick();

    REQUIRE(h.enqueues.size() == 1);
    CHECK(h.enqueues[0].plugin == "procs");
    CHECK(h.enqueues[0].action == "list");
    REQUIRE_FALSE(h.enqueues[0].execution_id.empty());
    // #2500: a schedule carries no agent_ids, so an empty scope_expression is
    // how this path has always meant "the whole fleet" — by falling into the
    // dispatch sink's empty-means-everybody default, which that issue INVERTED
    // to reach nobody. The runner now names the broadcast explicitly. Without
    // this assertion the inversion would silently turn every scope-less
    // schedule into a no-op that still advances and still logs a fire, which is
    // the worst shape a regression here could take: unattended and quiet.
    CHECK(h.enqueues[0].scope == "__all__");
    // The enqueued request's principal must be the schedule's creator — never
    // a system/service identity. The delivery loop re-resolves the live
    // caller/authority from this at send time.
    CHECK(h.enqueues[0].principal == "admin");
    // #1398: a direct auto-mode fire carries no approval provenance — the
    // gate at the dispatch chokepoint relies on principal_is_admin alone for
    // a role-gated pair reached this way, never a fabricated ticket. An
    // empty approval_id is the WS-3 3.3 equivalent of the old
    // caller.approval_provenance == ApprovalProvenance::None check.
    CHECK(h.enqueues[0].approval_id.empty());

    // Tracked execution row is created at enqueue time (create-before-dispatch),
    // so it exists immediately and shows in the Executions history. WS-3 3.3:
    // the targeted count is set later, by the DELIVERY loop after the actual
    // send — this schedule-only test does not run delivery, so agents_targeted is
    // still 0 and the row is 'running' (queued, not yet delivered).
    auto exec = h.tracker.get_execution(h.enqueues[0].execution_id);
    REQUIRE(exec.has_value());
    CHECK(exec->definition_id == "test.def");
    CHECK(exec->dispatched_by == "admin");
    CHECK(exec->agents_targeted == 0);
    CHECK(exec->status == "running");

    // Advanced: next in the future, occurrence counted.
    auto s = h.get(id);
    CHECK(s.execution_count == 1);
    CHECK(s.next_execution_at > 1);

    // Not due any more — nothing else fires.
    h.runner.tick();
    CHECK(h.enqueues.size() == 1);
}

TEST_CASE("ScheduleRunner: 'once' schedule fires exactly once then disables",
          "[schedule][runner][pg]") {
    Harness h;
    auto id = h.make_due("test.def", "once");

    h.runner.tick();
    h.runner.tick();

    CHECK(h.enqueues.size() == 1);
    CHECK(h.get(id).next_execution_at == 0); // disabled-after-fire sentinel
}

TEST_CASE("ScheduleRunner: unknown definition skips the occurrence but advances",
          "[schedule][runner][pg]") {
    Harness h;
    auto id = h.make_due("no.such.def", "interval");

    h.runner.tick();

    CHECK(h.enqueues.empty());
    auto s = h.get(id);
    CHECK(s.next_execution_at > 1); // advanced — must not re-fire every tick
}

TEST_CASE("ScheduleRunner: InstructionStore DB error skips the occurrence WITHOUT advancing "
          "(retries next tick)",
          "[schedule][runner][pg]") {
    // Regression pin (gov Gate 3/6 sibling finding): a genuine InstructionStore DB error used
    // to advance_schedule() unconditionally, permanently consuming that occurrence on a
    // transient Postgres blip — the same class of bug PolicyEvaluator::dispatch_due's
    // throttle-restore fix closed, not originally applied here.
    yuzu::server::pg::PgPool broken_pool{{.conninfo = "=quohth4eeQu5 garbage =", .size = 1}};
    REQUIRE_FALSE(broken_pool.valid());
    InstructionStore broken_is{broken_pool};
    REQUIRE_FALSE(broken_is.is_open());

    Harness h(
        [](const std::string&, const std::string&, const std::string&,
          const std::unordered_map<std::string, std::string>&) { return true; }, nullptr,
        nullptr, &broken_is);
    auto id = h.make_due("test.def", "interval");

    h.runner.tick();

    CHECK(h.enqueues.empty());
    // NOT advanced — still due, so the next tick retries rather than losing the occurrence.
    CHECK(h.get(id).next_execution_at == 1);
}

TEST_CASE("ScheduleRunner: disabled definition skips the occurrence but advances",
          "[schedule][runner][pg]") {
    Harness h;
    InstructionDefinition d;
    d.id = "test.off";
    d.name = "test.off";
    d.version = "1.0.0";
    d.type = "question";
    d.plugin = "p";
    d.action = "a";
    d.enabled = false;
    REQUIRE(h.is.create_definition(d).has_value());
    auto id = h.make_due("test.off", "interval");

    h.runner.tick();

    CHECK(h.enqueues.empty());
    CHECK(h.get(id).next_execution_at > 1);
}

TEST_CASE("ScheduleRunner: a Degraded enqueue cancels the speculative execution row and leaves "
          "the schedule due (retries next tick)",
          "[schedule][runner][pg]") {
    // WS-3 3.3: replaces the former "zero agents reached" inline-dispatch
    // case — reach-counting no longer lives at this layer (the delivery
    // loop dispatches later). A Degraded enqueue is this layer's own
    // analogous failure: enqueue_occurrence() fails closed, so unlike the
    // old inline path (which still advanced on zero reach) the schedule
    // stays due and retries — the stable occurrence key keeps the retry
    // idempotent.
    Harness h;
    h.enqueue_result = OutboxEnqueueOutcome::Degraded;
    auto id = h.make_due("test.def", "interval");

    h.runner.tick();

    REQUIRE(h.enqueues.size() == 1);
    auto exec = h.tracker.get_execution(h.enqueues[0].execution_id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "cancelled");
    CHECK(h.get(id).next_execution_at == 1); // NOT advanced — stays due
}

TEST_CASE("ScheduleRunner: AlreadyEnqueued (idempotent re-fire) cancels the duplicate exec row "
          "and advances",
          "[schedule][runner][pg]") {
    // qa-2: the idempotent-re-fire branch (a crash-before-advance re-fire whose
    // occurrence already exists). The speculative exec row this fire created is a
    // duplicate the outbox discarded, so it must be cancelled, and the schedule
    // advances exactly as the first fire would have.
    Harness h;
    h.enqueue_result = OutboxEnqueueOutcome::AlreadyEnqueued;
    auto id = h.make_due("test.def", "interval");

    h.runner.tick();

    REQUIRE(h.enqueues.size() == 1);
    auto exec = h.tracker.get_execution(h.enqueues[0].execution_id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "cancelled");           // duplicate row cancelled
    CHECK(h.get(id).next_execution_at > 1);       // advanced (idempotent success)
}

TEST_CASE("ScheduleRunner: FencedOut (leadership lost) cancels the exec row and leaves the "
          "schedule due",
          "[schedule][runner][pg]") {
    // qa-2: the leadership-lost branch. The occurrence is left for the true
    // leader (no advance), and the speculative exec row is cancelled.
    Harness h;
    h.enqueue_result = OutboxEnqueueOutcome::FencedOut;
    auto id = h.make_due("test.def", "interval");

    h.runner.tick();

    REQUIRE(h.enqueues.size() == 1);
    auto exec = h.tracker.get_execution(h.enqueues[0].execution_id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "cancelled");
    CHECK(h.get(id).next_execution_at == 1); // NOT advanced — deferred to the true leader
}

TEST_CASE("ScheduleRunner: a throw from enqueue cancels the speculative exec row (qa-1 regression)",
          "[schedule][runner][pg]") {
    // qa-1: the former inline dispatch_tracked cancelled the exec row on a dispatch
    // throw; the enqueue rewrite must preserve that. tick()'s own catch advances
    // the schedule (fire-and-advance); enqueue_occurrence cancels the row first.
    Harness h;
    h.throw_on_enqueue = true;
    auto id = h.make_due("test.def", "interval");

    h.runner.tick(); // must not propagate — tick() contains per-schedule throws

    REQUIRE(h.enqueues.size() == 1);
    auto exec = h.tracker.get_execution(h.enqueues[0].execution_id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "cancelled");     // row cancelled, not orphaned at 'running'
    CHECK(h.get(id).next_execution_at > 1); // advanced by tick()'s catch (fire-and-advance)
}

TEST_CASE("ScheduleRunner: requires_approval submits one ticket and holds the occurrence",
          "[schedule][runner][approval][pg]") {
    Harness h;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);

    h.runner.tick();
    h.runner.tick(); // second tick must NOT stack a duplicate ask

    CHECK(h.enqueues.empty());
    auto pending = h.approvals.query({.status = "pending"});
    REQUIRE(pending.size() == 1);
    CHECK(pending[0].definition_id == "test.def");
    CHECK(pending[0].submitted_by == "admin");

    // Occurrence held: not advanced, still due.
    auto s = h.get(id);
    CHECK(s.execution_count == 0);
    CHECK(s.next_execution_at == 1);
}

TEST_CASE("ScheduleRunner: approving the ticket fires the held occurrence exactly once",
          "[schedule][runner][approval][pg]") {
    Harness h;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);

    h.runner.tick(); // submits
    auto pending = h.approvals.query({.status = "pending"});
    REQUIRE(pending.size() == 1);
    REQUIRE(h.approvals.approve(pending[0].id, "boss", "ok").has_value());

    h.runner.tick(); // fires

    REQUIRE(h.enqueues.size() == 1);
    CHECK(h.get(id).execution_count == 1);
    // #1398: firing on an approved ticket carries the ticket id as
    // approval_id (never empty) — the delivery loop stamps Ticket
    // provenance from it. This is the WS-3 3.3 equivalent of the old
    // caller.approval_provenance == ApprovalProvenance::Ticket check.
    CHECK(h.enqueues[0].approval_id == pending[0].id);

    // One-approval == one-run: force the next occurrence due — the spent
    // (still 'approved') ticket was retired (consumed_at) when its occurrence
    // settled, so the runner submits a FRESH ask instead of re-firing.
    h.force_due(id);
    h.runner.tick();

    CHECK(h.enqueues.size() == 1); // no second fire
    CHECK(h.approvals.query({.status = "pending"}).size() == 1);
}

// #6062 (pm3): a bound ticket is never schedule-fired. The runner matches approved tickets on
// (schedule_id, definition, scope) with no origin check, so the barrier is that a bound ticket is
// minted with an empty schedule id (submit_bound has no schedule-id parameter) and no schedule's id
// is empty. This is the behavioural half of that argument.
//
// The bound ticket is minted with the schedule's own creator, definition, scope AND target
// plugin/action, so `schedule_id` is the ONLY leg of the runner's match that differs. Without the
// matching target the runner would refuse it as stale review (approval_content_mismatch) whether
// or not the schedule_id comparison existed, and the test could not tell the two causes apart.
// The control section runs the same shape with the schedule's id and must fire, which proves the
// other legs do match.
TEST_CASE("ScheduleRunner: a bound ticket is never selected or fired (#6062)",
          "[schedule][runner][approval][pg][6062]") {
    Harness h;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);

    SECTION("a bound ticket matching every leg except schedule_id is not selected") {
        // The Harness definition resolves to procs.list (see its definition fixture).
        auto bound = h.approvals.submit_bound("test.def", "admin", "",
                                              ApprovalOrigin::kGuardianDeploy,
                                              BoundRequest{R"({"k":1})", {}}, "procs", "list");
        REQUIRE(bound.has_value());
        REQUIRE(h.approvals.approve(*bound, "boss", "ok").has_value());
        const auto row = h.approvals.get(*bound);
        REQUIRE(row.has_value());
        REQUIRE(row->schedule_id.empty());
        REQUIRE(row->target_plugin == "procs");
        REQUIRE(row->target_action == "list");

        h.runner.tick();

        CHECK(h.enqueues.empty()); // nothing fired under the bound approval
        CHECK(h.get(id).execution_count == 0);
        CHECK(h.get(id).next_execution_at == 1); // occurrence held, not advanced
        auto pending = h.approvals.query({.status = "pending"});
        REQUIRE(pending.size() == 1); // the runner raised its own ask
        CHECK(pending[0].id != *bound);
        CHECK(pending[0].schedule_id == id);
        auto after = h.approvals.get(*bound);
        REQUIRE(after.has_value());
        CHECK(after->status == "approved");
        CHECK(after->consumed_at == 0); // untouched, not retired by the runner
    }

    SECTION("control: the same shape carrying the schedule's id does fire") {
        auto unbound = h.approvals.submit("test.def", "admin", "", id, ApprovalOrigin::kSchedule,
                                          "procs", "list");
        REQUIRE(unbound.has_value());
        REQUIRE(h.approvals.approve(*unbound, "boss", "ok").has_value());

        h.runner.tick();

        REQUIRE(h.enqueues.size() == 1);
        CHECK(h.enqueues[0].approval_id == *unbound);
    }
}

// #6061 (governance SG-2): the runner retires a ticket via retire_schedule_tickets (before #6096,
// by advancing the schedule), never by consume_ticket(), so it did not see the 7-day lifetime
// consume enforces: an approved ticket older than the TTL fired unattended as the schedule's
// creator. The fire path now asks ApprovalManager::ticket_is_live (the consume CAS
// predicate, database time). No submit() sweep runs between the aging and the tick
// that fires, so only the liveness check can refuse it.
TEST_CASE("ScheduleRunner: an approved ticket past its lifetime does not fire; a fresh ask is "
          "raised instead (#6061)",
          "[schedule][runner][approval][pg][6061]") {
    Harness h;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);

    h.runner.tick(); // submits
    auto pending = h.approvals.query({.status = "pending"});
    REQUIRE(pending.size() == 1);
    const std::string stale_id = pending[0].id;
    REQUIRE(h.approvals.approve(stale_id, "boss", "ok").has_value());
    h.age_review(stale_id, kApprovalTicketTtlSeconds + 60);

    auto before = h.approvals.get(stale_id);
    REQUIRE(before);
    REQUIRE(before->status == "approved"); // not swept: the runner's own check must refuse it

    h.runner.tick();

    CHECK(h.enqueues.empty()); // nothing fired under the expired approval
    CHECK(h.get(id).execution_count == 0);
    CHECK(h.get(id).next_execution_at == 1); // occurrence held, not advanced
    auto fresh = h.approvals.query({.status = "pending"});
    REQUIRE(fresh.size() == 1); // a new ask replaced it
    CHECK(fresh[0].id != stale_id);
    auto stale_after = h.approvals.get(stale_id);
    REQUIRE(stale_after);
    CHECK(stale_after->consumed_at == 0);
}

TEST_CASE("ScheduleRunner: an approved ticket just inside its lifetime still fires (#6061)",
          "[schedule][runner][approval][pg][6061]") {
    Harness h;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);

    h.runner.tick(); // submits
    auto pending = h.approvals.query({.status = "pending"});
    REQUIRE(pending.size() == 1);
    REQUIRE(h.approvals.approve(pending[0].id, "boss", "ok").has_value());
    // 60s inside the window: off the inter-clock knife edge, still unambiguously live.
    h.age_review(pending[0].id, kApprovalTicketTtlSeconds - 60);

    h.runner.tick();

    REQUIRE(h.enqueues.size() == 1);
    CHECK(h.enqueues[0].approval_id == pending[0].id);
    CHECK(h.get(id).execution_count == 1);
}

TEST_CASE("ScheduleRunner: an approved ticket reviewed in the far future does not fire (#6061)",
          "[schedule][runner][approval][pg][6061]") {
    Harness h;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);

    h.runner.tick();
    auto pending = h.approvals.query({.status = "pending"});
    REQUIRE(pending.size() == 1);
    REQUIRE(h.approvals.approve(pending[0].id, "boss", "ok").has_value());
    h.age_review(pending[0].id, -10 * 365 * 24 * 3600); // reviewed ten years from now

    h.runner.tick();

    CHECK(h.enqueues.empty());
    CHECK(h.get(id).execution_count == 0);
}

// #1398 hardening (governance Gate 4 unhappy-path CRITICAL finding): a
// ticket is minted for the definition's CONTENT at submit time, but
// `fire()` re-fetches the definition fresh every tick and previously
// matched a ticket by `(definition_id, scope_expression, schedule_id)`
// alone — so a definition mutated between ticket-approval and the next
// tick would fire under review that was never given for the NEW content.
// Concrete exploit this closes: a seeded non-admin role (e.g. Operator,
// which holds InstructionDefinition:Write + Schedule:Write + Execution:
// Execute) gets a benign action approved, then mutates the SAME
// definition to point at `script_exec.bash` (also `Execution:Execute`,
// also gated) before the next tick — without this fix, the stale ticket
// would silently cover the swapped, unreviewed action.
TEST_CASE("ScheduleRunner: a definition mutated AFTER ticket approval does not fire under "
          "the stale ticket (#1398 content-swap hardening)",
          "[schedule][runner][approval][1398]") {
    Harness h;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);

    h.runner.tick(); // submits a ticket for procs.list (test.def's content)
    auto pending = h.approvals.query({.status = "pending"});
    REQUIRE(pending.size() == 1);
    REQUIRE(h.approvals.approve(pending[0].id, "boss", "ok").has_value());

    // Mutate the definition's plugin/action AFTER approval, BEFORE the next
    // tick — exactly the PUT /api/instructions/{id} write an operator with
    // only InstructionDefinition:Write can perform.
    auto def_result = h.is.get_definition("test.def");
    REQUIRE(def_result.has_value());
    REQUIRE(def_result->has_value());
    InstructionDefinition mutated = **def_result;
    mutated.plugin = "script_exec";
    mutated.action = "bash";
    REQUIRE(h.is.update_definition(mutated).has_value());

    h.runner.tick(); // must NOT fire the swapped action under the old ticket

    CHECK(h.enqueues.empty()); // no enqueue happened at all — the swap was refused
    // A fresh ticket for the NEW content is submitted and held, distinct
    // from the original (now permanently stale — target mismatched) approved
    // one. Two separate fields (not a concatenated string, #1398
    // security-guardian re-review) so a definition whose plugin/action
    // happen to concatenate to the same string as another pair still can't
    // collide here — asserted independently.
    auto still_pending = h.approvals.query({.status = "pending"});
    REQUIRE(still_pending.size() == 1);
    CHECK(still_pending[0].target_plugin == "script_exec");
    CHECK(still_pending[0].target_action == "bash");
    auto approved_now = h.approvals.query({.status = "approved"});
    REQUIRE(approved_now.size() == 1);
    CHECK(approved_now[0].target_plugin == "procs"); // the stale, never-consumed ticket
    CHECK(approved_now[0].target_action == "list");
    CHECK(approved_now[0].consumed_at == 0); // never redeemed
}

TEST_CASE("ScheduleRunner: rejecting the ticket skips the occurrence and re-asks next time",
          "[schedule][runner][approval][pg]") {
    Harness h;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);

    h.runner.tick(); // submits
    auto pending = h.approvals.query({.status = "pending"});
    REQUIRE(pending.size() == 1);
    REQUIRE(h.approvals.reject(pending[0].id, "boss", "no").has_value());

    h.runner.tick(); // occurrence skipped + advanced

    CHECK(h.enqueues.empty());
    CHECK(h.get(id).next_execution_at > 1);

    // Next occurrence: the rejected ticket was retired when it skipped; a fresh ask goes out.
    h.force_due(id);
    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.approvals.query({.status = "pending"}).size() == 1);
}

TEST_CASE("ScheduleRunner: definition approval_mode gates even without the schedule flag",
          "[schedule][runner][approval][pg]") {
    Harness h;
    h.make_due("test.gated", "interval", /*requires_approval=*/false);

    h.runner.tick();

    // approval_mode="always" must not be bypassed by a scheduled fire.
    CHECK(h.enqueues.empty());
    CHECK(h.approvals.query({.status = "pending"}).size() == 1);
}

TEST_CASE("ScheduleRunner: two schedules sharing (creator,definition,scope) get independent "
          "approval tickets — one approval fires only its own schedule (M-02, #1806)",
          "[schedule][runner][approval][m02][pg]") {
    Harness h;
    // Both due, both reference the same gated definition, both default to
    // the same scope_expression ("") and created_by ("admin") — exactly the
    // (submitted_by, definition_id, scope_expression) tuple M-02 found was
    // used to match an approval BEFORE schedule_id existed.
    auto id_a = h.make_due("test.gated", "interval");
    auto id_b = h.make_due("test.gated", "interval");

    h.runner.tick(); // both hold; each submits its OWN ticket, no dedup collapse

    CHECK(h.enqueues.empty());
    auto pending = h.approvals.query({.status = "pending"});
    REQUIRE(pending.size() == 2); // two tickets, not one shared ticket

    std::string pending_a_id, pending_b_id;
    for (const auto& a : pending) {
        if (a.schedule_id == id_a)
            pending_a_id = a.id;
        else if (a.schedule_id == id_b)
            pending_b_id = a.id;
    }
    REQUIRE_FALSE(pending_a_id.empty());
    REQUIRE_FALSE(pending_b_id.empty());

    // Approve ONLY schedule A's ticket.
    REQUIRE(h.approvals.approve(pending_a_id, "boss", "ok").has_value());

    h.runner.tick();

    // Exactly one fire, and it is A's — B must not be swept along just
    // because it shares (creator, definition, scope) with A.
    REQUIRE(h.enqueues.size() == 1);
    CHECK(h.get(id_a).execution_count == 1);
    CHECK(h.get(id_b).execution_count == 0);

    // B still holds its OWN untouched pending ticket — proves no cross-talk
    // (not merely "no double-fire"): B was never suppressed by A's ticket
    // and never had its own ticket consumed by A's approval.
    auto still_pending = h.approvals.query({.status = "pending"});
    REQUIRE(still_pending.size() == 1);
    CHECK(still_pending[0].id == pending_b_id);
    CHECK(still_pending[0].schedule_id == id_b);
}

// ---------------------------------------------------------------------------
// #6096: one approval == one run is a STATE transition (consumed_at, database time), not a
// comparison between a database-authored ticket stamp and the engine's process-clock
// last_executed_at. There is no clock-injection seam, so skew is simulated the way
// age_review() does it: by moving the stamps in the tables.
// ---------------------------------------------------------------------------

TEST_CASE("ScheduleRunner: one approval is exactly one run under clock skew between submit, "
          "fire and the next occurrence (#6096)",
          "[schedule][runner][approval][pg][6096]") {
    // A: the skew applied to the ticket's submitted_at between submit and fire. B: where the
    // schedule's last_executed_at sits relative to that ticket's stamp, before the fire (the
    // old rule refused a ticket with B >= 0 as 'spent') and again after it (the old rule re-fired
    // the spent ticket with B < 0).
    const int64_t submit_skew = GENERATE(as<int64_t>{}, -3600, -5, 5, 3600);
    const int64_t le_skew = GENERATE(as<int64_t>{}, -3600, -5, 5, 3600);
    CAPTURE(submit_skew, le_skew);

    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);

    h.runner.tick(); // submits P1
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());

    // Skew between submit and fire.
    const int64_t stamp1 = h.approvals.get(p1)->submitted_at + submit_skew;
    h.set_submitted_at(p1, stamp1);
    h.set_last_executed_at(id, stamp1 + le_skew);

    h.runner.tick(); // must fire P1 exactly once whatever the stamps say
    REQUIRE(h.enqueues.size() == 1);
    CHECK(h.enqueues[0].approval_id == p1);
    CHECK(h.outbox_rows.size() == 1);
    CHECK(h.get(id).execution_count == 1);
    auto spent = h.approvals.get(p1);
    REQUIRE(spent.has_value());
    CHECK(spent->consumed_at != 0);          // retired by the fire
    CHECK(spent->consumed_by == "schedule:" + id + ":1");

    // Skew after the fire, in the direction that made the old rule re-fire the spent ticket
    // (schedule 'behind' the ticket) and in the direction that did not.
    h.set_last_executed_at(id, stamp1 - 3600);
    int64_t next_due = 10;
    for (int occ = 2; occ <= 3; ++occ, next_due += 10) {
        h.force_due_at(id, next_due);
        for (int i = 0; i < 3; ++i)
            h.runner.tick(); // the spent ticket is never selected again; one fresh ask only
        CHECK(h.enqueue_count_for(p1) == 1);
        CHECK(h.outbox_rows.size() == static_cast<std::size_t>(occ - 1));
        const std::string pn = h.only_pending();
        REQUIRE(h.approvals.approve(pn, "boss", "ok").has_value());
        h.set_submitted_at(pn, h.approvals.get(pn)->submitted_at + submit_skew);
        h.set_last_executed_at(id, h.approvals.get(pn)->submitted_at + le_skew);
        h.runner.tick();
        CHECK(h.enqueue_count_for(pn) == 1);
        CHECK(h.outbox_rows.size() == static_cast<std::size_t>(occ));
        CHECK(h.approvals.get(pn)->consumed_at != 0);
    }
    // Exactly one run per approval, across all three occurrences.
    std::map<std::string, int> per_approval;
    for (const auto& e : h.enqueues)
        ++per_approval[e.approval_id];
    CHECK(per_approval.size() == 3);
    for (const auto& [approval, n] : per_approval) {
        CAPTURE(approval);
        CHECK(n == 1);
    }
}

TEST_CASE("ScheduleRunner: a rejected ticket skips exactly one occurrence and is then retired "
          "(#6096)",
          "[schedule][runner][approval][pg][6096]") {
    const int64_t skew = GENERATE(as<int64_t>{}, -3600, 3600);
    CAPTURE(skew);
    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);

    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.reject(p1, "boss", "no").has_value());
    h.runner.tick(); // occurrence skipped and advanced; the rejected ticket is retired
    CHECK(h.enqueues.empty());
    CHECK(h.get(id).next_execution_at > 1);
    auto rejected = h.approvals.get(p1);
    REQUIRE(rejected.has_value());
    CHECK(rejected->status == "rejected");
    CHECK(rejected->consumed_at != 0);

    // Skew the retired ticket and the schedule so the old clock rule would treat the rejection
    // as current for the NEXT occurrence too (skipping it a second time).
    h.set_submitted_at(p1, rejected->submitted_at + skew);
    h.set_last_executed_at(id, rejected->submitted_at + skew - 3600);
    h.force_due_at(id, 10);
    h.runner.tick();
    CHECK(h.enqueues.empty());
    const std::string p2 = h.only_pending(); // a fresh ask, not a second skip
    REQUIRE(h.approvals.approve(p2, "boss", "ok").has_value());
    h.runner.tick();
    REQUIRE(h.enqueues.size() == 1);
    CHECK(h.enqueues[0].approval_id == p2);
}

TEST_CASE("ScheduleRunner: a crash between the enqueue and the retire replays to one run "
          "(#6096)",
          "[schedule][runner][approval][pg][6096]") {
    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());

    // State left by a process that enqueued and died before retiring/advancing: the outbox
    // already holds the occurrence, the ticket is unretired and the schedule not advanced.
    h.outbox_rows[id + ":1"] = p1;

    h.runner.tick();
    CHECK(h.outbox_rows.size() == 1); // AlreadyEnqueued: no second row
    CHECK(h.approvals.get(p1)->consumed_at != 0); // retired by the replay
    CHECK(h.get(id).execution_count == 1);         // and advanced
    CHECK(h.get(id).next_execution_at > 1);

    h.force_due_at(id, 10);
    h.runner.tick();
    CHECK(h.outbox_rows.size() == 1); // the retired ticket does not fire the next occurrence
    CHECK(h.approvals.query({.status = "pending"}).size() == 1);
}

TEST_CASE("ScheduleRunner: a retire store failure holds the occurrence and the retry retires "
          "without a second run (#6096)",
          "[schedule][runner][approval][pg][6096]") {
    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());

    h.block_retire();
    h.runner.tick();
    h.runner.tick();
    CHECK(h.outbox_rows.size() == 1);            // enqueued once, replayed as AlreadyEnqueued
    CHECK(h.get(id).execution_count == 0);       // held: not advanced
    CHECK(h.get(id).next_execution_at == 1);
    CHECK(h.approvals.get(p1)->consumed_at == 0); // still unretired

    h.unblock_retire();
    h.runner.tick();
    CHECK(h.outbox_rows.size() == 1);             // still exactly one run
    CHECK(h.approvals.get(p1)->consumed_at != 0);
    CHECK(h.get(id).execution_count == 1);
    CHECK(h.get(id).next_execution_at > 1);
}

TEST_CASE("ScheduleRunner: a failed enqueue leaves the approved ticket unretired so the fire is "
          "not lost (#6096)",
          "[schedule][runner][approval][pg][6096]") {
    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());

    for (auto failing : {OutboxEnqueueOutcome::Degraded, OutboxEnqueueOutcome::FencedOut}) {
        // model_outbox bypasses enqueue_result, so switch it off for the failing outcomes.
        h.model_outbox = false;
        h.enqueue_result = failing;
        h.runner.tick();
        CHECK(h.approvals.get(p1)->consumed_at == 0); // spending it here would lose the fire
        CHECK(h.get(id).execution_count == 0);
        CHECK(h.get(id).next_execution_at == 1);
    }

    h.model_outbox = true; // the store recovers
    h.runner.tick();
    CHECK(h.outbox_rows.size() == 1);
    CHECK(h.approvals.get(p1)->consumed_at != 0);
    CHECK(h.get(id).execution_count == 1);
}

TEST_CASE("ScheduleRunner: a retire failure on a rejected ticket holds the occurrence (#6096)",
          "[schedule][runner][approval][pg][6096]") {
    Harness h;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.reject(p1, "boss", "no").has_value());

    h.block_retire();
    h.runner.tick();
    CHECK(h.get(id).next_execution_at == 1); // held, not advanced
    CHECK(h.approvals.get(p1)->consumed_at == 0);

    h.unblock_retire();
    h.runner.tick();
    CHECK(h.get(id).next_execution_at > 1);
    CHECK(h.approvals.get(p1)->consumed_at != 0);
    CHECK(h.enqueues.empty());
}

// #6096: a ticket the runner skipped for a target mismatch must be settled with the one that
// fires, or it could fire a LATER occurrence once the definition is reverted.
TEST_CASE("ScheduleRunner: a mismatch-skipped approved ticket does not fire after the "
          "definition is reverted (#6096)",
          "[schedule][runner][approval][pg][6096]") {
    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);

    h.runner.tick();
    const std::string p1 = h.only_pending(); // reviewed for procs.list
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());

    // Occurrence 1: the definition now points elsewhere, so p1 is skipped (mismatch) and a
    // fresh ask p2 is raised for the new content; approve and fire it.
    auto def = h.is.get_definition("test.def");
    REQUIRE((def.has_value() && def->has_value()));
    InstructionDefinition mutated = **def;
    mutated.plugin = "script_exec";
    mutated.action = "bash";
    REQUIRE(h.is.update_definition(mutated).has_value());
    h.runner.tick();
    const std::string p2 = h.only_pending();
    REQUIRE(h.approvals.approve(p2, "boss", "ok").has_value());
    h.runner.tick();
    REQUIRE(h.enqueues.size() == 1);
    CHECK(h.enqueues[0].approval_id == p2);
    // Firing settled the schedule's other unsettled approved ticket too.
    CHECK(h.approvals.get(p1)->consumed_at != 0);
    CHECK(h.approvals.get(p2)->consumed_at != 0);

    // Revert the definition and run the next occurrence: the old approval must NOT fire.
    mutated.plugin = "procs";
    mutated.action = "list";
    REQUIRE(h.is.update_definition(mutated).has_value());
    h.force_due_at(id, 10);
    h.runner.tick();
    CHECK(h.enqueues.size() == 1);
    CHECK(h.outbox_rows.size() == 1);
    (void)h.only_pending(); // a fresh ask instead
}

// #2760: a settled (consumed) ticket never fires, whatever its other fields say.
TEST_CASE("ScheduleRunner: a consumed approved ticket never fires (#2760, #6096)",
          "[schedule][runner][approval][pg][6096]") {
    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    REQUIRE(h.approvals.retire_schedule_tickets(id, id + ":1", {p1}).value() == 1);

    h.runner.tick();
    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.get(id).next_execution_at == 1); // held on a fresh ask
    CHECK(h.only_pending() != p1);
}

// #6096: retire succeeded but the schedule's advance failed. The occurrence is already in the
// outbox, so the next tick advances WITHOUT raising a fresh ask (the stuck-ask fix); the burnt
// ticket is simply spent, and the outbox key prevents a double run.
TEST_CASE("ScheduleRunner: retire ok but advance failing runs once and advances without a "
          "fresh ask (#6096)",
          "[schedule][runner][approval][pg][6096]") {
    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());

    h.block_advance();
    h.runner.tick(); // enqueued, retired, advance failed: still due at the same occurrence
    CHECK(h.outbox_rows.size() == 1);
    CHECK(h.approvals.get(p1)->consumed_at != 0);
    CHECK(h.get(id).next_execution_at == 1);

    h.runner.tick(); // advance still failing: no fresh ask, no second run
    CHECK(h.outbox_rows.size() == 1);
    CHECK(h.approvals.query({.status = "pending"}).empty());
    CHECK(h.get(id).next_execution_at == 1);

    h.unblock_advance();
    h.runner.tick(); // the occurrence is already in the outbox: advance, nothing else
    CHECK(h.outbox_rows.size() == 1);
    CHECK(h.enqueues.size() == 1);
    CHECK(h.approvals.query({.status = "pending"}).empty());
    CHECK(h.get(id).next_execution_at > 1);
}

// #6096 outbox guard: a ticket the outbox shows was used by an EARLIER occurrence is never
// fired, whatever consumed_at says (an old-binary leader fired it without settling it). It is
// settled on the FIRST tick it is seen (marker "ledger-spent:"), so it neither lingers nor
// costs a ledger read and a log line on every later tick.
TEST_CASE("ScheduleRunner: an approved ticket already used by an earlier occurrence is settled "
          "once, never fired (#6096)",
          "[schedule][runner][approval][pg][6096]") {
    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    h.outbox_rows["earlier:occurrence"] = p1; // spent by another occurrence, consumed_at still 0

    h.runner.tick();
    CHECK(h.enqueues.empty()); // not fired
    CHECK(h.outbox_rows.size() == 1);
    CHECK(h.get(id).next_execution_at == 1);
    auto spent = h.approvals.get(p1);
    REQUIRE(spent.has_value());
    CHECK(spent->consumed_at != 0); // settled on the first tick
    CHECK(spent->consumed_by == "schedule:ledger-spent:" + id + ":1");
    const std::string p2 = h.only_pending(); // a fresh ask, raised once
    CHECK(p2 != p1);
    const int reads_after_first = h.ledger_calls[p1];
    CHECK(reads_after_first >= 1);

    h.runner.tick();
    h.runner.tick();
    CHECK(h.ledger_calls[p1] == reads_after_first); // not re-queried on later ticks
    CHECK(h.approvals.query({.status = "pending"}).size() == 1); // still the one ask

    REQUIRE(h.approvals.approve(p2, "boss", "ok").has_value());
    h.runner.tick();
    REQUIRE(h.enqueues.size() == 1);
    CHECK(h.enqueues[0].approval_id == p2);
    CHECK(h.approvals.get(p2)->consumed_at != 0);
}

// The ledger-settle retire failing holds the occurrence: no fresh ask, no advance.
TEST_CASE("ScheduleRunner: a failed ledger-spent settle holds the occurrence (#6096)",
          "[schedule][runner][approval][pg][6096]") {
    yuzu::MetricsRegistry metrics;
    Harness h([](const std::string&, const std::string&, const std::string&,
          const std::unordered_map<std::string, std::string>&) { return true; },
              nullptr, &metrics);
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    h.outbox_rows["earlier:occurrence"] = p1;

    h.block_retire();
    const double before = metrics.counter("yuzu_schedule_fire_failures_total").value();
    h.runner.tick();
    CHECK(metrics.counter("yuzu_schedule_fire_failures_total").value() == before + 1.0);
    CHECK(h.enqueues.empty());
    CHECK(h.get(id).next_execution_at == 1);
    CHECK(h.approvals.query({.status = "pending"}).empty()); // no fresh ask while it holds
    CHECK(h.approvals.get(p1)->consumed_at == 0);

    h.unblock_retire();
    h.runner.tick();
    CHECK(h.approvals.get(p1)->consumed_at != 0);
    (void)h.only_pending();
}

// A ledger error on a SECOND candidate still holds (the first candidate was fine).
TEST_CASE("ScheduleRunner: a ledger error on a second candidate holds (#6096)",
          "[schedule][runner][approval][pg][6096]") {
    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    // A second approved ticket for the same schedule. Whichever the list returns second must
    // still be read, and its failure holds the whole occurrence.
    auto p2 = h.approvals.submit("test.def", "admin", "", id, ApprovalOrigin::kSchedule, "procs",
                                 "list");
    REQUIRE(p2.has_value());
    REQUIRE(h.approvals.approve(*p2, "boss", "ok").has_value());
    h.outbox_rows["earlier:occurrence"] = p1; // p1 is spent; p2 is the fireable candidate
    h.outbox_error_ids.insert(*p2);
    // Make p1 the NEWER ticket so it is read first and p2 is genuinely the second candidate.
    h.set_submitted_at(p1, h.approvals.get(*p2)->submitted_at + 100);

    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.get(id).next_execution_at == 1);
    // Both candidates were really read, the error held without a fresh ask, and the spent
    // ticket read first was NOT settled (the hold returns before the ledger settle).
    CHECK(h.ledger_calls[p1] >= 1);
    CHECK(h.ledger_calls[*p2] >= 1);
    CHECK(h.approvals.query({.status = "pending"}).empty());
    CHECK(h.approvals.get(p1)->consumed_at == 0);
}

// A4: the occurrence key is already in the outbox and nothing is eligible. The observed tickets
// are settled BEFORE the advance, and a failure to read the outbox or to settle holds.
TEST_CASE("ScheduleRunner: an unreadable outbox on the already-ran check holds and is counted "
          "(#6096)",
          "[schedule][runner][approval][pg][6096]") {
    yuzu::MetricsRegistry metrics;
    Harness h([](const std::string&, const std::string&, const std::string&,
          const std::unordered_map<std::string, std::string>&) { return true; },
              nullptr, &metrics);
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    (void)h.only_pending(); // the ask exists; no approved ticket yet

    h.outbox_exists_error = true;
    const double before = metrics.counter("yuzu_schedule_fire_failures_total").value();
    h.runner.tick();
    CHECK(h.exists_calls >= 2);
    CHECK(metrics.counter("yuzu_schedule_fire_failures_total").value() == before + 1.0);
    CHECK(h.get(id).next_execution_at == 1);                  // held
    CHECK(h.approvals.query({.status = "pending"}).size() == 1); // no second ask
}

TEST_CASE("ScheduleRunner: the already-ran branch settles observed tickets before it advances, "
          "and a settle failure holds (#6096)",
          "[schedule][runner][approval][pg][6096]") {
    yuzu::MetricsRegistry metrics;
    Harness h([](const std::string&, const std::string&, const std::string&,
          const std::unordered_map<std::string, std::string>&) { return true; },
              nullptr, &metrics);
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    h.age_review(p1, kApprovalTicketTtlSeconds + 60); // observed, but not live: never eligible
    h.outbox_rows[id + ":1"] = ""; // this occurrence already ran (a direct fire has no ticket)

    h.block_retire();
    const double before = metrics.counter("yuzu_schedule_fire_failures_total").value();
    h.runner.tick(); // A4 reached; the settle fails, so the occurrence is held
    CHECK(metrics.counter("yuzu_schedule_fire_failures_total").value() == before + 1.0);
    CHECK(h.get(id).next_execution_at == 1);
    CHECK(h.approvals.get(p1)->consumed_at == 0);

    h.unblock_retire();
    h.runner.tick();
    CHECK(h.approvals.get(p1)->consumed_at != 0); // settled BEFORE the advance
    CHECK(h.approvals.get(p1)->consumed_by == "schedule:" + id + ":1");
    CHECK(h.get(id).next_execution_at > 1);
    CHECK(h.enqueues.empty());
    CHECK(h.approvals.query({.status = "pending"}).empty()); // no fresh ask
}

// T1: a ledger-spent ticket and a live fireable one in the same snapshot. The live one fires, and
// BOTH are settled by the single settle after the enqueue (the spent one is not settled
// separately, because the fire returns first).
TEST_CASE("ScheduleRunner: a spent ticket and a fireable one in one tick settle together "
          "(#6096)",
          "[schedule][runner][approval][pg][6096]") {
    const bool spent_read_first = GENERATE(true, false);
    CAPTURE(spent_read_first);
    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    auto p2 = h.approvals.submit("test.def", "admin", "", id, ApprovalOrigin::kSchedule, "procs",
                                 "list");
    REQUIRE(p2.has_value());
    REQUIRE(h.approvals.approve(*p2, "boss", "ok").has_value());
    h.outbox_rows["earlier:occurrence"] = p1; // p1 was used by an earlier occurrence
    const int64_t base = h.approvals.get(*p2)->submitted_at;
    h.set_submitted_at(p1, spent_read_first ? base + 100 : base - 100);

    h.runner.tick();
    REQUIRE(h.enqueues.size() == 1);
    CHECK(h.enqueues[0].approval_id == *p2);
    CHECK(h.outbox_rows.size() == 2);
    for (const std::string& t : {p1, *p2}) {
        auto row = h.approvals.get(t);
        REQUIRE(row.has_value());
        CHECK(row->consumed_at != 0);
        CHECK(row->consumed_by == "schedule:" + id + ":1"); // one settle, no ledger-spent marker
    }
    CHECK(h.get(id).next_execution_at > 1);
}

// T2: the ledger settle succeeds, then the A4 settle fails and holds. The spent ticket stays
// settled (with its marker) and is not read again; the next tick converges once the block lifts.
TEST_CASE("ScheduleRunner: ledger settle ok then an A4 settle failure holds and converges "
          "(#6096)",
          "[schedule][runner][approval][pg][6096]") {
    yuzu::MetricsRegistry metrics;
    Harness h([](const std::string&, const std::string&, const std::string&,
          const std::unordered_map<std::string, std::string>&) { return true; },
              nullptr, &metrics);
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    // An unrelated approved ticket that is observed but never eligible (past its lifetime).
    auto p3 = h.approvals.submit("test.def", "admin", "", id, ApprovalOrigin::kSchedule, "procs",
                                 "list");
    REQUIRE(p3.has_value());
    REQUIRE(h.approvals.approve(*p3, "boss", "ok").has_value());
    h.age_review(*p3, kApprovalTicketTtlSeconds + 60);
    h.outbox_rows["earlier:occurrence"] = p1; // p1 is ledger-spent
    h.outbox_rows[id + ":1"] = "";            // this occurrence already ran: the A4 branch

    h.block_retire_except_ledger();
    const double before = metrics.counter("yuzu_schedule_fire_failures_total").value();
    h.runner.tick();
    CHECK(metrics.counter("yuzu_schedule_fire_failures_total").value() == before + 1.0);
    CHECK(h.get(id).next_execution_at == 1);                     // held
    auto spent = h.approvals.get(p1);
    REQUIRE(spent.has_value());
    CHECK(spent->consumed_at != 0);                              // the ledger settle went through
    CHECK(spent->consumed_by == "schedule:ledger-spent:" + id + ":1");
    CHECK(h.approvals.get(*p3)->consumed_at == 0);               // the A4 settle did not
    const int reads = h.ledger_calls[p1];

    h.runner.tick(); // still blocked: held again, and the settled ticket is not re-read
    CHECK(h.ledger_calls[p1] == reads);
    CHECK(h.get(id).next_execution_at == 1);

    h.unblock_retire();
    h.runner.tick();
    CHECK(h.get(id).next_execution_at > 1);                      // converged: advanced
    CHECK(h.approvals.get(*p3)->consumed_at != 0);
    CHECK(h.approvals.query({.status = "pending"}).empty());     // and no fresh ask
    CHECK(h.enqueues.empty());
}

// T4: the ledger-spent settle matches no row because a concurrent retire settled the ticket
// between the snapshot and the settle. 0 rows is success (the ticket IS settled), not a hold.
TEST_CASE("ScheduleRunner: a spent settle that finds the ticket already settled is a success "
          "(#6096)",
          "[schedule][runner][approval][pg][6096]") {
    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    h.outbox_rows["earlier:occurrence"] = p1;
    bool raced = false;
    h.on_ledger_read = [&](const std::string& approval_id) {
        if (approval_id != p1 || raced)
            return;
        raced = true; // the racer settles it once, after the snapshot was taken
        REQUIRE(h.approvals.retire_schedule_tickets(id, "racer:1", {p1}).value() == 1);
    };

    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.approvals.get(p1)->consumed_by == "schedule:racer:1"); // the racer's, untouched
    (void)h.only_pending(); // not held: the fresh ask was raised
}

// A rejected skip settles the observed approved tickets too, so a mismatch-skipped approval
// cannot outlive the skip and fire after the definition is reverted.
TEST_CASE("ScheduleRunner: a rejected skip also settles an observed approved ticket (#6096)",
          "[schedule][runner][approval][pg][6096]") {
    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());

    auto def = h.is.get_definition("test.def");
    REQUIRE((def.has_value() && def->has_value()));
    InstructionDefinition mutated = **def;
    mutated.plugin = "script_exec";
    mutated.action = "bash";
    REQUIRE(h.is.update_definition(mutated).has_value());
    h.runner.tick(); // p1 is a mismatch: a fresh ask p2 for the new content
    const std::string p2 = h.only_pending();
    REQUIRE(h.approvals.reject(p2, "boss", "no").has_value());

    h.runner.tick(); // the rejection skips the occurrence
    CHECK(h.enqueues.empty());
    CHECK(h.get(id).next_execution_at > 1);
    CHECK(h.approvals.get(p2)->consumed_at != 0);
    CHECK(h.approvals.get(p1)->consumed_at != 0); // the mismatch-skipped approval, too
    CHECK(h.approvals.get(p1)->status == "approved");
}

TEST_CASE("ScheduleRunner: an outbox row for THIS occurrence is the legitimate retry (#6096)",
          "[schedule][runner][approval][pg][6096]") {
    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    h.outbox_rows[id + ":1"] = p1; // enqueued by an earlier attempt of THIS occurrence

    h.runner.tick();
    CHECK(h.enqueues.size() == 1);        // enqueue was attempted again (AlreadyEnqueued)
    CHECK(h.outbox_rows.size() == 1);     // and added no row
    CHECK(h.approvals.get(p1)->consumed_at != 0);
    CHECK(h.get(id).next_execution_at > 1);
}

TEST_CASE("ScheduleRunner: an unreadable outbox ledger holds the occurrence (#6096)",
          "[schedule][runner][approval][pg][6096]") {
    const bool throws = GENERATE(false, true);
    CAPTURE(throws);
    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());

    (throws ? h.outbox_read_throws : h.outbox_read_error) = true;
    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.get(id).next_execution_at == 1);                      // held
    CHECK(h.approvals.query({.status = "pending"}).empty());      // no fresh ask either
    CHECK(h.approvals.get(p1)->consumed_at == 0);

    h.outbox_read_error = false;
    h.outbox_read_throws = false;
    h.runner.tick();
    REQUIRE(h.enqueues.size() == 1);
    CHECK(h.enqueues[0].approval_id == p1);
}

// An unwired ledger is not an empty one: an approval-gated schedule holds.
TEST_CASE("ScheduleRunner: an unwired outbox ledger holds an approval-gated occurrence (#6096)",
          "[schedule][runner][approval][pg][6096]") {
    Harness h;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());

    std::vector<EnqueueRecord> enqueues;
    ScheduleRunner bare(ScheduleRunner::Deps{
        .schedule_engine = &h.engine,
        .instruction_store = &h.is,
        .execution_tracker = &h.tracker,
        .approval_manager = &h.approvals,
        .enqueue_fn = [&](const yuzu::server::OutboxEnqueueRequest& req)
            -> yuzu::server::OutboxEnqueueOutcome {
            enqueues.push_back({req.occurrence_id, req.plugin, req.action, req.scope_expr,
                               req.execution_id, req.principal, req.approval_id, req.parameters});
            return yuzu::server::OutboxEnqueueOutcome::Enqueued;
        },
        .arming_check = [](const std::string&, const std::string&, const std::string&,
          const std::unordered_map<std::string, std::string>&) {
            return true;
        },
    });
    bare.tick();
    CHECK(enqueues.empty());
    CHECK(h.get(id).next_execution_at == 1);
    CHECK(h.approvals.get(p1)->consumed_at == 0);
}

// The compound that motivated the guard: enqueue ok, retire fails, the schedule then ADVANCES
// through a skip branch (disabled definition), and the next occurrence must not reuse the ticket.
TEST_CASE("ScheduleRunner: a skip-advance past a failed retire cannot let the ticket fire later "
          "(#6096)",
          "[schedule][runner][approval][pg][6096]") {
    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string a = h.only_pending();
    REQUIRE(h.approvals.approve(a, "boss", "ok").has_value());

    h.block_retire();
    h.runner.tick(); // enqueue N with ticket a, retire fails: held
    REQUIRE(h.outbox_rows.size() == 1);
    CHECK(h.approvals.get(a)->consumed_at == 0);
    CHECK(h.get(id).next_execution_at == 1);

    // The definition is disabled: the next tick takes the skip branch and advances.
    auto def = h.is.get_definition("test.def");
    REQUIRE((def.has_value() && def->has_value()));
    InstructionDefinition d = **def;
    d.enabled = false;
    REQUIRE(h.is.update_definition(d).has_value());
    h.runner.tick();
    CHECK(h.get(id).next_execution_at > 1); // advanced past the unsettled ticket

    d.enabled = true;
    REQUIRE(h.is.update_definition(d).has_value());
    h.unblock_retire();
    h.force_due_at(id, 10); // occurrence N+1
    h.runner.tick();
    CHECK(h.enqueues.size() == 1);    // the ticket did NOT fire again
    CHECK(h.outbox_rows.size() == 1);
    (void)h.only_pending();           // a fresh ask instead
}

// The retire is scoped to the ids the runner OBSERVED: a ticket approved after the snapshot
// (here, inside the enqueue call) is not settled by an occurrence that never saw it.
TEST_CASE("ScheduleRunner: a ticket approved after the snapshot is not settled by this "
          "occurrence (#6096)",
          "[schedule][runner][approval][pg][6096]") {
    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    // A second ask for the same schedule that is still pending when the tick snapshots.
    auto p2 = h.approvals.submit("test.def", "admin", "", id, ApprovalOrigin::kSchedule, "procs",
                                 "list");
    REQUIRE(p2.has_value());
    h.on_enqueue_hook = [&] {
        h.on_enqueue_hook = nullptr;
        REQUIRE(h.approvals.approve(*p2, "boss", "ok").has_value());
    };

    h.runner.tick();
    REQUIRE(h.enqueues.size() == 1);
    CHECK(h.enqueues[0].approval_id == p1);
    CHECK(h.approvals.get(p1)->consumed_at != 0);
    CHECK(h.approvals.get(*p2)->status == "approved");
    CHECK(h.approvals.get(*p2)->consumed_at == 0); // never observed, never settled
}

// A ticket whose status is 'expired' is never eligible, however its other fields look.
TEST_CASE("ScheduleRunner: an expired-status ticket never fires (#6096)",
          "[schedule][runner][approval][pg][6096]") {
    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    h.exec_sql("UPDATE approval_manager.approvals SET status = 'expired' WHERE id = '" + p1 + "'");
    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.get(id).next_execution_at == 1);
    CHECK(h.only_pending() != p1); // a fresh ask
}

// The rejected path records what settled the skipped occurrence.
TEST_CASE("ScheduleRunner: a rejected skip records the occurrence key as the settler (#6096)",
          "[schedule][runner][approval][pg][6096]") {
    Harness h;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.reject(p1, "boss", "no").has_value());
    h.runner.tick();
    auto row = h.approvals.get(p1);
    REQUIRE(row.has_value());
    CHECK(row->status == "rejected");
    CHECK(row->consumed_at != 0);
    CHECK(row->consumed_by == "schedule:" + id + ":1");
}

// #6096: nothing in the decision reads the schedule's created_at / last_executed_at.
TEST_CASE("ScheduleRunner: schedule stamps far in the past or future still give one run per "
          "approval (#6096)",
          "[schedule][runner][approval][pg][6096]") {
    const int64_t stamp = GENERATE(as<int64_t>{}, 1, 4'102'444'800); // 1970 and 2100
    CAPTURE(stamp);
    Harness h;
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.exec_sql("UPDATE schedule_engine.schedules SET created_at = " + std::to_string(stamp) +
               " WHERE id = '" + id + "'");
    h.set_last_executed_at(id, stamp);

    int64_t next_due = 1;
    for (int occ = 1; occ <= 3; ++occ, next_due += 10) {
        if (occ > 1)
            h.force_due_at(id, next_due);
        h.set_last_executed_at(id, stamp);
        h.runner.tick();
        const std::string p = h.only_pending();
        REQUIRE(h.approvals.approve(p, "boss", "ok").has_value());
        h.set_last_executed_at(id, stamp);
        h.runner.tick();
        h.runner.tick();
        CHECK(h.enqueue_count_for(p) == 1);
        CHECK(h.outbox_rows.size() == static_cast<std::size_t>(occ));
    }
}

TEST_CASE("ScheduleEngine: interval floor rejected at create, clamped on legacy advance",
          "[schedule][runner][pg]") {
    Harness h;

    // Create-time floor.
    InstructionSchedule bad;
    bad.name = "bad";
    bad.definition_id = "test.def";
    bad.frequency_type = "interval";
    bad.interval_minutes = 0;
    auto rejected = h.engine.create_schedule(bad);
    REQUIRE_FALSE(rejected.has_value());

    // Legacy row (predates the floor): clamp on advance so it cannot land
    // next_execution_at <= now and re-fire every tick. ScheduleEngine now
    // lives in Postgres (instr_pool) — poke it via a second raw connection.
    auto id = h.make_due("test.def", "interval");
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.instr_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        auto sql = "UPDATE schedule_engine.schedules SET interval_minutes = 0 WHERE id = '" +
                  id + "'";
        yuzu::server::pg::PgResult res{PQexec(conn.get(), sql.c_str())};
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    h.runner.tick();

    REQUIRE(h.enqueues.size() == 1);
    auto s = h.get(id);
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch())
                   .count();
    CHECK(s.next_execution_at > now); // clamped forward, not re-armed at now
}

// ── PR1.5a: typed schedule parameters ───────────────────────────────────────

TEST_CASE("ScheduleRunner: a schedule's parameters round-trip to the enqueued request and "
          "exec.parameter_values",
          "[schedule][runner][params][pg]") {
    Harness h;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/false,
                         R"({"target":"prod","retries":3})");

    h.runner.tick();

    REQUIRE(h.enqueues.size() == 1);
    // Canonical (sorted-key) form reaches the enqueue request's parameters —
    // never empty, never the raw caller order.
    auto params = schedule_params_to_map(h.enqueues[0].params);
    CHECK(params.at("target") == "prod");
    CHECK(params.at("retries") == "3");

    auto exec = h.tracker.get_execution(h.enqueues[0].execution_id);
    REQUIRE(exec.has_value());
    // exec.parameter_values equals the stored canonical JSON — never the
    // literal "{}" that used to be hardcoded before this package.
    CHECK(exec->parameter_values == h.get(id).parameter_values);
    CHECK(exec->parameter_values != "{}");
    // The enqueued request carries the same canonical blob straight through.
    CHECK(h.enqueues[0].params == h.get(id).parameter_values);
}

TEST_CASE("ScheduleRunner: a schedule created with no parameters defaults to the canonical "
          "empty object and enqueues an empty parameter map",
          "[schedule][runner][params][pg]") {
    Harness h;
    auto id = h.make_due("test.def", "interval");

    CHECK(h.get(id).parameter_values == "{}");

    h.runner.tick();

    REQUIRE(h.enqueues.size() == 1);
    CHECK(h.enqueues[0].params == "{}");
    CHECK(schedule_params_to_map(h.enqueues[0].params).empty());
}

// ── D7 (PLAN-003): arming re-check on EVERY fire path ───────────────────────

TEST_CASE("ScheduleRunner: D7 a false arming_check blocks the auto (no-approval) fire path",
          "[schedule][runner][d7][pg]") {
    Harness h([](const std::string&, const std::string&, const std::string&,
          const std::unordered_map<std::string, std::string>&) { return false; });
    auto id = h.make_due("test.def", "interval");

    h.runner.tick();

    CHECK(h.enqueues.empty()); // enqueue_fn never reached
    CHECK(h.get(id).next_execution_at > 1); // advanced — must not spin
}

TEST_CASE("ScheduleRunner: an UNAVAILABLE arming answer (auth-store fault) HOLDS the schedule: "
          "it is not advanced, nothing is enqueued, and the next tick retries (WP06 F53)",
          "[schedule][runner][d7][pg]") {
    bool fault = true;
    Harness h([&](const std::string&, const std::string&, const std::string&,
                  const std::unordered_map<std::string, std::string>&)
                  -> std::expected<bool, std::string> {
        if (fault)
            return std::unexpected(std::string("auth store error"));
        return true;
    });
    std::int64_t clock = 1'000'000;
    h.now_hook = [&] { return clock; };
    auto id = h.make_due("test.def", "interval");
    const auto before = h.get(id).next_execution_at;

    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.get(id).next_execution_at == before); // NOT advanced: the occurrence is not lost

    fault = false; // the store recovers
    h.runner.tick();
    CHECK(h.enqueues.empty()); // still inside the 90 s hold: not asked again yet
    clock += yuzu::server::kArmingHoldSeconds + 1;
    h.runner.tick();
    CHECK(h.enqueues.size() == 1); // the hold lapsed: the held occurrence fires
}

TEST_CASE("ScheduleRunner: a tick stops asking the arming check after kMaxArmingUnavailablePerTick "
          "UNAVAILABLE answers, and holds the rest (WP06 F53)",
          "[schedule][runner][d7][pg]") {
    int asked = 0;
    Harness h([&](const std::string&, const std::string&, const std::string&,
                  const std::unordered_map<std::string, std::string>&)
                  -> std::expected<bool, std::string> {
        ++asked;
        return std::unexpected(std::string("auth store error"));
    });
    std::vector<std::string> ids;
    for (int i = 0; i < 6; ++i) {
        auto id = h.make_due("test.def", "interval");
        ids.push_back(id);
    }
    h.runner.tick();
    CHECK(asked == yuzu::server::kMaxArmingUnavailablePerTick); // not one per due schedule
    CHECK(h.enqueues.empty());
    for (const auto& id : ids)
        CHECK(h.get(id).next_execution_at == 1); // nothing advanced, nothing lost
    h.runner.tick(); // the counter resets: the next tick asks again
    CHECK(asked == 2 * yuzu::server::kMaxArmingUnavailablePerTick);
}

TEST_CASE("ScheduleRunner: held schedules do not starve a healthy one behind them, and are asked "
          "again once their hold lapses (WP06 F53)",
          "[schedule][runner][d7][pg]") {
    int asked_held = 0;
    Harness h([&](const std::string& principal, const std::string&, const std::string&,
                const std::unordered_map<std::string, std::string>&)
                  -> std::expected<bool, std::string> {
        if (principal == "admin") {
            ++asked_held;
            return std::unexpected(std::string("auth store error"));
        }
        return true; // a creator whose check needs no store read
    });
    std::int64_t clock = 1'000'000;
    h.now_hook = [&] { return clock; };
    std::vector<std::string> held_ids;
    for (int i = 0; i < 4; ++i) {
        InstructionSchedule s;
        s.name = "held-" + std::to_string(i);
        s.definition_id = "test.def";
        s.frequency_type = "interval";
        s.interval_minutes = 60;
        s.enabled = true;
        s.created_by = "admin";
        s.next_execution_at = 1 + i;
        auto id = h.engine.create_schedule(s);
        REQUIRE(id.has_value());
        held_ids.push_back(*id);
    }
    InstructionSchedule healthy;
    healthy.name = "healthy";
    healthy.definition_id = "test.def";
    healthy.frequency_type = "interval";
    healthy.interval_minutes = 60;
    healthy.enabled = true;
    healthy.created_by = "reader";
    healthy.next_execution_at = 100; // behind every held schedule in the due order
    REQUIRE(h.engine.create_schedule(healthy).has_value());

    h.runner.tick(); // asks the first three held, then stops
    CHECK(asked_held == yuzu::server::kMaxArmingUnavailablePerTick);
    CHECK(h.enqueues.empty());

    h.runner.tick(); // the three are skipped UNASKED; the fourth is asked; the healthy one runs
    CHECK(asked_held == 4);
    REQUIRE(h.enqueues.size() == 1);
    CHECK(h.enqueues[0].principal == "reader");

    h.runner.tick(); // every held schedule is still inside its hold: nobody is asked
    CHECK(asked_held == 4);

    clock += yuzu::server::kArmingHoldSeconds + 1; // the hold lapses: asked again
    h.runner.tick();
    CHECK(asked_held > 4);
    for (const auto& id : held_ids)
        CHECK(h.get(id).next_execution_at < 100); // never advanced, never lost
}

TEST_CASE("ScheduleRunner: with 50 held schedules and lapsing holds a Read-pair schedule at the tail "
          "still fires in bounded ticks (WP06 F53)",
          "[schedule][runner][d7][pg]") {
    int asked_held = 0;
    // The harness check stands in for the real one and is keyed on the PAIR the way the real one
    // is: a Read-class pair needs no store read and answers at once; every other pair needs the
    // (failing) auth store. (The production arming function is covered in test_operator_surface_twins.)
    Harness h([&](const std::string&, const std::string& plugin, const std::string&,
                const std::unordered_map<std::string, std::string>&)
                  -> std::expected<bool, std::string> {
        if (plugin == "ro")
            return true;
        ++asked_held;
        return std::unexpected(std::string("auth store error"));
    });
    {
        InstructionDefinition d;
        d.id = "read.def";
        d.name = "read.def";
        d.version = "1.0.0";
        d.type = "question";
        d.plugin = "ro";
        d.action = "list";
        d.enabled = true;
        REQUIRE(h.is.create_definition(d).has_value());
    }
    std::int64_t clock = 1'000'000;
    h.now_hook = [&] { return clock; };
    for (int i = 0; i < 50; ++i) {
        InstructionSchedule s;
        s.name = "held-" + std::to_string(i);
        s.definition_id = "test.def";
        s.frequency_type = "interval";
        s.interval_minutes = 60;
        s.enabled = true;
        s.created_by = "admin";
        s.next_execution_at = 1 + i;
        REQUIRE(h.engine.create_schedule(s).has_value());
    }
    InstructionSchedule tail;
    tail.name = "tail-read-pair";
    tail.definition_id = "read.def";
    tail.frequency_type = "interval";
    tail.interval_minutes = 60;
    tail.enabled = true;
    tail.created_by = "reader";
    tail.next_execution_at = 1000; // position 51 of 51
    REQUIRE(h.engine.create_schedule(tail).has_value());

    // A tick every 30 s of the (fake) clock: a hold lapses after 90 s, i.e. every third tick, so
    // without a rotating start the first three schedules would be asked again before the tail is
    // ever reached.
    int ticks = 0;
    while (h.enqueues.empty() && ticks < 40) {
        h.runner.tick();
        clock += 30;
        ++ticks;
    }
    REQUIRE_FALSE(h.enqueues.empty());
    CHECK(h.enqueues[0].plugin == "ro");
    CHECK(ticks <= 18); // ceil(50/3) + 1: the documented bound
}

TEST_CASE("ScheduleRunner: schedules due at the same instant are asked in id order (WP06 F53)",
          "[schedule][runner][d7][pg]") {
    std::vector<std::string> asked;
    Harness h([&](const std::string& principal, const std::string&, const std::string&,
                const std::unordered_map<std::string, std::string>&)
                  -> std::expected<bool, std::string> {
        asked.push_back(principal);
        return std::unexpected(std::string("auth store error"));
    });
    std::map<std::string, std::string> id_of; // principal -> schedule id
    for (int i = 0; i < 6; ++i) {
        InstructionSchedule s;
        s.name = "tie-" + std::to_string(i);
        s.definition_id = "test.def";
        s.frequency_type = "interval";
        s.interval_minutes = 60;
        s.enabled = true;
        s.created_by = "u" + std::to_string(i);
        s.next_execution_at = 5; // identical for all six
        auto id = h.engine.create_schedule(s);
        REQUIRE(id.has_value());
        id_of[s.created_by] = *id;
    }
    h.runner.tick(); // asks the first three in due order, then stops at the cap
    REQUIRE(asked.size() == 3);
    std::vector<std::string> by_id;
    for (const auto& [principal, id] : id_of)
        by_id.push_back(id);
    std::sort(by_id.begin(), by_id.end());
    std::vector<std::string> asked_ids;
    for (const auto& p : asked)
        asked_ids.push_back(id_of[p]);
    CHECK(asked_ids == std::vector<std::string>(by_id.begin(), by_id.begin() + 3));
}

TEST_CASE("ScheduleRunner: the held gauge and deferred counter report the hold, a failed due read "
          "keeps it, and a demotion clears it (WP06 F53)",
          "[schedule][runner][d7][pg]") {
    yuzu::MetricsRegistry metrics;
    Harness h([](const std::string&, const std::string&, const std::string&,
                const std::unordered_map<std::string, std::string>&)
                  -> std::expected<bool, std::string> {
        return std::unexpected(std::string("auth store error"));
    },
              nullptr, &metrics);
    std::int64_t clock = 1'000'000;
    h.now_hook = [&] { return clock; };
    for (int i = 0; i < 2; ++i)
        (void)h.make_due("test.def", "interval");
    h.runner.tick();
    CHECK(metrics.gauge("yuzu_schedule_due_held").value() == 2.0);
    h.runner.tick(); // both held: skipped, counted as deferred
    CHECK(metrics.counter("yuzu_schedule_arming_deferred_total").value() == 2.0);

    // The due read fails: the holds and the gauge must not be wiped.
    h.exec_sql("ALTER TABLE schedule_engine.schedules RENAME TO schedules_hidden");
    h.runner.tick();
    h.exec_sql("ALTER TABLE schedule_engine.schedules_hidden RENAME TO schedules");
    CHECK(metrics.gauge("yuzu_schedule_due_held").value() == 2.0);
    const double deferred = metrics.counter("yuzu_schedule_arming_deferred_total").value();
    h.runner.tick(); // still inside the hold: both skipped unasked, so the holds survived the failure
    CHECK(metrics.counter("yuzu_schedule_arming_deferred_total").value() == deferred + 2.0);

    h.runner.on_demoted();
    CHECK(metrics.gauge("yuzu_schedule_due_held").value() == 0.0);
}

TEST_CASE("ScheduleRunner: D7 a false arming_check blocks the approval-gated fire path",
          "[schedule][runner][d7][approval][pg]") {
    Harness h([](const std::string&, const std::string&, const std::string&,
          const std::unordered_map<std::string, std::string>&) { return false; });
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);

    h.runner.tick();

    // Denied BEFORE the approval branch — no ticket is even submitted, so
    // this proves arming_check gates IN FRONT OF fire_with_approval rather
    // than duplicating one of its checks.
    CHECK(h.enqueues.empty());
    CHECK(h.approvals.query({.status = "pending"}).empty());
    CHECK(h.get(id).next_execution_at > 1);
}

TEST_CASE("ScheduleRunner: stored parameters that do not decode are a denial and never reach the "
          "arming check or the enqueue",
          "[schedule][runner][d7][sg10][pg]") {
    int arming_calls = 0;
    Harness h([&](const std::string&, const std::string&, const std::string&,
                  const std::unordered_map<std::string, std::string>&) {
        ++arming_calls;
        return true; // would admit: only the undecodable text can be what denies
    });
    // The engine canonicalises parameters on create, so the undecodable text is written to the
    // stored row directly (a hand-edited or damaged row is the case being pinned).
    auto bad_json = h.make_due("test.def", "interval");
    auto not_object = h.make_due("test.def", "interval");
    h.set_stored_parameters(bad_json, "not json {");
    h.set_stored_parameters(not_object, "[1,2]");

    h.runner.tick();

    CHECK(arming_calls == 0);   // authority is never decided on a guess
    CHECK(h.enqueues.empty());  // nothing dispatched
    CHECK(h.get(bad_json).next_execution_at > 1);   // advanced: a denied schedule must not spin
    CHECK(h.get(not_object).next_execution_at > 1);
}

TEST_CASE("ScheduleRunner: D7 an UNSET arming_check denies both the auto and approval-gated "
          "paths",
          "[schedule][runner][d7][pg]") {
    Harness h(ScheduleRunner::ArmingCheckFn{}); // deliberately empty — p14 not wired
    auto auto_id = h.make_due("test.def", "interval");
    auto gated_id = h.make_due("test.def", "interval", /*requires_approval=*/true);

    h.runner.tick();

    CHECK(h.enqueues.empty());
    CHECK(h.approvals.query({.status = "pending"}).empty());
    CHECK(h.get(auto_id).next_execution_at > 1);
    CHECK(h.get(gated_id).next_execution_at > 1);
}

TEST_CASE("ScheduleRunner: D7 true arming_check still lets the auto and approved-ticket paths "
          "fire (existing approval behaviour unchanged)",
          "[schedule][runner][d7][approval][pg]") {
    Harness h([](const std::string&, const std::string&, const std::string&,
          const std::unordered_map<std::string, std::string>&) { return true; });

    auto auto_id = h.make_due("test.def", "interval");
    h.runner.tick();
    REQUIRE(h.enqueues.size() == 1);
    CHECK(h.get(auto_id).execution_count == 1);

    auto gated_id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick(); // submits
    auto pending = h.approvals.query({.status = "pending"});
    REQUIRE(pending.size() == 1);
    REQUIRE(h.approvals.approve(pending[0].id, "boss", "ok").has_value());
    h.runner.tick(); // fires

    REQUIRE(h.enqueues.size() == 2);
    CHECK(h.get(gated_id).execution_count == 1);
}

namespace {
// AuditStore is Postgres-backed now — pre-migrated template for the single
// audit-consuming case below (everything else in this file stays hermetic
// SQLite via the runner's own stores).
yuzu::test::PgTestTemplate schedrunner_audit_tpl{"schedrunneraudit", [](const std::string& dsn) {
    yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    AuditStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("schedrunner audit template: store failed to migrate");
}};
} // namespace

TEST_CASE("ScheduleRunner: D7 a denied arming check audits the principal + target and counts "
          "the deny",
          "[schedule][runner][d7][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, schedrunner_audit_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    AuditStore audit{pool};
    REQUIRE(audit.is_open());
    yuzu::MetricsRegistry metrics;
    Harness h([](const std::string&, const std::string&, const std::string&,
          const std::unordered_map<std::string, std::string>&) { return false; },
             &audit, &metrics);
    h.make_due("test.def", "interval");

    h.runner.tick();

    CHECK(metrics.counter("yuzu_schedule_arming_denied_total").value() == 1.0);

    auto rows = audit.query({.action = "instruction.schedule_fired"});
    REQUIRE(rows.has_value()); // PG store: query reports availability, not just rows
    bool found = false;
    for (const auto& e : *rows) {
        if (e.result == "denied" && e.principal == "admin" &&
            e.detail.find("plugin=procs") != std::string::npos &&
            e.detail.find("action=list") != std::string::npos) {
            found = true;
        }
    }
    CHECK(found);
}

// #1398 (compliance-officer + sre governance findings): the
// approval_content_mismatch audit event added alongside the content-swap
// hardening test (above, in the SQLite-only harness section) had no test
// verifying the audit row is actually written (compliance-officer) — a
// future refactor of fire_with_approval could silently drop the audit()
// call and nothing would catch it. This test wires a real AuditStore
// (mirroring the D7 audit test just above) and checks two things: (1) the
// row exists with the expected detail fields, and (2) it fires exactly
// ONCE across two ticks that both re-detect the same stale mismatch — not
// once per tick (sre finding: the stale approved ticket never changes
// status, so an un-deduplicated audit call would re-fire on every tick for
// as long as the fresh replacement ticket stays pending).
TEST_CASE("ScheduleRunner: a content mismatch audits once, with the approved vs. current "
          "target in the detail, not once per tick (#1398)",
          "[schedule][runner][approval][1398][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, schedrunner_audit_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    AuditStore audit{pool};
    REQUIRE(audit.is_open());
    Harness h(
        [](const std::string&, const std::string&, const std::string&,
          const std::unordered_map<std::string, std::string>&) { return true; }, &audit);
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);

    h.runner.tick(); // submits a ticket for procs.list
    auto pending = h.approvals.query({.status = "pending"});
    REQUIRE(pending.size() == 1);
    REQUIRE(h.approvals.approve(pending[0].id, "boss", "ok").has_value());

    auto def_result = h.is.get_definition("test.def");
    REQUIRE(def_result.has_value());
    REQUIRE(def_result->has_value());
    InstructionDefinition mutated = **def_result;
    mutated.plugin = "script_exec";
    mutated.action = "bash";
    REQUIRE(h.is.update_definition(mutated).has_value());

    h.runner.tick(); // detects the mismatch, audits once, submits a fresh ticket
    h.runner.tick(); // re-detects the SAME stale mismatch — must NOT audit again

    auto mismatch_rows_res = audit.query({.action = "instruction.schedule_fired"});
    REQUIRE(mismatch_rows_res.has_value());
    int mismatch_rows = 0;
    for (const auto& e : *mismatch_rows_res) {
        if (e.result == "denied" &&
            e.detail.find("approval_content_mismatch") != std::string::npos) {
            ++mismatch_rows;
            CHECK(e.detail.find("approved_target=procs.list") != std::string::npos);
            CHECK(e.detail.find("current_target=script_exec.bash") != std::string::npos);
            CHECK(e.detail.find("schedule_id=" + id) != std::string::npos);
        }
    }
    CHECK(mismatch_rows == 1);
}

// #3495 governance (chaos-injector HIGH + codex external tie-break,
// 2026-08-24): tick()'s per-schedule loop had NO interior cancellation
// check — once started, a single tick() call could fire every due schedule
// with no way to interrupt it, compounding with ServerImpl::stop()'s
// schedule_tick_thread_.join() ahead of it. Deps::should_stop closes this,
// ported from QuarantineContainmentReconciler::Deps: checked once per
// schedule, before fire() runs, so a schedule already firing still
// completes cleanly — this only stops the NEXT one from starting.
TEST_CASE("ScheduleRunner: tick() stops firing further schedules once should_stop() "
          "reports true, deferring the rest to the next tick",
          "[schedule][runner]") {
    Harness h;
    auto id_a = h.make_due("test.def", "interval");
    auto id_b = h.make_due("test.def", "daily");

    // Stop signals true once the first schedule has fired — proving the
    // loop actually checks should_stop() before the SECOND schedule and
    // exits early rather than pushing through both.
    h.should_stop_hook = [&h] { return h.enqueues.size() >= 1; };

    h.runner.tick();

    REQUIRE(h.enqueues.size() == 1); // NOT 2 — the loop stopped before the second schedule

    const auto sa = h.get(id_a);
    const auto sb = h.get(id_b);
    // Exactly one of the two fired (advanced past next_execution_at == 1);
    // the other is untouched and stays due for the next tick — a clean
    // defer, not a partial or lost fire.
    const bool a_fired = sa.next_execution_at != 1;
    const bool b_fired = sb.next_execution_at != 1;
    CHECK(a_fired != b_fired);
}

// #3495 companion (governance happy-path, 2026-08-30): Harness::runner always
// wires a non-empty `.should_stop` lambda (`[this]{ return should_stop_hook &&
// should_stop_hook(); }`, itself false unless a test sets should_stop_hook) —
// so no existing ScheduleRunner test ever exercises `d_.should_stop` as a
// literal default-constructed empty std::function, the exact production
// shape every unwired Deps carries. PreflightRunner and PolicyEvaluator each
// got a dedicated unset-should_stop control test at Gate 3; this is
// ScheduleRunner's. Constructs a second, raw ScheduleRunner sharing the
// Harness's already-built engine/tracker/approvals/instruction-store rather
// than going through Harness's own runner (which cannot leave should_stop
// unset).
TEST_CASE("ScheduleRunner: an unset should_stop fires every due schedule, "
          "not just the first",
          "[schedule][runner]") {
    Harness h;
    auto id_a = h.make_due("test.def", "interval");
    auto id_b = h.make_due("test.def", "daily");

    std::vector<EnqueueRecord> enqueues;
    ScheduleRunner raw_runner(ScheduleRunner::Deps{
        .schedule_engine = &h.engine,
        .instruction_store = &h.is,
        .execution_tracker = &h.tracker,
        .approval_manager = &h.approvals,
        .enqueue_fn =
            [&](const yuzu::server::OutboxEnqueueRequest& req)
                -> yuzu::server::OutboxEnqueueOutcome {
            enqueues.push_back({req.occurrence_id, req.plugin, req.action, req.scope_expr,
                               req.execution_id, req.principal, req.approval_id,
                               req.parameters});
            return yuzu::server::OutboxEnqueueOutcome::Enqueued;
        },
        .arming_check = [](const std::string&, const std::string&, const std::string&,
          const std::unordered_map<std::string, std::string>&) {
            return true;
        },
        // .should_stop left unset (default std::function<bool()>{}).
    });

    raw_runner.tick();

    CHECK(enqueues.size() == 2); // both fired — an unset should_stop never breaks the loop
    const auto sa = h.get(id_a);
    const auto sb = h.get(id_b);
    CHECK(sa.next_execution_at != 1);
    CHECK(sb.next_execution_at != 1);
}

// #4982 fix round 2 (Fix 5): the identical swallowed-mark_cancelled-failure
// pattern this issue's own metric was built to observe (REST/MCP, Part A)
// also existed, uninstrumented, at this file's four mark_cancelled call
// sites. This test forces the FencedOut path's mark_cancelled to genuinely
// FAIL (the established LOCK TABLE + short lock_timeout_ms technique against
// execution_tracker.executions, matching test_rest_result_sets_async.cpp's
// own #4982 tests) and asserts the new
// yuzu_exec_tracker_bookkeeping_failed_total{op=mark_cancelled,surface=schedule}
// series increments. A SEPARATE ExecutionTracker/PgPool pointed at the SAME
// already-migrated database is used (rather than Harness's own h.tracker/
// instr_pool) purely to attach a short lock_timeout_ms without touching the
// other 19 Harness-based tests' shared pool options.
TEST_CASE("ScheduleRunner: mark_cancelled failing on a FencedOut fire is now "
          "observable via yuzu_exec_tracker_bookkeeping_failed_total{op=mark_cancelled,"
          "surface=schedule} (#4982 fix round 2, Fix 5)",
          "[schedule][runner][pg][4982]") {
    Harness h;
    auto id = h.make_due("test.def", "interval");

    yuzu::server::pg::PgPool short_lock_pool{
        {.conninfo = h.instr_db.dsn(), .size = 2, .lock_timeout_ms = 100}};
    REQUIRE(short_lock_pool.valid());
    ExecutionTracker short_lock_tracker(short_lock_pool);
    REQUIRE(short_lock_tracker.is_open());

    yuzu::server::pg::PgConn locker{PQconnectdb(h.instr_db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);

    yuzu::MetricsRegistry metrics;
    ScheduleRunner raw_runner(ScheduleRunner::Deps{
        .schedule_engine = &h.engine,
        .instruction_store = &h.is,
        .execution_tracker = &short_lock_tracker,
        .approval_manager = &h.approvals,
        .metrics = &metrics,
        // Fires AFTER create_execution has already committed the exec row,
        // BEFORE fire_with_approval's post-outcome mark_cancelled — same
        // timing as test_rest_result_sets_async.cpp's on_dispatch hook.
        .enqueue_fn =
            [&](const yuzu::server::OutboxEnqueueRequest&) -> yuzu::server::OutboxEnqueueOutcome {
            REQUIRE(yuzu::server::pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{})
                        .status() == PGRES_COMMAND_OK);
            REQUIRE(yuzu::server::pg::exec_params(
                        locker.get(),
                        "LOCK TABLE execution_tracker.executions IN ACCESS EXCLUSIVE MODE",
                        std::vector<std::string>{})
                        .status() == PGRES_COMMAND_OK);
            return yuzu::server::OutboxEnqueueOutcome::FencedOut;
        },
        .arming_check = [](const std::string&, const std::string&, const std::string&,
          const std::unordered_map<std::string, std::string>&) {
            return true;
        },
    });

    raw_runner.tick();

    REQUIRE(yuzu::server::pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    CHECK(metrics
              .counter("yuzu_exec_tracker_bookkeeping_failed_total",
                       {{"op", "mark_cancelled"}, {"surface", "schedule"}})
              .value() == 1.0);

    // The schedule stayed due (FencedOut never advances it) and the exec row
    // it speculatively created is still stuck at 'running' — mark_cancelled
    // genuinely failed, not merely was skipped.
    const auto s = h.get(id);
    CHECK(s.next_execution_at == 1);
}

// ── sg10: the arming check judges the schedule's own parameters ─────────────

TEST_CASE("ScheduleRunner: the arming check receives the schedule's decoded parameters",
          "[schedule][runner][sg10][pg]") {
    std::unordered_map<std::string, std::string> seen;
    Harness h([&seen](const std::string&, const std::string&, const std::string&,
                      const std::unordered_map<std::string, std::string>& parameters) {
        seen = parameters;
        return true;
    });
    h.make_due("test.def", "interval", /*requires_approval=*/false,
               R"({"targets":"https://wsus.example.test/","n":3})");

    h.runner.tick();

    REQUIRE(h.enqueues.size() == 1);
    CHECK(seen.at("targets") == "https://wsus.example.test/");
    CHECK(seen.at("n") == "3"); // a non-string value arrives as its JSON text
}

TEST_CASE("ScheduleRunner: stored parameters that do not decode deny the arming, never arm on a "
          "guess",
          "[schedule][runner][sg10][pg]") {
    // create_schedule refuses such text, so the row is planted directly (a legacy row, or one
    // written by another path): the fire must deny, not hold, never ask the arming check, and
    // never enqueue.
    for (const std::string bad : {std::string("[1,2]"), std::string("{not json"),
                                  std::string(R"({"targets\u0000x":"h"})"),
                                  std::string(R"({"targets\u0001":"h"})")}) {
        bool asked = false;
        Harness h([&asked](const std::string&, const std::string&, const std::string&,
                           const std::unordered_map<std::string, std::string>&) {
            asked = true;
            return true;
        });
        auto id = h.make_due("test.def", "interval");
        std::string quoted;
        for (char c : bad)
            quoted += (c == '\'') ? std::string("''") : std::string(1, c);
        h.exec_sql("UPDATE schedule_engine.schedules SET parameter_values = '" + quoted +
                   "' WHERE id = '" + id + "'");

        h.runner.tick();

        CHECK_FALSE(asked);
        CHECK(h.enqueues.empty());
        CHECK(h.get(id).next_execution_at > 1); // advanced: a poisoned row must not spin
    }
}

// ── Four-eyes P2 (ADR-1009, owner ruling D2 A): a schedule whose pair four-eyes refuses ──────────
TEST_CASE("ScheduleRunner: four-eyes P2: a refused pair enqueues nothing, submits no ticket, "
          "advances, counts and audits the typed cause",
          "[schedule][runner][four_eyes][pg]") {
    using Reason = yuzu::server::detail::DispatchDenialReason;
    YUZU_REQUIRE_PG_DB_TPL(db, schedrunner_audit_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    AuditStore audit{pool};
    REQUIRE(audit.is_open());
    yuzu::MetricsRegistry metrics;
    Harness h([](const std::string&, const std::string&, const std::string&,
                 const std::unordered_map<std::string, std::string>&) { return true; },
              &audit, &metrics);
    std::vector<std::string> asked;
    h.four_eyes_hook = [&asked](const std::string& plugin,
                                const std::string& action) -> std::optional<Reason> {
        asked.push_back(plugin + "." + action);
        return Reason::SecondPersonRequired;
    };
    const auto auto_id = h.make_due("test.def", "interval");
    const auto gated_id = h.make_due("test.gated", "interval", /*requires_approval=*/true);

    h.runner.tick();

    CHECK(h.enqueues.empty());
    CHECK(asked.size() == 2);
    CHECK(h.get(auto_id).next_execution_at > 1); // advanced: a standing refusal must not spin
    CHECK(h.get(gated_id).next_execution_at > 1);
    CHECK(h.approvals.query().empty()); // the approval-gated fire submits no ticket either
    CHECK(metrics
              .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                       {{"automation", "schedule"}, {"reason", "second_person_required"}})
              .value() == 2.0);
    // One denied instruction.schedule_fired row per refused schedule, naming the typed cause.
    auto rows = audit.query({.action = "instruction.schedule_fired"});
    REQUIRE(rows.has_value());
    int refused_rows = 0;
    for (const auto& e : *rows)
        if (e.result == "denied" &&
            e.detail.rfind(std::string(yuzu::server::kFourEyesScheduleRefused) +
                               " reason=second_person_required schedule_id=",
                           0) == 0)
            ++refused_rows;
    CHECK(refused_rows == 2);
}

TEST_CASE("ScheduleRunner: four-eyes P2: an unreadable four-eyes state holds the schedule (not "
          "advanced, nothing enqueued, not asked again until the hold lapses) and the first ask "
          "after the state reads fires it",
          "[schedule][runner][four_eyes][pg]") {
    using Reason = yuzu::server::detail::DispatchDenialReason;
    YUZU_REQUIRE_PG_DB_TPL(db, schedrunner_audit_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    AuditStore audit{pool};
    REQUIRE(audit.is_open());
    yuzu::MetricsRegistry metrics;
    Harness h([](const std::string&, const std::string&, const std::string&,
                 const std::unordered_map<std::string, std::string>&) { return true; },
              &audit, &metrics);
    std::int64_t clock = 1'000'000;
    h.now_hook = [&] {
        return clock;
    };
    std::optional<Reason> answer = Reason::FourEyesStateUnknown;
    int asks = 0;
    h.four_eyes_hook = [&answer, &asks](const std::string&, const std::string&) {
        ++asks;
        return answer;
    };
    const auto id = h.make_due("test.def", "interval");
    const auto before = h.get(id).next_execution_at;

    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.get(id).next_execution_at == before);
    // Counted, never audited as a refusal: a failed read is not a verdict on the schedule.
    CHECK(metrics
              .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                       {{"automation", "schedule"}, {"reason", "four_eyes_state_unknown"}})
              .value() == 1.0);
    auto held = audit.query({.action = "instruction.schedule_fired"});
    REQUIRE(held.has_value());
    CHECK(held->empty());
    CHECK(asks == 1);

    // F5: inside the hold the schedule is skipped unasked, even with the state readable again.
    answer.reset();
    clock += 30;
    h.runner.tick();
    CHECK(asks == 1);
    CHECK(h.enqueues.empty());
    CHECK(h.get(id).next_execution_at == before);

    clock += yuzu::server::kArmingHoldSeconds; // the hold lapses: asked again, readable, fires
    h.runner.tick();
    CHECK(asks == 2);
    CHECK(h.enqueues.size() == 1);
    CHECK(metrics
              .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                       {{"automation", "schedule"}, {"reason", "four_eyes_state_unknown"}})
              .value() == 1.0);
}

TEST_CASE("ScheduleRunner: four-eyes P2: a four-eyes hold is its own, outside the arming gauge, "
          "and a demotion clears it",
          "[schedule][runner][four_eyes][pg]") {
    using Reason = yuzu::server::detail::DispatchDenialReason;
    yuzu::MetricsRegistry metrics;
    Harness h([](const std::string&, const std::string&, const std::string&,
                 const std::unordered_map<std::string, std::string>&) { return true; },
              nullptr, &metrics);
    std::int64_t clock = 1'000'000;
    h.now_hook = [&] {
        return clock;
    };
    int asks = 0;
    h.four_eyes_hook = [&asks](const std::string&, const std::string&) -> std::optional<Reason> {
        ++asks;
        return Reason::FourEyesStateUnknown;
    };
    const auto unknown_count = [&metrics] {
        return metrics
            .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                     {{"automation", "schedule"}, {"reason", "four_eyes_state_unknown"}})
            .value();
    };
    const auto id = h.make_due("test.def", "interval");
    h.runner.tick();
    REQUIRE(asks == 1);
    // A second tick inside the hold: the arming hold's skip would count a deferral here, so a
    // zero deferral count and gauge show the schedule sits in the four-eyes hold, not that one.
    clock += 30;
    h.runner.tick();
    CHECK(asks == 1);
    CHECK(metrics.gauge("yuzu_schedule_due_held").value() == 0.0);
    CHECK(metrics.counter("yuzu_schedule_arming_deferred_total").value() == 0.0);

    // The hold lapses with the state still unknown: asked again, held again, counted again.
    clock += yuzu::server::kArmingHoldSeconds;
    h.runner.tick();
    CHECK(asks == 2);
    CHECK(unknown_count() == 2.0);
    CHECK(h.enqueues.empty());

    // A held schedule that stops being due is pruned: due again inside what was its hold, it is
    // asked at once.
    h.force_due_at(id, 4'000'000'000);
    clock += 10;
    h.runner.tick();
    CHECK(asks == 2);
    h.force_due(id);
    clock += 10;
    h.runner.tick();
    CHECK(asks == 3);

    h.runner.on_demoted(); // a demoted replica drops the hold: the next leader tick asks at once
    clock += 10;
    h.runner.tick();
    CHECK(asks == 4);
}

TEST_CASE("ScheduleRunner: four-eyes P2: a backward clock step cannot stretch a hold past its "
          "own length (G8U-UP-8)",
          "[schedule][runner][four_eyes][pg]") {
    using Reason = yuzu::server::detail::DispatchDenialReason;
    yuzu::MetricsRegistry metrics;
    Harness h([](const std::string&, const std::string&, const std::string&,
                 const std::unordered_map<std::string, std::string>&) { return true; },
              nullptr, &metrics);
    std::int64_t clock = 1'000'000;
    h.now_hook = [&] {
        return clock;
    };
    int asks = 0;
    h.four_eyes_hook = [&asks](const std::string&, const std::string&) -> std::optional<Reason> {
        ++asks;
        return Reason::FourEyesStateUnknown;
    };
    const auto id = h.make_due("test.def", "interval");
    h.runner.tick();
    REQUIRE(asks == 1); // held until clock + 90

    // The clock steps back an hour. The hold now ends 3690 s away, past its own 90 s: forgotten,
    // so the schedule is asked at the next tick rather than an hour and a half later.
    clock -= 3600;
    h.force_due(id);
    h.runner.tick();
    CHECK(asks == 2);
    // The new hold is an ordinary one: a tick inside it does not ask.
    clock += 30;
    h.runner.tick();
    CHECK(asks == 2);
}

// Four-eyes P3: the schedule path settles its ticket itself and never calls consume_ticket, so it
// asks ApprovalManager::schedule_redemption_check before firing. The person mapping is changed
// AFTER the approval in each case: approve() would refuse it otherwise.
namespace {

struct Mapping {
    ScimStore scim;
    AuditStore audit;
    AccountPersonStore people;
    explicit Mapping(Harness& h)
        : scim(h.instr_pool), audit(h.instr_pool), people(h.instr_pool, &audit) {
        REQUIRE(scim.is_open());
        REQUIRE(audit.is_open());
        INFO(people.open_error());
        REQUIRE(people.is_open());
        h.approvals.set_human_root_resolver(&people);
    }
    void map(const std::string& principal, const std::string& person) {
        AuditEvent ev;
        ev.principal = "admin";
        REQUIRE(people.set_person(principal, person, ev).has_value());
    }
};

std::vector<std::string> denied_details(AuditStore& audit) {
    AuditQuery q;
    q.action = "instruction.schedule_fired";
    std::vector<std::string> out;
    const auto events = audit.query(q);
    REQUIRE(events.has_value());
    for (const auto& ev : *events)
        if (ev.result == "denied")
            out.push_back(ev.detail);
    return out;
}

double redeem_refusals(yuzu::MetricsRegistry& m, const char* reason) {
    return m
        .counter(ApprovalManager::kPersonMappingRefusedMetric,
                 {{"op", "redeem"}, {"reason", reason}})
        .value();
}

} // namespace

TEST_CASE("ScheduleRunner: an approved ticket whose reviewer is now the submitter's person does "
          "not fire and a fresh ask is raised",
          "[schedule][runner][approval][pg][account_person]") {
    YUZU_REQUIRE_PG_DB_TPL(audit_db, schedrunner_audit_tpl);
    yuzu::server::pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore runner_audit{audit_pool};
    REQUIRE(runner_audit.is_open());
    Harness h{[](const std::string&, const std::string&, const std::string&,
                 const std::unordered_map<std::string, std::string>&) { return true; },
              &runner_audit};
    Mapping m{h};
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);

    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    m.map("admin", "p-one");
    m.map("boss", "p-one");

    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.get(id).execution_count == 0);
    CHECK(h.get(id).next_execution_at == 1);
    const std::string p2 = h.only_pending();
    CHECK(p2 != p1);
    // Retired on the refusing tick, so it can never fire later.
    CHECK(h.approvals.get(p1)->consumed_at != 0);
    CHECK(h.approvals.get(p1)->consumed_by.starts_with("schedule:person-mapping-refused:"));
    h.runner.tick(); // the pending ask holds: no second audit row, no second ask
    CHECK(h.enqueues.empty());
    CHECK(h.only_pending() == p2);
    // Mapping the reviewer back to a different person does not revive the retired ticket.
    m.map("boss", "p-two");
    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.only_pending() == p2);
    const auto denied = denied_details(runner_audit);
    REQUIRE(denied.size() == 1);
    CHECK(denied[0] == "approval_person_mapping_refused approval_id=" + p1 +
                           " schedule_id=" + id + " reason=same_person");

    REQUIRE(h.approvals.approve(p2, "carol", "ok").has_value());
    h.runner.tick();
    REQUIRE(h.enqueues.size() == 1);
    CHECK(h.enqueues[0].approval_id == p2);
    CHECK(h.approvals.get(p1)->consumed_at != 0);
    CHECK(h.approvals.get(p2)->consumed_at != 0);
}

TEST_CASE("ScheduleRunner: a ticket already queued for this occurrence is settled as ran, never "
          "recorded as refused",
          "[schedule][runner][approval][pg][account_person]") {
    YUZU_REQUIRE_PG_DB_TPL(audit_db, schedrunner_audit_tpl);
    yuzu::server::pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore runner_audit{audit_pool};
    REQUIRE(runner_audit.is_open());
    Harness h{[](const std::string&, const std::string&, const std::string&,
                 const std::unordered_map<std::string, std::string>&) { return true; },
              &runner_audit};
    Mapping m{h};
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());

    h.block_retire();
    h.runner.tick(); // enqueued, the retire fails: held
    CHECK(h.outbox_rows.size() == 1);
    CHECK(h.approvals.get(p1)->consumed_at == 0);
    h.unblock_retire();
    m.map("admin", "p-one");
    m.map("boss", "p-one");

    h.runner.tick();
    CHECK(h.outbox_rows.size() == 1); // still exactly one run
    const auto settled = h.approvals.get(p1);
    REQUIRE(settled.has_value());
    CHECK(settled->consumed_at != 0);
    CHECK_FALSE(settled->consumed_by.starts_with("schedule:person-mapping-refused:"));
    CHECK(h.get(id).execution_count == 1);
    CHECK(denied_details(runner_audit).empty());
    CHECK(h.approvals.query({.status = "pending"}).empty());
}

TEST_CASE("ScheduleRunner: a refusal whose retire matched no row (another runner settled the "
          "ticket) writes no denied row",
          "[schedule][runner][approval][pg][account_person]") {
    YUZU_REQUIRE_PG_DB_TPL(audit_db, schedrunner_audit_tpl);
    yuzu::server::pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore runner_audit{audit_pool};
    REQUIRE(runner_audit.is_open());
    Harness h{[](const std::string&, const std::string&, const std::string&,
                 const std::unordered_map<std::string, std::string>&) { return true; },
              &runner_audit};
    Mapping m{h};
    h.model_outbox = true;
    h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    m.map("admin", "p-one");
    m.map("boss", "p-one");
    // Stands in for the other runner: the refusal retire's UPDATE matches no row.
    h.exec_sql("CREATE FUNCTION approval_manager.test_skip_refusal_retire() RETURNS trigger AS $$ "
               "BEGIN IF NEW.consumed_by LIKE 'schedule:person-mapping-refused:%' THEN "
               "RETURN NULL; END IF; RETURN NEW; END $$ LANGUAGE plpgsql; "
               "CREATE TRIGGER test_skip_refusal_retire BEFORE UPDATE OF consumed_at ON "
               "approval_manager.approvals FOR EACH ROW EXECUTE FUNCTION "
               "approval_manager.test_skip_refusal_retire();");

    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.approvals.get(p1)->consumed_at == 0);
    CHECK(denied_details(runner_audit).empty());
    // The tick went on past the refusal (no hold): it raised the fresh ask.
    CHECK(h.only_pending() != p1);
}

TEST_CASE("ScheduleRunner: a refused ticket another runner queued meanwhile writes no denied row",
          "[schedule][runner][approval][pg][account_person]") {
    YUZU_REQUIRE_PG_DB_TPL(audit_db, schedrunner_audit_tpl);
    yuzu::server::pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore runner_audit{audit_pool};
    REQUIRE(runner_audit.is_open());
    Harness h{[](const std::string&, const std::string&, const std::string&,
                 const std::unordered_map<std::string, std::string>&) { return true; },
              &runner_audit};
    Mapping m{h};
    h.model_outbox = true;
    const auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    m.map("admin", "p-one");
    m.map("boss", "p-one");
    // Stands in for a queue inside the outbox claim's own window (an earlier leader's claim not yet
    // committed across the change of leader, leader_elector.hpp): the
    // occurrence is queued under this ticket after this tick's first ledger read, i.e. the
    // read made after the refusal retire sees it.
    h.on_ledger_read = [&](const std::string& approval_id) {
        if (approval_id == p1 && h.approvals.get(p1)->consumed_at != 0)
            h.outbox_rows[id + ":1"] = p1;
    };

    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.approvals.get(p1)->consumed_by.starts_with("schedule:person-mapping-refused:"));
    CHECK(denied_details(runner_audit).empty());
    h.on_ledger_read = nullptr;
    h.runner.tick(); // the queued occurrence is settled as ran; nothing is recorded
    CHECK(denied_details(runner_audit).empty());
    CHECK(h.enqueues.empty());
}

TEST_CASE("ScheduleRunner: a stale leader's refusal retire is fenced out, so the ticket the new "
          "leader queues is not recorded as refused",
          "[schedule][runner][approval][pg][account_person]") {
    YUZU_REQUIRE_PG_DB_TPL(audit_db, schedrunner_audit_tpl);
    yuzu::server::pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore runner_audit{audit_pool};
    REQUIRE(runner_audit.is_open());
    Harness h{[](const std::string&, const std::string&, const std::string&,
                 const std::unordered_map<std::string, std::string>&) { return true; },
              &runner_audit};
    Mapping m{h};
    h.model_outbox = true;
    const auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    // The stale runner's view: the mapping refuses the ticket, but its cached epoch is old.
    m.map("admin", "p-one");
    m.map("boss", "p-one");
    h.leader_epoch = kHarnessLeaderEpoch - 1;

    h.runner.tick();
    CHECK(h.enqueues.empty());
    const auto held = h.approvals.get(p1);
    REQUIRE(held.has_value());
    CHECK(held->status == "approved");
    CHECK(held->consumed_at == 0); // the fenced retire applied nothing
    CHECK(denied_details(runner_audit).empty());
    CHECK(h.approvals.query({.status = "pending"}).empty()); // no fresh ask either: it held
    CHECK(h.get(id).next_execution_at == 1);

    // Not the leader at all: the same hold.
    h.leader_epoch = std::nullopt;
    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.approvals.get(p1)->consumed_at == 0);
    CHECK(denied_details(runner_audit).empty());

    // The current leader, whose check passes (the mapping changed again), queues and runs it.
    h.leader_epoch = kHarnessLeaderEpoch;
    m.map("boss", "p-two");
    h.runner.tick();
    REQUIRE(h.enqueues.size() == 1);
    CHECK(h.enqueues[0].approval_id == p1);
    const auto ran = h.approvals.get(p1);
    REQUIRE(ran.has_value());
    CHECK(ran->consumed_at != 0);
    CHECK_FALSE(ran->consumed_by.starts_with("schedule:person-mapping-refused:"));
    CHECK(denied_details(runner_audit).empty());
}

TEST_CASE("ScheduleRunner: a change of leader after the tick read the tickets fences the refusal "
          "retire out, even when leadership comes back to this replica",
          "[schedule][runner][approval][pg][account_person]") {
    YUZU_REQUIRE_PG_DB_TPL(audit_db, schedrunner_audit_tpl);
    yuzu::server::pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore runner_audit{audit_pool};
    REQUIRE(runner_audit.is_open());
    Harness h{[](const std::string&, const std::string&, const std::string&,
                 const std::unordered_map<std::string, std::string>&) { return true; },
              &runner_audit};
    Mapping m{h};
    h.model_outbox = true;
    const auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    m.map("admin", "p-one");
    m.map("boss", "p-one");
    // A to B to A inside one tick: during this tick's ledger read another replica leads
    // (it could queue the ticket after this read) and then this replica leads again under a
    // NEW epoch, which is what the seam answers by the time the refusal retires.
    constexpr std::int64_t kReturnedEpoch = kHarnessLeaderEpoch + 2;
    bool moved = false;
    h.on_ledger_read = [&](const std::string& approval_id) {
        if (moved || approval_id != p1)
            return;
        moved = true;
        h.exec_sql("UPDATE leader_elector.leader_state SET current_leader_epoch = " +
                   std::to_string(kReturnedEpoch));
        h.leader_epoch = kReturnedEpoch;
    };

    h.runner.tick();
    REQUIRE(moved);
    CHECK(h.enqueues.empty());
    CHECK(h.approvals.get(p1)->consumed_at == 0); // fenced out under the term read first
    CHECK(denied_details(runner_audit).empty());
    CHECK(h.approvals.query({.status = "pending"}).empty());
    CHECK(h.get(id).next_execution_at == 1);

    // The next tick reads the current term first and refuses normally.
    h.on_ledger_read = nullptr;
    h.runner.tick();
    CHECK(h.approvals.get(p1)->consumed_by.starts_with("schedule:person-mapping-refused:"));
    CHECK(denied_details(runner_audit).size() == 1);
}

TEST_CASE("ScheduleRunner: an approval-gated claim is fenced on the term read before the tickets",
          "[schedule][runner][approval][pg]") {
    Harness h;
    h.model_outbox = true;
    const auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());

    SECTION("an approval-gated fire carries the term") {
        h.runner.tick();
        REQUIRE(h.enqueues.size() == 1);
        CHECK(h.enqueues[0].approval_id == p1);
        CHECK(h.enqueues[0].fence_epoch == std::optional<std::int64_t>{kHarnessLeaderEpoch});
    }

    SECTION("a change of leader after the ledger read fences the claim out, even when "
            "leadership comes back to this replica") {
        // A to B to A between this tick's reads and its claim: another replica may have judged
        // (and refused) the ticket meanwhile, so the claim must not run under the newer term.
        bool moved = false;
        h.on_ledger_read = [&](const std::string& approval_id) {
            if (moved || approval_id != p1)
                return;
            moved = true;
            h.leader_epoch = kHarnessLeaderEpoch + 2;
        };
        h.runner.tick();
        REQUIRE(moved);
        CHECK(h.enqueues.empty());
        CHECK(h.approvals.get(p1)->consumed_at == 0);
        CHECK(h.get(id).next_execution_at == 1);

        // The next tick reads the current term first and queues under it.
        h.on_ledger_read = nullptr;
        h.runner.tick();
        REQUIRE(h.enqueues.size() == 1);
        CHECK(h.enqueues[0].fence_epoch == std::optional<std::int64_t>{kHarnessLeaderEpoch + 2});
        CHECK(h.approvals.get(p1)->consumed_at != 0);
    }

    SECTION("no leader term when the tick starts holds the fire without a claim") {
        h.leader_epoch = std::nullopt;
        h.runner.tick();
        CHECK(h.enqueues.empty());
        CHECK(h.approvals.get(p1)->consumed_at == 0);
        CHECK(h.get(id).next_execution_at == 1);
    }
}

TEST_CASE("ScheduleRunner: an auto fire's claim carries no leader term", "[schedule][runner][pg]") {
    Harness h;
    h.make_due("test.def", "interval", /*requires_approval=*/false);
    h.runner.tick();
    REQUIRE(h.enqueues.size() == 1);
    CHECK(h.enqueues[0].approval_id.empty());
    CHECK_FALSE(h.enqueues[0].fence_epoch.has_value());
}

TEST_CASE("ScheduleRunner: a throwing leader fence seam holds the refused ticket",
          "[schedule][runner][approval][pg][account_person]") {
    YUZU_REQUIRE_PG_DB_TPL(audit_db, schedrunner_audit_tpl);
    yuzu::server::pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore runner_audit{audit_pool};
    REQUIRE(runner_audit.is_open());
    Harness h{[](const std::string&, const std::string&, const std::string&,
                 const std::unordered_map<std::string, std::string>&) { return true; },
              &runner_audit};
    Mapping m{h};
    h.model_outbox = true;
    const auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    m.map("admin", "p-one");
    m.map("boss", "p-one");
    h.leader_fence_throws = true;

    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.approvals.get(p1)->consumed_at == 0);
    CHECK(denied_details(runner_audit).empty());
    CHECK(h.get(id).next_execution_at == 1);
}

TEST_CASE("ApprovalManager::retire_schedule_tickets_fenced: applies only under the current epoch",
          "[schedule][runner][approval][approval_manager][pg]") {
    Harness h;
    const auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    const std::string lock = yuzu::server::kServerBackgroundLeaderLock;

    SECTION("a stale epoch is an error and settles nothing") {
        const auto r = h.approvals.retire_schedule_tickets_fenced(
            id, "k:1", {p1}, {.lock_name = lock, .epoch = kHarnessLeaderEpoch - 1});
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().starts_with("fenced out"));
        CHECK(h.approvals.get(p1)->consumed_at == 0);
    }
    SECTION("a later epoch than the leader row is fenced out too") {
        const auto r = h.approvals.retire_schedule_tickets_fenced(
            id, "k:1", {p1}, {.lock_name = lock, .epoch = kHarnessLeaderEpoch + 1});
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().starts_with("fenced out"));
        CHECK(h.approvals.get(p1)->consumed_at == 0);
    }
    SECTION("no leader row is fenced out (fail closed)") {
        h.exec_sql("DELETE FROM leader_elector.leader_state");
        const auto r = h.approvals.retire_schedule_tickets_fenced(
            id, "k:1", {p1}, {.lock_name = lock, .epoch = kHarnessLeaderEpoch});
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().starts_with("fenced out"));
        CHECK(h.approvals.get(p1)->consumed_at == 0);
    }
    SECTION("an invalid lock name is fenced out (fail closed)") {
        const auto r = h.approvals.retire_schedule_tickets_fenced(
            id, "k:1", {p1}, {.lock_name = "Not-Valid", .epoch = kHarnessLeaderEpoch});
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().starts_with("fenced out"));
        CHECK(h.approvals.get(p1)->consumed_at == 0);
    }
    SECTION("an epoch change in flight blocks the retire, which then fences out") {
        // Another session changes the epoch and has not committed: the strict fence reads the
        // leader row FOR SHARE, so the retire waits for that change and then sees the new epoch.
        yuzu::server::pg::PgConn other{PQconnectdb(h.instr_db.dsn().c_str())};
        REQUIRE(PQstatus(other.get()) == CONNECTION_OK);
        {
            yuzu::server::pg::PgResult b{PQexec(other.get(), "BEGIN")};
            REQUIRE(b.status() == PGRES_COMMAND_OK);
            const std::string bump =
                "UPDATE leader_elector.leader_state SET current_leader_epoch = " +
                std::to_string(kHarnessLeaderEpoch + 1);
            yuzu::server::pg::PgResult u{PQexec(other.get(), bump.c_str())};
            REQUIRE(u.status() == PGRES_COMMAND_OK);
        }
        auto pending = std::async(std::launch::async, [&] {
            return h.approvals.retire_schedule_tickets_fenced(
                id, "k:1", {p1}, {.lock_name = lock, .epoch = kHarnessLeaderEpoch});
        });
        // Wait until the retire is blocked on the leader row's lock, observed from a third
        // session (pg_stat_activity), so the check does not rest on a timing guess: a retire
        // that does not lock the row (no FOR SHARE) never waits and fails here. Bounded at 10 s.
        yuzu::server::pg::PgConn watcher{PQconnectdb(h.instr_db.dsn().c_str())};
        REQUIRE(PQstatus(watcher.get()) == CONNECTION_OK);
        bool blocked = false;
        for (int i = 0; i < 1000 && !blocked; ++i) {
            yuzu::server::pg::PgResult w{PQexec(
                watcher.get(), "SELECT count(*) FROM pg_stat_activity WHERE datname = "
                               "current_database() AND wait_event_type = 'Lock'")};
            REQUIRE(w.status() == PGRES_TUPLES_OK);
            blocked = std::string(PQgetvalue(w.get(), 0, 0)) != "0";
            if (!blocked)
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        CHECK(blocked);
        CHECK(pending.wait_for(std::chrono::milliseconds(0)) == std::future_status::timeout);
        {
            yuzu::server::pg::PgResult c{PQexec(other.get(), "COMMIT")};
            REQUIRE(c.status() == PGRES_COMMAND_OK);
        }
        const auto r = pending.get();
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().starts_with("fenced out"));
        CHECK(h.approvals.get(p1)->consumed_at == 0);
    }
    SECTION("the current epoch retires once, then matches nothing") {
        const auto r = h.approvals.retire_schedule_tickets_fenced(
            id, "k:1", {p1}, {.lock_name = lock, .epoch = kHarnessLeaderEpoch});
        REQUIRE(r.has_value());
        CHECK(*r == 1);
        const auto settled = h.approvals.get(p1);
        REQUIRE(settled.has_value());
        CHECK(settled->consumed_at != 0);
        CHECK(settled->consumed_by == "schedule:k:1");
        const auto again = h.approvals.retire_schedule_tickets_fenced(
            id, "k:2", {p1}, {.lock_name = lock, .epoch = kHarnessLeaderEpoch});
        REQUIRE(again.has_value());
        CHECK(*again == 0);
        CHECK(h.approvals.get(p1)->consumed_by == "schedule:k:1");
    }
}

TEST_CASE("ScheduleRunner: a failed retire of a refused ticket holds the occurrence and writes "
          "nothing until it succeeds",
          "[schedule][runner][approval][pg][account_person]") {
    YUZU_REQUIRE_PG_DB_TPL(audit_db, schedrunner_audit_tpl);
    yuzu::server::pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore runner_audit{audit_pool};
    REQUIRE(runner_audit.is_open());
    Harness h{[](const std::string&, const std::string&, const std::string&,
                 const std::unordered_map<std::string, std::string>&) { return true; },
              &runner_audit};
    Mapping m{h};
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);
    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    m.map("admin", "p-one");
    m.map("boss", "p-one");

    h.block_retire();
    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.get(id).next_execution_at == 1); // held, not advanced
    CHECK(h.approvals.get(p1)->consumed_at == 0);
    CHECK(h.approvals.query({.status = "pending"}).empty()); // no fresh ask yet
    CHECK(denied_details(runner_audit).empty());

    h.unblock_retire();
    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.approvals.get(p1)->consumed_at != 0);
    CHECK(h.only_pending() != p1);
    CHECK(denied_details(runner_audit).size() == 1);
}

TEST_CASE("ScheduleRunner: a refused ticket is audited even when a pending ask already holds the "
          "occurrence",
          "[schedule][runner][approval][pg][account_person]") {
    YUZU_REQUIRE_PG_DB_TPL(audit_db, schedrunner_audit_tpl);
    yuzu::server::pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore runner_audit{audit_pool};
    REQUIRE(runner_audit.is_open());
    Harness h{[](const std::string&, const std::string&, const std::string&,
                 const std::unordered_map<std::string, std::string>&) { return true; },
              &runner_audit};
    Mapping m{h};
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);

    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    const auto first = h.approvals.get(p1);
    REQUIRE(first.has_value());
    // A second ask for the same schedule, still pending: step 2 returns before step 4.
    const auto p2 = h.approvals.submit(first->definition_id, first->submitted_by,
                                       first->scope_expression, id, ApprovalOrigin::kSchedule,
                                       first->target_plugin, first->target_action);
    REQUIRE(p2.has_value());
    m.map("admin", "p-one");
    m.map("boss", "p-one");

    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.approvals.get(p1)->consumed_at != 0);
    const auto denied = denied_details(runner_audit);
    REQUIRE(denied.size() == 1);
    CHECK(denied[0] == "approval_person_mapping_refused approval_id=" + p1 +
                           " schedule_id=" + id + " reason=same_person");
    CHECK(h.only_pending() == *p2); // the earlier pending ask still holds the occurrence
    h.runner.tick(); // retired: never audited again
    CHECK(denied_details(runner_audit).size() == 1);
}

TEST_CASE("ScheduleRunner: an approved ticket whose submitter can never be resolved to a person "
          "does not fire",
          "[schedule][runner][approval][pg][account_person]") {
    YUZU_REQUIRE_PG_DB_TPL(audit_db, schedrunner_audit_tpl);
    yuzu::server::pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore runner_audit{audit_pool};
    REQUIRE(runner_audit.is_open());
    Harness h{[](const std::string&, const std::string&, const std::string&,
                 const std::unordered_map<std::string, std::string>&) { return true; },
              &runner_audit};
    Mapping m{h};
    yuzu::MetricsRegistry metrics;
    h.approvals.set_metrics(&metrics);
    // Two links spelling one principal, oidc:a#b#c, for two different SCIM users.
    const std::string submitter = "oidc:a#b#c";
    const auto id =
        h.make_due("test.def", "interval", /*requires_approval=*/true, "", submitter);

    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    const auto one = m.scim.create_resource("amb-one");
    const auto two = m.scim.create_resource("amb-two");
    REQUIRE((one.has_value() && two.has_value()));
    REQUIRE(m.scim.upsert_link("a", "b#c", one->scim_id));
    REQUIRE(m.scim.upsert_link("a#b", "c", two->scim_id));

    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.approvals.get(p1)->consumed_at != 0);
    CHECK(h.only_pending() != p1);
    CHECK(redeem_refusals(metrics, "undecidable") == 1.0);
    h.runner.tick(); // retired: not checked or counted again
    CHECK(h.enqueues.empty());
    CHECK(redeem_refusals(metrics, "undecidable") == 1.0);
    const auto denied = denied_details(runner_audit);
    REQUIRE(denied.size() == 1);
    CHECK(denied[0] == "approval_person_mapping_refused approval_id=" + p1 +
                           " schedule_id=" + id + " reason=undecidable cause=ambiguous_link");
}

TEST_CASE("ScheduleRunner: an unreadable person mapping holds the approved occurrence",
          "[schedule][runner][approval][pg][account_person]") {
    YUZU_REQUIRE_PG_DB_TPL(audit_db, schedrunner_audit_tpl);
    yuzu::server::pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore runner_audit{audit_pool};
    REQUIRE(runner_audit.is_open());
    Harness h{[](const std::string&, const std::string&, const std::string&,
                 const std::unordered_map<std::string, std::string>&) { return true; },
              &runner_audit};
    Mapping m{h};
    yuzu::MetricsRegistry metrics;
    h.approvals.set_metrics(&metrics);
    h.model_outbox = true;
    auto id = h.make_due("test.def", "interval", /*requires_approval=*/true);

    h.runner.tick();
    const std::string p1 = h.only_pending();
    REQUIRE(h.approvals.approve(p1, "boss", "ok").has_value());
    h.exec_sql("ALTER TABLE account_person_store.principal_version RENAME TO pv_gone");

    h.runner.tick();
    CHECK(h.enqueues.empty());
    CHECK(h.get(id).execution_count == 0);
    CHECK(h.get(id).next_execution_at == 1);
    CHECK(h.approvals.get(p1)->status == "approved");
    CHECK(h.approvals.get(p1)->consumed_at == 0);
    CHECK(h.approvals.query({.status = "pending"}).empty()); // held, not asked again
    CHECK(redeem_refusals(metrics, "unreadable") == 1.0);
    CHECK(denied_details(runner_audit).empty()); // a hold writes no row

    h.exec_sql("ALTER TABLE account_person_store.pv_gone RENAME TO principal_version");
    h.runner.tick();
    REQUIRE(h.enqueues.size() == 1);
    CHECK(h.enqueues[0].approval_id == p1);
}
